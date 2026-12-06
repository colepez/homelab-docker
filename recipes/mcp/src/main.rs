//! recipes-mcp: a Streamable-HTTP MCP server that lets Claude search, read and write recipes in Mealie.
//!
//! Auth is OAuth via Keycloak (see auth.rs): claude.ai discovers the authorization server from the protected-resource
//! metadata, the user signs in with SSO, and every request carries a Keycloak access token that is verified here.
//!
//! Mealie is called *as the signed-in user*: Mealie's reverse-proxy login (`/api/auth/reverse-proxy`, protected by a
//! shared secret only this server and Mealie know) issues a session for the verified Keycloak username, so Mealie's
//! own permissions apply and changes are attributed to that person. There is no admin token in this server.

mod auth;
mod upload;

use std::{
    collections::HashMap,
    net::IpAddr,
    ops::Deref,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::Context;
use axum::{
    http::{StatusCode, request::Parts},
    middleware,
    routing::get,
};
use reqwest::{Method, Url};
use rmcp::{
    ErrorData as McpError, ServerHandler,
    handler::server::{router::tool::ToolRouter, tool::Extension, wrapper::Parameters},
    model::*,
    schemars::{self, JsonSchema},
    tool, tool_handler, tool_router,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;

const LISTEN: &str = "0.0.0.0:8080";

// ---------------------------------------------------------------------------------------------------------------
// Mealie client
// ---------------------------------------------------------------------------------------------------------------

/// How long a Mealie session obtained for a user is reused before asking Mealie for a fresh one.
const SESSION_TTL: Duration = Duration::from_secs(30 * 60);

struct Mealie {
    http: reqwest::Client,
    base: Url,
    /// Shared secret for Mealie's reverse-proxy login (REVERSE_PROXY_AUTH_SECRET)
    proxy_secret: String,
    public_url: String,
    group_slug: String,
    /// lowercase username -> (Mealie access token, reuse until)
    sessions: Mutex<HashMap<String, (String, Instant)>>,
}

type ToolResult = Result<CallToolResult, McpError>;

impl Mealie {
    fn link(&self, slug: &str) -> String {
        format!("{}/g/{}/r/{}", self.public_url, self.group_slug, slug)
    }

    /// A Mealie access token for `user`, via Mealie's reverse-proxy login. The session is checked to belong to exactly
    /// that username (Mealie also matches by email, which must never pick a different account).
    async fn session(&self, user: &str) -> Result<String, String> {
        let key = user.to_lowercase();
        if let Some((tok, until)) = self.sessions.lock().unwrap().get(&key) {
            if *until > Instant::now() {
                return Ok(tok.clone());
            }
        }
        let no_account = || {
            format!("{user} has no Mealie account yet. Sign in once at {} with Homelab SSO (that creates it), then try again.", self.public_url)
        };
        let url = self.base.join("/api/auth/reverse-proxy").map_err(|e| e.to_string())?;
        let resp = self
            .http
            .get(url)
            .header("X-Forwarded-User", user)
            .header("X-Mealie-Reverse-Proxy-Secret", &self.proxy_secret)
            .send()
            .await
            .map_err(|e| format!("Mealie is unreachable: {e}"))?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED {
            tracing::warn!(user, "mealie reverse-proxy login refused (no such user, or wrong secret)");
            return Err(no_account());
        }
        if !status.is_success() {
            return Err(format!("Mealie login failed: {status}"));
        }
        let body: Value = resp.json().await.map_err(|e| format!("Mealie login: {e}"))?;
        let tok = body["access_token"].as_str().ok_or("Mealie login returned no token")?.to_owned();
        let me: Value = self
            .http
            .get(self.base.join("/api/users/self").map_err(|e| e.to_string())?)
            .bearer_auth(&tok)
            .send()
            .await
            .map_err(|e| format!("Mealie is unreachable: {e}"))?
            .json()
            .await
            .map_err(|e| format!("Mealie /users/self: {e}"))?;
        if !me["username"].as_str().is_some_and(|u| u.eq_ignore_ascii_case(user)) {
            tracing::error!(user, "mealie reverse-proxy login returned a different account; refusing");
            return Err(no_account());
        }
        let mut map = self.sessions.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, (_, until)| *until > now);
        map.insert(key, (tok.clone(), now + SESSION_TTL));
        Ok(tok)
    }

    fn forget(&self, user: &str) {
        self.sessions.lock().unwrap().remove(&user.to_lowercase());
    }

    fn image_url(&self, r: &Value) -> Value {
        match (r["id"].as_str(), r["image"].as_str()) {
            (Some(id), Some(img)) if !img.is_empty() => {
                // `image` changes on every new photo, so it doubles as a cache buster
                json!(format!("{}/api/media/recipes/{id}/images/original.webp?v={img}", self.public_url))
            }
            _ => Value::Null,
        }
    }
}

/// The Mealie client acting as one signed-in user.
struct As {
    m: Arc<Mealie>,
    user: String,
}

impl Deref for As {
    type Target = Mealie;
    fn deref(&self) -> &Mealie {
        &self.m
    }
}

impl As {
    fn new(m: Arc<Mealie>, user: String) -> Self {
        Self { m, user }
    }

    async fn call(&self, method: Method, path: &str, query: &[(&str, String)], body: Option<Value>) -> Result<Value, String> {
        let mut url = self.base.join(path).map_err(|e| e.to_string())?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().map(|(k, v)| (*k, v.as_str())));
        }
        // One retry with a fresh session if Mealie says ours expired
        for attempt in 0..2 {
            let tok = self.m.session(&self.user).await?;
            let mut req = self.http.request(method.clone(), url.clone()).bearer_auth(&tok);
            if let Some(b) = &body {
                req = req.json(b);
            }
            let resp = req.send().await.map_err(|e| format!("Mealie is unreachable: {e}"))?;
            let status = resp.status();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                self.m.forget(&self.user);
                continue;
            }
            let text = resp.text().await.map_err(|e| format!("reading Mealie response: {e}"))?;
            if status == reqwest::StatusCode::FORBIDDEN {
                tracing::info!(user = self.user, %method, path, "mealie denied");
                return Err(format!("Your Mealie account ({}) isn't allowed to do that: {}", self.user, truncate(&text, 300)));
            }
            if !status.is_success() {
                tracing::warn!(user = self.user, %method, path, %status, "mealie error");
                return Err(format!("Mealie returned {status}: {}", truncate(&text, 600)));
            }
            if text.trim().is_empty() {
                return Ok(Value::Null);
            }
            return serde_json::from_str(&text).map_err(|e| format!("Mealie sent invalid JSON: {e}"));
        }
        Err("Mealie session expired twice in a row; try again".into())
    }

    async fn fetch(&self, slug: &str) -> Result<Value, String> {
        self.call(Method::GET, &format!("/api/recipes/{slug}"), &[], None).await
    }

    /// Every tag or category (`kind` = "tags" | "categories") in the group.
    async fn organizer_list(&self, kind: &str) -> Result<Vec<Value>, String> {
        let res = self.call(Method::GET, &format!("/api/organizers/{kind}"), &[("perPage", "-1".into())], None).await?;
        Ok(res["items"].as_array().cloned().unwrap_or_default())
    }

    /// A household cookbook by slug or name (case-insensitive).
    async fn cookbook(&self, which: &str) -> Result<Value, String> {
        let w = which.trim();
        let all = self.call(Method::GET, "/api/households/cookbooks", &[("perPage", "-1".into())], None).await?;
        all["items"]
            .as_array()
            .and_then(|items| {
                items.iter().find(|c| {
                    c["slug"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(w))
                        || c["name"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(w))
                })
            })
            .cloned()
            .ok_or_else(|| format!("no cookbook named {w:?}; use list_cookbooks to see the cookbooks"))
    }

    /// A cookbook as the model sees it: what it filters on (as tag/category names) and how many recipes it holds.
    async fn cookbook_view(&self, cb: &Value, tags: &[Value], cats: &[Value]) -> Result<Value, String> {
        let slug = cb["slug"].as_str().unwrap_or_default();
        let count = self
            .call(Method::GET, "/api/recipes", &[("perPage", "1".into()), ("cookbook", slug.to_owned())], None)
            .await?;
        let f = CookbookFilter::of(cb);
        let filter = if f.simple {
            json!({ "tags": f.tags.iter().map(|id| name_of(tags, id)).collect::<Vec<_>>(),
                    "categories": f.categories.iter().map(|id| name_of(cats, id)).collect::<Vec<_>>() })
        } else {
            json!({ "custom": cb["queryFilterString"] })
        };
        Ok(json!({
            "name": cb["name"],
            "slug": slug,
            "description": str_or_null(&cb["description"]),
            "public": cb["public"],
            "recipes": count["total"],
            "filter": filter,
            "url": format!("{}/g/{}/cookbooks/{slug}", self.public_url, self.group_slug),
        }))
    }

    /// Map tag/category names to Mealie organizer objects, creating any that don't exist yet.
    /// Matching is case-insensitive so "Dinner" and "dinner" don't become two tags.
    async fn organizers(&self, kind: &str, names: &[String]) -> Result<Value, String> {
        let path = format!("/api/organizers/{kind}");
        let existing = self.call(Method::GET, &path, &[("perPage", "-1".into())], None).await?;
        let items = existing["items"].as_array().cloned().unwrap_or_default();
        let mut out = Vec::new();
        for name in names.iter().map(|n| n.trim()).filter(|n| !n.is_empty()) {
            let found = items.iter().find(|i| i["name"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(name)));
            match found {
                Some(item) => out.push(item.clone()),
                None => out.push(self.call(Method::POST, &path, &[], Some(json!({ "name": name }))).await?),
            }
        }
        Ok(Value::Array(out))
    }

    /// Build a PATCH body from the optional recipe fields; only fields that were given are touched.
    /// `current` is the recipe as it stands, so nutrition can be merged and the other settings kept.
    async fn patch_body(&self, f: &RecipeFields, current: &Value) -> Result<Map<String, Value>, String> {
        let mut p = Map::new();
        let mut set = |k: &str, v: Value| {
            p.insert(k.to_owned(), v);
        };
        if let Some(v) = &f.description { set("description", json!(v)); }
        if let Some(v) = &f.recipe_yield { set("recipeYield", json!(v)); }
        if let Some(v) = f.servings { set("recipeServings", json!(v)); }
        if let Some(v) = &f.prep_time { set("prepTime", json!(v)); }
        if let Some(v) = &f.cook_time { set("performTime", json!(v)); }
        if let Some(v) = &f.total_time { set("totalTime", json!(v)); }
        if let Some(v) = &f.source_url { set("orgURL", json!(v)); }
        if let Some(v) = &f.ingredients {
            set("recipeIngredient", v.iter().map(|line| ingredient(line)).collect());
        }
        if let Some(v) = &f.instructions {
            set("recipeInstructions", v.iter().map(|s| json!({ "text": s })).collect());
        }
        if let Some(v) = &f.notes {
            set("notes", v.iter().map(|n| json!({ "title": n.title.clone().unwrap_or_default(), "text": n.text })).collect());
        }
        if let Some(v) = &f.tags {
            let tags = self.organizers("tags", v).await?;
            p.insert("tags".into(), tags);
        }
        if let Some(v) = &f.categories {
            let cats = self.organizers("categories", v).await?;
            p.insert("recipeCategory".into(), cats);
        }
        if let Some(n) = &f.nutrition {
            let mut nut = current["nutrition"].as_object().cloned().unwrap_or_default();
            let mut any = false;
            for ((_, field), v) in NUTRITION_FIELDS.iter().zip(n.values()) {
                if let Some(v) = v {
                    if !v.is_finite() || v < 0.0 {
                        return Err(format!("nutrition values must be non-negative numbers, got {v}"));
                    }
                    nut.insert((*field).into(), json!(fmt_number(v)));
                    any = true;
                }
            }
            if any {
                p.insert("nutrition".into(), Value::Object(nut));
                // PATCH replaces top-level keys, so send the full settings object with only showNutrition changed
                let mut settings = current["settings"].as_object().cloned().unwrap_or_default();
                settings.insert("showNutrition".into(), json!(true));
                p.insert("settings".into(), Value::Object(settings));
            }
        }
        Ok(p)
    }

    /// Upload raw image bytes as the recipe's photo (multipart PUT, as Mealie's own UI does).
    async fn upload_image(&self, slug: &str, bytes: Vec<u8>) -> Result<(), String> {
        let (ext, mime) = sniff_image(&bytes).ok_or("not a JPEG, PNG, WebP or GIF image")?;
        let url = self.base.join(&format!("/api/recipes/{slug}/image")).map_err(|e| e.to_string())?;
        let part = reqwest::multipart::Part::bytes(bytes)
            .file_name(format!("image.{ext}"))
            .mime_str(mime)
            .map_err(|e| e.to_string())?;
        let form = reqwest::multipart::Form::new().part("image", part).text("extension", ext);
        let tok = self.m.session(&self.user).await?;
        let resp = self
            .http
            .put(url)
            .bearer_auth(&tok)
            .multipart(form)
            .send()
            .await
            .map_err(|e| format!("Mealie is unreachable: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            tracing::warn!(slug, %status, "mealie image upload error");
            return Err(format!("Mealie returned {status}: {}", truncate(&text, 600)));
        }
        Ok(())
    }
}

/// Identify an image by its magic bytes: (extension, MIME type).
fn sniff_image(b: &[u8]) -> Option<(&'static str, &'static str)> {
    if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(("jpg", "image/jpeg"))
    } else if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(("png", "image/png"))
    } else if b.len() >= 12 && &b[0..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some(("webp", "image/webp"))
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        Some(("gif", "image/gif"))
    } else {
        None
    }
}

/// An ingredient line. A line starting with "## " becomes a section header ("## For the sauce").
fn ingredient(line: &str) -> Value {
    match line.trim().strip_prefix("## ") {
        Some(title) => json!({ "title": title.trim(), "note": "" }),
        None => json!({ "note": line.trim() }),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// Slugs go straight into URL paths, so only accept Mealie's slug alphabet (no "/", "..", "?").
fn check_slug(slug: &str) -> Result<&str, String> {
    let s = slug.trim();
    if !s.is_empty() && s.len() <= 200 && s.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_') {
        Ok(s)
    } else {
        Err(format!("invalid recipe slug {slug:?}: use the slug from search_recipes, e.g. \"chicken-tikka-masala\""))
    }
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 (CGNAT / Tailscale)
                || o[0] >= 224)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg & 0xfe00) == 0xfc00 // unique local
                || (seg & 0xffc0) == 0xfe80) // link local
        }
    }
}

/// Mealie fetches import URLs from inside the homelab. Refuse anything that resolves to a private address,
/// so a prompt-injected URL can't make it probe LAN services.
async fn check_import_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw.trim()).map_err(|e| format!("invalid URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("only http(s) URLs can be imported".into());
    }
    let host = url.host_str().ok_or("URL has no host")?.to_owned();
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<_> = tokio::net::lookup_host((host.trim_matches(['[', ']']), port))
        .await
        .map_err(|e| format!("can't resolve {host}: {e}"))?
        .collect();
    if addrs.is_empty() || addrs.iter().any(|a| !is_public_ip(a.ip())) {
        return Err(format!("{host} resolves to a private or local address; only public recipe sites can be imported"));
    }
    Ok(url)
}

// ---------------------------------------------------------------------------------------------------------------
// Tool inputs
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
struct NoteIn {
    /// Optional heading for the note, e.g. "Make ahead"
    title: Option<String>,
    /// Note body
    text: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct RecipeFields {
    /// One or two sentence summary shown under the title
    description: Option<String>,
    /// Free-text yield, e.g. "4 servings", "2 loaves", "24 cookies"
    recipe_yield: Option<String>,
    /// Number of servings, if known
    servings: Option<f64>,
    /// Human-readable duration, e.g. "15 minutes"
    prep_time: Option<String>,
    /// Human-readable active cooking time, e.g. "1 hour 10 minutes"
    cook_time: Option<String>,
    /// Human-readable total time, e.g. "1 hour 25 minutes"
    total_time: Option<String>,
    /// Ingredient lines in order, written as a person would read them: "2 cups all-purpose flour, sifted".
    /// A line starting with "## " is a section header, e.g. "## For the dressing". Replaces all existing ingredients.
    ingredients: Option<Vec<String>>,
    /// Instruction steps in order, one step per entry (no leading numbers). Replaces all existing steps.
    instructions: Option<Vec<String>>,
    /// Extra notes/tips shown below the recipe. Replaces all existing notes.
    notes: Option<Vec<NoteIn>>,
    /// Tag names, e.g. ["vegetarian", "quick"]. Missing tags are created. Replaces existing tags.
    tags: Option<Vec<String>>,
    /// Category names, e.g. ["Dinner"]. Missing categories are created. Replaces existing categories.
    categories: Option<Vec<String>>,
    /// Original source URL, if the recipe came from somewhere
    source_url: Option<String>,
    /// Nutrition per serving, shown in Mealie's nutrition panel (which this turns on). Only the values you pass
    /// change; the others are kept.
    nutrition: Option<NutritionIn>,
}

/// Nutrition per serving, as plain numbers (no units).
#[derive(Debug, Default, Deserialize, JsonSchema)]
struct NutritionIn {
    /// Calories (kcal)
    calories: Option<f64>,
    /// Protein, grams
    protein: Option<f64>,
    /// Carbohydrates, grams
    carbohydrates: Option<f64>,
    /// Total fat, grams
    fat: Option<f64>,
    /// Saturated fat, grams
    saturated_fat: Option<f64>,
    /// Trans fat, grams
    trans_fat: Option<f64>,
    /// Unsaturated fat, grams
    unsaturated_fat: Option<f64>,
    /// Fiber, grams
    fiber: Option<f64>,
    /// Sugar, grams
    sugar: Option<f64>,
    /// Sodium, milligrams
    sodium: Option<f64>,
    /// Cholesterol, milligrams
    cholesterol: Option<f64>,
}

/// (our name, Mealie's field). Mealie shows calories as "calories", sodium/cholesterol in mg, the rest in grams.
const NUTRITION_FIELDS: [(&str, &str); 11] = [
    ("calories", "calories"),
    ("protein", "proteinContent"),
    ("carbohydrates", "carbohydrateContent"),
    ("fat", "fatContent"),
    ("saturated_fat", "saturatedFatContent"),
    ("trans_fat", "transFatContent"),
    ("unsaturated_fat", "unsaturatedFatContent"),
    ("fiber", "fiberContent"),
    ("sugar", "sugarContent"),
    ("sodium", "sodiumContent"),
    ("cholesterol", "cholesterolContent"),
];

impl NutritionIn {
    fn values(&self) -> [Option<f64>; 11] {
        [
            self.calories, self.protein, self.carbohydrates, self.fat, self.saturated_fat, self.trans_fat,
            self.unsaturated_fat, self.fiber, self.sugar, self.sodium, self.cholesterol,
        ]
    }
}

/// 950.0 -> "950", 12.25 -> "12.3"
fn fmt_number(v: f64) -> String {
    let r = (v * 10.0).round() / 10.0;
    if r.fract() == 0.0 { format!("{}", r as i64) } else { format!("{r}") }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ImageUrlArgs {
    /// Slug of the recipe
    slug: String,
    /// Public URL of the photo itself (a .jpg/.png/.webp link, not a web page). Mealie downloads and stores it,
    /// replacing any existing photo.
    image_url: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SearchArgs {
    /// Free-text search over names, descriptions and ingredients. Omit to list recent recipes.
    query: Option<String>,
    /// Only recipes with this tag name
    tag: Option<String>,
    /// Only recipes in this category name
    category: Option<String>,
    /// Only recipes in this cookbook (name or slug)
    cookbook: Option<String>,
    /// Max results (default 20, max 100)
    limit: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SlugArgs {
    /// Recipe slug, as returned by search_recipes (e.g. "chicken-tikka-masala")
    slug: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CreateArgs {
    /// Recipe title
    name: String,
    #[serde(flatten)]
    fields: RecipeFields,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct UpdateArgs {
    /// Slug of the recipe to change
    slug: String,
    /// New title (this can change the slug; the new slug is returned)
    name: Option<String>,
    #[serde(flatten)]
    fields: RecipeFields,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ImportArgs {
    /// Public web page containing a recipe (most recipe sites with schema.org markup work)
    url: String,
    /// Also import the site's keywords as tags (default false)
    include_tags: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DeleteArgs {
    /// Slug of the recipe to delete
    slug: String,
    /// Must be true. Ask the user before deleting.
    confirm: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct MealPlanAddArgs {
    /// Date in YYYY-MM-DD
    date: String,
    /// Recipe slug to plan. Omit to add a free-text entry using `title`.
    slug: Option<String>,
    /// breakfast, lunch, dinner, side, snack, drink or dessert (default dinner)
    meal: Option<String>,
    /// Title for a free-text entry (when no slug)
    title: Option<String>,
    /// Optional note
    note: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct MealPlanGetArgs {
    /// First day, YYYY-MM-DD
    start_date: String,
    /// Last day, YYYY-MM-DD
    end_date: String,
}

// ---------------------------------------------------------------------------------------------------------------
// Cookbooks
// ---------------------------------------------------------------------------------------------------------------

/// What a Mealie cookbook selects. Mealie cookbooks are saved recipe filters, not lists; this library's convention is a
/// tag per cookbook (`tags.id IN [...]`). `simple` means the filter is nothing but tag/category `IN` parts joined by
/// OR, so it can be shown and edited as name lists (and recipes added by tagging them).
struct CookbookFilter {
    tags: Vec<String>,
    categories: Vec<String>,
    simple: bool,
}

impl CookbookFilter {
    fn of(cb: &Value) -> Self {
        let mut f = Self { tags: vec![], categories: vec![], simple: true };
        let parts = cb["queryFilter"]["parts"].as_array().cloned().unwrap_or_default();
        for (i, p) in parts.iter().enumerate() {
            let has = |k: &str| p[k].as_str().is_some_and(|s| !s.trim().is_empty());
            if (i > 0 && !p["logicalOperator"].as_str().is_some_and(|o| o.eq_ignore_ascii_case("OR")))
                || has("leftParenthesis")
                || has("rightParenthesis")
                || !p["relationalOperator"].as_str().is_some_and(|o| o.eq_ignore_ascii_case("IN"))
            {
                f.simple = false;
            }
            let ids = p["value"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect());
            match (p["attributeName"].as_str(), ids) {
                (Some("tags.id"), Some(ids)) => f.tags.extend::<Vec<String>>(ids),
                (Some("recipe_category.id" | "recipeCategory.id"), Some(ids)) => f.categories.extend::<Vec<String>>(ids),
                _ => f.simple = false,
            }
        }
        f
    }

    /// Mealie's filter syntax for "has any of these tags, or any of these categories". Ids are Mealie UUIDs.
    fn to_query(tags: &[String], categories: &[String]) -> String {
        let list = |ids: &[String]| ids.iter().map(|i| format!("\"{i}\"")).collect::<Vec<_>>().join(", ");
        let mut parts = vec![];
        if !tags.is_empty() {
            parts.push(format!("tags.id IN [{}]", list(tags)));
        }
        if !categories.is_empty() {
            parts.push(format!("recipe_category.id IN [{}]", list(categories)));
        }
        parts.join(" OR ")
    }
}

fn name_of(items: &[Value], id: &str) -> String {
    items
        .iter()
        .find(|i| i["id"].as_str() == Some(id))
        .and_then(|i| i["name"].as_str())
        .unwrap_or("(deleted)")
        .to_owned()
}

fn ids(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|i| i["id"].as_str().map(str::to_owned)).collect()).unwrap_or_default()
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CookbookArgs {
    /// Cookbook name or slug, as returned by list_cookbooks
    cookbook: String,
    /// Max recipes to list (default 50, max 200)
    limit: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CreateCookbookArgs {
    /// Cookbook title, e.g. "Weeknight Dinners"
    name: String,
    /// Short description shown on the cookbook page
    description: Option<String>,
    /// Recipes with any of these tags appear in the cookbook. Missing tags are created. If neither tags nor categories
    /// are given, a tag with the cookbook's own name is created and used (the usual setup: tag a recipe to add it).
    tags: Option<Vec<String>>,
    /// Recipes in any of these categories also appear in the cookbook
    categories: Option<Vec<String>>,
    /// Visible without signing in, if the household is public (default false)
    public: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct UpdateCookbookArgs {
    /// Cookbook name or slug to change
    cookbook: String,
    /// New title (changes the slug)
    name: Option<String>,
    /// New description
    description: Option<String>,
    /// Visible without signing in, if the household is public
    public: Option<bool>,
    /// Replace the tags the cookbook selects on (missing tags are created). Omit to keep them.
    tags: Option<Vec<String>>,
    /// Replace the categories the cookbook selects on. Omit to keep them.
    categories: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DeleteCookbookArgs {
    /// Cookbook name or slug to delete
    cookbook: String,
    /// Must be true. Ask the user before deleting.
    confirm: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CookbookRecipesArgs {
    /// Cookbook name or slug
    cookbook: String,
    /// Recipe slugs, as returned by search_recipes (max 50)
    slugs: Vec<String>,
}

// ---------------------------------------------------------------------------------------------------------------
// MCP server
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Recipes {
    mealie: Arc<Mealie>,
    uploads: Arc<upload::Uploads>,
    tool_router: ToolRouter<Recipes>,
}

fn ok_json(v: Value) -> ToolResult {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&v).unwrap_or_default(),
    )]))
}

fn tool_err(msg: impl Into<String>) -> ToolResult {
    Ok(CallToolResult::error(vec![ContentBlock::text(msg.into())]))
}

/// Unwrap a Result<_, String>, turning the error into a tool-level error the model can read.
macro_rules! try_tool {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return tool_err(e),
        }
    };
}

fn names(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().filter_map(|i| i["name"].as_str().map(str::to_owned)).collect())
        .unwrap_or_default()
}

fn str_or_null(v: &Value) -> Value {
    match v.as_str() {
        Some(s) if !s.is_empty() => json!(s),
        _ => Value::Null,
    }
}

#[tool_router]
impl Recipes {
    fn new(mealie: Arc<Mealie>, uploads: Arc<upload::Uploads>) -> Self {
        Self { mealie, uploads, tool_router: Self::tool_router() }
    }

    fn summary(&self, r: &Value) -> Value {
        let slug = r["slug"].as_str().unwrap_or_default();
        json!({
            "name": r["name"],
            "slug": slug,
            "description": str_or_null(&r["description"]),
            "total_time": str_or_null(&r["totalTime"]),
            "tags": names(&r["tags"]),
            "categories": names(&r["recipeCategory"]),
            "url": self.mealie.link(slug),
            "image_url": self.mealie.image_url(r),
        })
    }

    fn full(&self, r: &Value) -> Value {
        let slug = r["slug"].as_str().unwrap_or_default();
        let ingredients: Vec<String> = r["recipeIngredient"]
            .as_array()
            .map(|a| {
                a.iter()
                    .flat_map(|i| {
                        let mut lines = Vec::new();
                        if let Some(t) = i["title"].as_str().filter(|t| !t.is_empty()) {
                            lines.push(format!("## {t}"));
                        }
                        let text = i["display"].as_str().filter(|s| !s.is_empty()).or(i["note"].as_str()).unwrap_or("");
                        if !text.is_empty() {
                            lines.push(text.to_owned());
                        }
                        lines
                    })
                    .collect()
            })
            .unwrap_or_default();
        let instructions: Vec<String> = r["recipeInstructions"]
            .as_array()
            .map(|a| a.iter().filter_map(|s| s["text"].as_str().map(str::to_owned)).collect())
            .unwrap_or_default();
        let notes: Vec<Value> = r["notes"]
            .as_array()
            .map(|a| a.iter().map(|n| json!({ "title": n["title"], "text": n["text"] })).collect())
            .unwrap_or_default();
        let mut nutrition = Map::new();
        for (ours, field) in NUTRITION_FIELDS {
            if let Some(v) = r["nutrition"][field].as_str().filter(|s| !s.trim().is_empty()) {
                nutrition.insert(ours.into(), json!(v));
            }
        }
        json!({
            "id": r["id"],
            "name": r["name"],
            "slug": slug,
            "url": self.mealie.link(slug),
            "description": str_or_null(&r["description"]),
            "recipe_yield": str_or_null(&r["recipeYield"]),
            "servings": r["recipeServings"],
            "prep_time": str_or_null(&r["prepTime"]),
            "cook_time": str_or_null(&r["performTime"]),
            "total_time": str_or_null(&r["totalTime"]),
            "ingredients": ingredients,
            "instructions": instructions,
            "notes": notes,
            "tags": names(&r["tags"]),
            "categories": names(&r["recipeCategory"]),
            "source_url": str_or_null(&r["orgURL"]),
            "nutrition_per_serving": if nutrition.is_empty() { Value::Null } else { Value::Object(nutrition) },
            "image_url": self.mealie.image_url(r),
            "rating": r["rating"],
            "updated_at": r["updatedAt"],
        })
    }

    /// The Mealie client for the signed-in caller (set by the auth middleware, passed through by rmcp).
    fn me(&self, parts: &Parts) -> Result<As, String> {
        let user = parts.extensions.get::<auth::User>().ok_or("no authenticated user on this request")?;
        Ok(As::new(self.mealie.clone(), user.0.clone()))
    }

    #[tool(
        description = "Search the recipe library. Returns name, slug, short description, tags and a link for each match. \
                       With no query, lists the most recently updated recipes.",
        annotations(title = "Search recipes", read_only_hint = true)
    )]
    async fn search_recipes(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<SearchArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let mut q = vec![
            ("perPage", a.limit.unwrap_or(20).clamp(1, 100).to_string()),
            ("orderBy", "updatedAt".to_string()),
            ("orderDirection", "desc".to_string()),
        ];
        if let Some(s) = a.query.filter(|s| !s.trim().is_empty()) {
            q.push(("search", s));
        }
        for (kind, param, wanted) in [("tags", "tags", a.tag), ("categories", "categories", a.category)] {
            if let Some(name) = wanted {
                let all = try_tool!(m.call(Method::GET, &format!("/api/organizers/{kind}"), &[("perPage", "-1".into())], None).await);
                let hit = all["items"].as_array().and_then(|items| {
                    items.iter().find(|i| i["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name.trim())))
                });
                match hit {
                    Some(item) => q.push((param, item["id"].as_str().unwrap_or_default().to_owned())),
                    None => return ok_json(json!({ "total": 0, "recipes": [], "note": format!("no {kind} named {name:?}") })),
                }
            }
        }
        if let Some(c) = a.cookbook.filter(|c| !c.trim().is_empty()) {
            let cb = try_tool!(m.cookbook(&c).await);
            q.push(("cookbook", cb["slug"].as_str().unwrap_or_default().to_owned()));
        }
        let res = try_tool!(m.call(Method::GET, "/api/recipes", &q, None).await);
        let recipes: Vec<Value> = res["items"].as_array().map(|a| a.iter().map(|r| self.summary(r)).collect()).unwrap_or_default();
        ok_json(json!({ "total": res["total"], "recipes": recipes }))
    }

    #[tool(
        description = "Get a full recipe by slug: ingredients, steps, times, yield, notes, tags, categories, \
                       nutrition per serving and photo link.",
        annotations(title = "Get recipe", read_only_hint = true)
    )]
    async fn get_recipe(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<SlugArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let slug = try_tool!(check_slug(&a.slug));
        let r = try_tool!(m.fetch(slug).await);
        ok_json(self.full(&r))
    }

    #[tool(
        description = "Create a new recipe. Give ingredients and instructions as plain lines. Returns the saved recipe and its link.",
        annotations(title = "Create recipe", read_only_hint = false, destructive_hint = false)
    )]
    async fn create_recipe(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<CreateArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let name = a.name.trim();
        if name.is_empty() {
            return tool_err("name is required");
        }
        let slug = try_tool!(m.call(Method::POST, "/api/recipes", &[], Some(json!({ "name": name }))).await);
        let slug = slug.as_str().unwrap_or_default().to_owned();
        let stub = match m.fetch(&slug).await {
            Ok(s) => s,
            Err(e) => {
                let _ = m.call(Method::DELETE, &format!("/api/recipes/{slug}"), &[], None).await;
                return tool_err(e);
            }
        };
        let patch = match m.patch_body(&a.fields, &stub).await {
            Ok(p) => p,
            Err(e) => {
                let _ = m.call(Method::DELETE, &format!("/api/recipes/{slug}"), &[], None).await;
                return tool_err(e);
            }
        };
        if !patch.is_empty() {
            if let Err(e) = m.call(Method::PATCH, &format!("/api/recipes/{slug}"), &[], Some(Value::Object(patch))).await {
                // Don't leave an empty stub behind
                let _ = m.call(Method::DELETE, &format!("/api/recipes/{slug}"), &[], None).await;
                return tool_err(format!("recipe not saved: {e}"));
            }
        }
        let r = try_tool!(m.fetch(&slug).await);
        tracing::info!(user = m.user, slug, "created recipe");
        ok_json(self.full(&r))
    }

    #[tool(
        description = "Update an existing recipe. Only the fields you pass change; list fields (ingredients, instructions, \
                       notes, tags, categories) replace the old list entirely, so fetch the recipe first and send the full edited list.",
        annotations(title = "Update recipe", read_only_hint = false, destructive_hint = true, idempotent_hint = true)
    )]
    async fn update_recipe(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<UpdateArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let slug = try_tool!(check_slug(&a.slug));
        let current = try_tool!(m.fetch(slug).await);
        let mut patch = try_tool!(m.patch_body(&a.fields, &current).await);
        if let Some(n) = a.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
            patch.insert("name".into(), json!(n));
        }
        if patch.is_empty() {
            return tool_err("nothing to update: pass at least one field");
        }
        let r = try_tool!(m.call(Method::PATCH, &format!("/api/recipes/{slug}"), &[], Some(Value::Object(patch))).await);
        // PATCH returns the updated recipe; re-fetch by its (possibly new) slug for a consistent view
        let new_slug = r["slug"].as_str().unwrap_or(slug).to_owned();
        let r = try_tool!(m.fetch(&new_slug).await);
        tracing::info!(user = m.user, slug = new_slug, "updated recipe");
        ok_json(self.full(&r))
    }

    #[tool(
        description = "Import a recipe from a public web page URL (Mealie scrapes it). Returns the imported recipe; \
                       review it and use update_recipe to fix anything the scraper got wrong.",
        annotations(title = "Import recipe from URL", read_only_hint = false, destructive_hint = false, open_world_hint = true)
    )]
    async fn import_recipe_from_url(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<ImportArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let url = try_tool!(check_import_url(&a.url).await);
        let body = json!({ "url": url.as_str(), "includeTags": a.include_tags.unwrap_or(false) });
        let slug = try_tool!(m.call(Method::POST, "/api/recipes/create/url", &[], Some(body)).await);
        let slug = slug.as_str().unwrap_or_default().to_owned();
        let r = try_tool!(m.fetch(&slug).await);
        tracing::info!(user = m.user, slug, "imported recipe");
        ok_json(self.full(&r))
    }

    #[tool(
        description = "Permanently delete a recipe. Only do this when the user explicitly asks; set confirm=true.",
        annotations(title = "Delete recipe", read_only_hint = false, destructive_hint = true)
    )]
    async fn delete_recipe(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<DeleteArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        if !a.confirm {
            return tool_err("not deleted: confirm must be true (ask the user first)");
        }
        let slug = try_tool!(check_slug(&a.slug));
        try_tool!(m.call(Method::DELETE, &format!("/api/recipes/{slug}"), &[], None).await);
        tracing::info!(user = m.user, slug, "deleted recipe");
        ok_json(json!({ "deleted": slug }))
    }

    #[tool(
        description = "Set a recipe's photo from a public image URL (the image file itself, not a web page). \
                       Replaces any existing photo. Returns the new image_url.",
        annotations(title = "Set recipe photo from URL", read_only_hint = false, destructive_hint = true, open_world_hint = true)
    )]
    async fn set_recipe_image(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<ImageUrlArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let slug = try_tool!(check_slug(&a.slug));
        let url = try_tool!(check_import_url(&a.image_url).await);
        try_tool!(m.fetch(slug).await);
        try_tool!(m.call(Method::POST, &format!("/api/recipes/{slug}/image"), &[], Some(json!({ "url": url.as_str() }))).await);
        let r = try_tool!(m.fetch(slug).await);
        let image = self.mealie.image_url(&r);
        if image.is_null() {
            return tool_err("Mealie accepted the request but the recipe still has no photo; the URL may not be an image");
        }
        tracing::info!(user = m.user, slug, "set recipe image from url");
        ok_json(json!({ "slug": slug, "image_url": image, "url": self.mealie.link(slug) }))
    }

    #[tool(
        description = "Make a one-time link where the user can upload a photo for a recipe from their phone or computer. \
                       Use this when the user wants to add their own photo (including one they attached in chat: you can't \
                       pass the file through, so give them this link). Share the link with the user; it expires in 30 minutes \
                       and works once.",
        annotations(title = "Create photo upload link", read_only_hint = false, destructive_hint = false)
    )]
    async fn create_image_upload_link(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<SlugArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let slug = try_tool!(check_slug(&a.slug));
        let r = try_tool!(m.fetch(slug).await);
        let name = r["name"].as_str().unwrap_or(slug).to_owned();
        let token = try_tool!(self.uploads.issue(slug.to_owned(), name, m.user.clone()));
        ok_json(json!({
            "upload_url": format!("{}/mcp/upload/{token}", self.mealie.public_url),
            "expires_in_minutes": upload::TTL.as_secs() / 60,
            "single_use": true,
            "recipe_url": self.mealie.link(slug),
        }))
    }

    #[tool(
        description = "List all tags and categories with recipe counts, to reuse existing names instead of inventing near-duplicates.",
        annotations(title = "List tags and categories", read_only_hint = true)
    )]
    async fn list_tags_and_categories(&self, Extension(parts): Extension<Parts>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let mut out = Map::new();
        for kind in ["tags", "categories"] {
            let res = try_tool!(m.call(Method::GET, &format!("/api/organizers/{kind}"), &[("perPage", "-1".into())], None).await);
            let list: Vec<Value> = res["items"]
                .as_array()
                .map(|a| a.iter().map(|i| json!({ "name": i["name"], "recipes": i["recipeCount"] })).collect())
                .unwrap_or_default();
            out.insert(kind.into(), Value::Array(list));
        }
        ok_json(Value::Object(out))
    }

    #[tool(
        description = "Add a recipe (or a free-text entry) to the meal plan on a given date.",
        annotations(title = "Add to meal plan", read_only_hint = false, destructive_hint = false)
    )]
    async fn add_to_meal_plan(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<MealPlanAddArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let meal = a.meal.unwrap_or_else(|| "dinner".into()).to_lowercase();
        if !["breakfast", "lunch", "dinner", "side", "snack", "drink", "dessert"].contains(&meal.as_str()) {
            return tool_err(format!("unknown meal {meal:?}"));
        }
        let mut body = json!({
            "date": a.date.trim(),
            "entryType": meal,
            "title": a.title.unwrap_or_default(),
            "text": a.note.unwrap_or_default(),
        });
        if let Some(slug) = a.slug {
            let slug = try_tool!(check_slug(&slug));
            let r = try_tool!(m.fetch(slug).await);
            body["recipeId"] = r["id"].clone();
        } else if body["title"].as_str().unwrap_or_default().is_empty() {
            return tool_err("pass a recipe slug or a title");
        }
        let res = try_tool!(m.call(Method::POST, "/api/households/mealplans", &[], Some(body)).await);
        tracing::info!(user = m.user, date = res["date"].as_str().unwrap_or_default(), "added to meal plan");
        ok_json(json!({ "added": { "date": res["date"], "meal": res["entryType"], "title": res["title"],
                                    "recipe": res["recipe"]["name"], "id": res["id"] } }))
    }

    #[tool(
        description = "Show the meal plan between two dates (inclusive).",
        annotations(title = "Get meal plan", read_only_hint = true)
    )]
    async fn get_meal_plan(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<MealPlanGetArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let q = [
            ("start_date", a.start_date.trim().to_owned()),
            ("end_date", a.end_date.trim().to_owned()),
            ("perPage", "-1".to_owned()),
            ("orderBy", "date".to_owned()),
            ("orderDirection", "asc".to_owned()),
        ];
        let res = try_tool!(m.call(Method::GET, "/api/households/mealplans", &q, None).await);
        let entries: Vec<Value> = res["items"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|e| {
                        json!({
                            "date": e["date"], "meal": e["entryType"],
                            "recipe": e["recipe"]["name"], "slug": e["recipe"]["slug"],
                            "title": str_or_null(&e["title"]), "note": str_or_null(&e["text"]),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        ok_json(json!({ "entries": entries }))
    }

    #[tool(
        description = "List the cookbooks with their recipe counts, links and what each one selects on. Mealie cookbooks \
                       are saved filters: a recipe is in a cookbook when it has one of the cookbook's tags or categories.",
        annotations(title = "List cookbooks", read_only_hint = true)
    )]
    async fn list_cookbooks(&self, Extension(parts): Extension<Parts>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let all = try_tool!(m.call(Method::GET, "/api/households/cookbooks", &[("perPage", "-1".into()), ("orderBy", "position".into()), ("orderDirection", "asc".into())], None).await);
        let (tags, cats) = (try_tool!(m.organizer_list("tags").await), try_tool!(m.organizer_list("categories").await));
        let mut out = vec![];
        for cb in all["items"].as_array().cloned().unwrap_or_default() {
            out.push(try_tool!(m.cookbook_view(&cb, &tags, &cats).await));
        }
        ok_json(json!({ "cookbooks": out }))
    }

    #[tool(
        description = "Show one cookbook and the recipes in it (name, slug, link for each).",
        annotations(title = "Get cookbook", read_only_hint = true)
    )]
    async fn get_cookbook(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<CookbookArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let cb = try_tool!(m.cookbook(&a.cookbook).await);
        let (tags, cats) = (try_tool!(m.organizer_list("tags").await), try_tool!(m.organizer_list("categories").await));
        let mut view = try_tool!(m.cookbook_view(&cb, &tags, &cats).await);
        let q = [
            ("cookbook", cb["slug"].as_str().unwrap_or_default().to_owned()),
            ("perPage", a.limit.unwrap_or(50).clamp(1, 200).to_string()),
            ("orderBy", "name".to_owned()),
            ("orderDirection", "asc".to_owned()),
        ];
        let res = try_tool!(m.call(Method::GET, "/api/recipes", &q, None).await);
        view["recipe_list"] = res["items"].as_array().map(|a| a.iter().map(|r| self.summary(r)).collect()).unwrap_or_default();
        ok_json(view)
    }

    #[tool(
        description = "Create a cookbook. By default it gets its own tag (same name as the cookbook), and recipes are added \
                       with add_to_cookbook. Or pass existing tags/categories to make a cookbook of everything that has them.",
        annotations(title = "Create cookbook", read_only_hint = false, destructive_hint = false)
    )]
    async fn create_cookbook(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<CreateCookbookArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let name = a.name.trim();
        if name.is_empty() || name.len() > 100 {
            return tool_err("name is required (max 100 characters)");
        }
        if m.cookbook(name).await.is_ok() {
            return tool_err(format!("a cookbook named {name:?} already exists"));
        }
        let mut tag_names = a.tags.unwrap_or_default();
        let cat_names = a.categories.unwrap_or_default();
        if tag_names.iter().chain(&cat_names).all(|n| n.trim().is_empty()) {
            tag_names = vec![name.to_owned()];
        }
        let tags = try_tool!(m.organizers("tags", &tag_names).await);
        let cats = try_tool!(m.organizers("categories", &cat_names).await);
        let existing = try_tool!(m.call(Method::GET, "/api/households/cookbooks", &[("perPage", "-1".into())], None).await);
        let body = json!({
            "name": name,
            "description": a.description.unwrap_or_default().trim(),
            "public": a.public.unwrap_or(false),
            "position": existing["items"].as_array().map_or(0, |i| i.len()) + 1,
            "queryFilterString": CookbookFilter::to_query(&ids(&tags), &ids(&cats)),
        });
        let cb = try_tool!(m.call(Method::POST, "/api/households/cookbooks", &[], Some(body)).await);
        tracing::info!(user = m.user, cookbook = cb["slug"].as_str().unwrap_or_default(), "created cookbook");
        let (all_tags, all_cats) = (try_tool!(m.organizer_list("tags").await), try_tool!(m.organizer_list("categories").await));
        ok_json(try_tool!(m.cookbook_view(&cb, &all_tags, &all_cats).await))
    }

    #[tool(
        description = "Rename a cookbook, change its description or visibility, or change which tags/categories it selects on \
                       (tags and categories each replace the old list; omit one to keep it).",
        annotations(title = "Update cookbook", read_only_hint = false, destructive_hint = true, idempotent_hint = true)
    )]
    async fn update_cookbook(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<UpdateCookbookArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        let cb = try_tool!(m.cookbook(&a.cookbook).await);
        let f = CookbookFilter::of(&cb);
        let mut query = cb["queryFilterString"].as_str().unwrap_or_default().to_owned();
        if a.tags.is_some() || a.categories.is_some() {
            if !f.simple && (a.tags.is_none() || a.categories.is_none()) {
                return tool_err("this cookbook has a custom filter; pass both tags and categories (either may be []) to replace it");
            }
            let tag_ids = match &a.tags {
                Some(t) => ids(&try_tool!(m.organizers("tags", t).await)),
                None => f.tags.clone(),
            };
            let cat_ids = match &a.categories {
                Some(c) => ids(&try_tool!(m.organizers("categories", c).await)),
                None => f.categories.clone(),
            };
            if tag_ids.is_empty() && cat_ids.is_empty() {
                return tool_err("a cookbook needs at least one tag or category");
            }
            query = CookbookFilter::to_query(&tag_ids, &cat_ids);
        }
        let new_name = a.name.as_deref().map(str::trim).filter(|n| !n.is_empty());
        if new_name.is_some_and(|n| n.len() > 100) {
            return tool_err("name is too long (max 100 characters)");
        }
        let body = json!({
            "name": new_name.unwrap_or(cb["name"].as_str().unwrap_or_default()),
            // a new name gets a new slug (Mealie derives it when none is sent)
            "slug": if new_name.is_some() { Value::Null } else { cb["slug"].clone() },
            "description": a.description.as_deref().map(str::trim).unwrap_or(cb["description"].as_str().unwrap_or_default()),
            "public": a.public.unwrap_or(cb["public"].as_bool().unwrap_or(false)),
            "position": cb["position"],
            "queryFilterString": query,
        });
        let id = cb["id"].as_str().unwrap_or_default();
        let updated = try_tool!(m.call(Method::PUT, &format!("/api/households/cookbooks/{id}"), &[], Some(body)).await);
        tracing::info!(user = m.user, cookbook = updated["slug"].as_str().unwrap_or_default(), "updated cookbook");
        let (tags, cats) = (try_tool!(m.organizer_list("tags").await), try_tool!(m.organizer_list("categories").await));
        ok_json(try_tool!(m.cookbook_view(&updated, &tags, &cats).await))
    }

    #[tool(
        description = "Delete a cookbook. The recipes and tags in it are kept. Only when the user explicitly asks; set confirm=true.",
        annotations(title = "Delete cookbook", read_only_hint = false, destructive_hint = true)
    )]
    async fn delete_cookbook(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<DeleteCookbookArgs>) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        if !a.confirm {
            return tool_err("not deleted: confirm must be true (ask the user first)");
        }
        let cb = try_tool!(m.cookbook(&a.cookbook).await);
        let id = cb["id"].as_str().unwrap_or_default();
        try_tool!(m.call(Method::DELETE, &format!("/api/households/cookbooks/{id}"), &[], None).await);
        tracing::info!(user = m.user, cookbook = cb["slug"].as_str().unwrap_or_default(), "deleted cookbook");
        ok_json(json!({ "deleted": cb["name"], "recipes_kept": true }))
    }

    #[tool(
        description = "Add recipes to a cookbook by giving them the cookbook's tag. Works for tag-based cookbooks (the usual kind).",
        annotations(title = "Add recipes to cookbook", read_only_hint = false, destructive_hint = false, idempotent_hint = true)
    )]
    async fn add_to_cookbook(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<CookbookRecipesArgs>) -> ToolResult {
        self.cookbook_membership(parts, a, true).await
    }

    #[tool(
        description = "Remove recipes from a cookbook by taking the cookbook's tags off them. The recipes themselves are kept.",
        annotations(title = "Remove recipes from cookbook", read_only_hint = false, destructive_hint = false, idempotent_hint = true)
    )]
    async fn remove_from_cookbook(&self, Extension(parts): Extension<Parts>, Parameters(a): Parameters<CookbookRecipesArgs>) -> ToolResult {
        self.cookbook_membership(parts, a, false).await
    }
}

impl Recipes {
    /// Shared body of add_to_cookbook / remove_from_cookbook: tag or untag each recipe with the cookbook's tag(s).
    async fn cookbook_membership(&self, parts: Parts, a: CookbookRecipesArgs, add: bool) -> ToolResult {
        let m = try_tool!(self.me(&parts));
        if a.slugs.is_empty() || a.slugs.len() > 50 {
            return tool_err("pass between 1 and 50 recipe slugs");
        }
        let cb = try_tool!(m.cookbook(&a.cookbook).await);
        let f = CookbookFilter::of(&cb);
        let name = cb["name"].as_str().unwrap_or_default().to_owned();
        if !f.simple || f.tags.is_empty() {
            return tool_err(format!(
                "{name:?} doesn't select on a tag, so recipes can't be added or removed one by one; \
                 change the recipes' categories, or give the cookbook a tag with update_cookbook"
            ));
        }
        let all_tags = try_tool!(m.organizer_list("tags").await);
        let Some(tag) = all_tags.iter().find(|t| t["id"].as_str() == Some(f.tags[0].as_str())).cloned() else {
            return tool_err(format!("the tag {name:?} selects on no longer exists; fix it with update_cookbook"));
        };
        let mut results = vec![];
        for raw in &a.slugs {
            let slug = match check_slug(raw) {
                Ok(s) => s.to_owned(),
                Err(e) => {
                    results.push(json!({ "slug": raw, "error": e }));
                    continue;
                }
            };
            let r = match m.fetch(&slug).await {
                Ok(r) => r,
                Err(e) => {
                    results.push(json!({ "slug": slug, "error": e }));
                    continue;
                }
            };
            let current = r["tags"].as_array().cloned().unwrap_or_default();
            let has_tag = current.iter().any(|t| t["id"].as_str().is_some_and(|id| f.tags.iter().any(|x| x == id)));
            let via_category = ids(&r["recipeCategory"]).iter().any(|c| f.categories.contains(c));
            let new_tags: Vec<Value> = if add {
                if has_tag || via_category {
                    results.push(json!({ "slug": slug, "result": "already in the cookbook" }));
                    continue;
                }
                current.iter().cloned().chain([tag.clone()]).collect()
            } else {
                if !has_tag {
                    results.push(json!({ "slug": slug, "result": if via_category { "in the cookbook through its category, not a tag; change the recipe's categories" } else { "wasn't in the cookbook" } }));
                    continue;
                }
                current.iter().filter(|t| !t["id"].as_str().is_some_and(|id| f.tags.iter().any(|x| x == id))).cloned().collect()
            };
            match m.call(Method::PATCH, &format!("/api/recipes/{slug}"), &[], Some(json!({ "tags": new_tags }))).await {
                Ok(_) => {
                    tracing::info!(user = m.user, slug, cookbook = cb["slug"].as_str().unwrap_or_default(),
                                   "{} cookbook", if add { "added recipe to" } else { "removed recipe from" });
                    let mut done = json!({ "slug": slug, "result": if add { "added" } else { "removed" }, "url": m.link(&slug) });
                    if !add && via_category {
                        done["note"] = json!("still in the cookbook through its category");
                    }
                    results.push(done);
                }
                Err(e) => results.push(json!({ "slug": slug, "error": e })),
            }
        }
        ok_json(json!({
            "cookbook": name,
            "url": format!("{}/g/{}/cookbooks/{}", self.mealie.public_url, self.mealie.group_slug, cb["slug"].as_str().unwrap_or_default()),
            "results": results,
        }))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Recipes {
    fn get_info(&self) -> ServerInfo {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")).with_title("Recipes (Mealie)"))
            .with_instructions(
                "Cole's recipe library (Mealie). Search before creating to avoid duplicates, reuse existing tag and \
                 category names (list_tags_and_categories), and always share the recipe link after saving. \
                 Put calories and macros in the nutrition fields (per serving), not in notes. For photos, use \
                 set_recipe_image with a public image URL, or create_image_upload_link for the user's own photo. \
                 Cookbooks are tag-based collections: create_cookbook, then add_to_cookbook to put recipes in. \
                 Never delete without the user's explicit request.",
            )
    }
}

// ---------------------------------------------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------------------------------------------

fn healthcheck() -> anyhow::Result<()> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect_timeout(&"127.0.0.1:8080".parse()?, Duration::from_secs(3))?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    let mut buf = String::new();
    s.read_to_string(&mut buf)?;
    anyhow::ensure!(buf.starts_with("HTTP/1.1 200") || buf.starts_with("HTTP/1.0 200"), "unhealthy");
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().any(|a| a == "--healthcheck") {
        return healthcheck();
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,rmcp=warn".into()),
        )
        .with_ansi(false) // plain text for journald/Wazuh
        .init();

    let env = |k: &str| std::env::var(k).with_context(|| format!("{k} is not set"));
    let public_url = env("RECIPES_BASE_URL")?.trim_end_matches('/').to_owned();
    let allowed_hosts: Vec<String> = env("MCP_ALLOWED_HOSTS")?
        .split(',')
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .collect();
    let http = reqwest::Client::builder().timeout(Duration::from_secs(60)).build()?;

    let auth = Arc::new(auth::Auth::new(
        env("MCP_OIDC_ISSUER")?.trim_end_matches('/').to_owned(),
        env("MCP_OIDC_JWKS_URL")?,
        std::env::var("MCP_AUDIENCE").unwrap_or_else(|_| "recipes-mcp".into()),
        std::env::var("MCP_ALLOWED_ROLES")
            .unwrap_or_else(|_| "mealie-users,mealie-admins".into())
            .split(',')
            .map(|r| r.trim().to_owned())
            .collect(),
        format!("{public_url}/mcp"),
        http.clone(),
    ));

    let mealie = Arc::new(Mealie {
        http,
        base: Url::parse(&std::env::var("MEALIE_URL").unwrap_or_else(|_| "http://mealie:9000".into()))?,
        proxy_secret: {
            let s = env("MEALIE_REVERSE_PROXY_SECRET")?;
            anyhow::ensure!(s.len() >= 32, "MEALIE_REVERSE_PROXY_SECRET is too short");
            s
        },
        public_url,
        group_slug: std::env::var("MEALIE_GROUP_SLUG").unwrap_or_else(|_| "home".into()),
        sessions: Mutex::new(HashMap::new()),
    });

    let ct = CancellationToken::new();
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(allowed_hosts)
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_cancellation_token(ct.child_token());
    let uploads = Arc::new(upload::Uploads::default());
    let (m, u) = (mealie.clone(), uploads.clone());
    let service = StreamableHttpService::new(
        move || Ok(Recipes::new(m.clone(), u.clone())),
        LocalSessionManager::default().into(),
        config,
    );

    let mcp = axum::Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn_with_state(auth.clone(), auth::require_auth));
    let app = axum::Router::new()
        .route("/.well-known/oauth-protected-resource", get(auth::protected_resource_metadata))
        .route("/.well-known/oauth-protected-resource/mcp", get(auth::protected_resource_metadata))
        .with_state(auth)
        .merge(mcp)
        // Photo upload pages: outside the OAuth layer (opened in the user's browser); the one-time token is the credential.
        .merge(upload::router(upload::UploadState { mealie: mealie.clone(), uploads }))
        .route("/healthz", get(|| async { "ok" }))
        .fallback(|| async { StatusCode::NOT_FOUND });

    let listener = tokio::net::TcpListener::bind(LISTEN).await?;
    tracing::info!("recipes-mcp listening on {LISTEN}");
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            ct.cancel();
        })
        .await?;
    Ok(())
}
