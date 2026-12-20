//! HTTP layer: routes, handlers and server-rendered pages (Hungarian UI, no JavaScript).

use crate::auth::{self, Identity, Limiter, Sessions};
use crate::form::FormValues;
use crate::model::*;
use crate::scheduler::{self, SharedState};
use crate::store;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router, extract::FromRequestParts};
use chrono_tz::Tz;
use maud::{DOCTYPE, Html, html};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const COOKIE: &str = "sb_session";
const MAX_UPLOAD: usize = 10 * 1024 * 1024;

pub struct AppState {
    pub data: Mutex<Data>,
    pub dir: PathBuf,
    pub shared: SharedState,
    pub sessions: Sessions,
    pub limiter: Limiter,
    pub tz: Tz,
    pub secure_cookies: bool,
    pub trust_proxy: bool,
}

pub type S = Arc<AppState>;

impl AppState {
    pub fn new(
        dir: PathBuf,
        tz: Tz,
        secure_cookies: bool,
        trust_proxy: bool,
    ) -> Result<AppState, String> {
        std::fs::create_dir_all(store::sounds_dir(&dir))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        let data = store::load(&dir)?;
        let shared: SharedState = Default::default();
        scheduler::lock(&shared).active = ActiveSchedule::build(&data, &store::sounds_dir(&dir));
        Ok(AppState {
            data: Mutex::new(data),
            dir,
            shared,
            sessions: Sessions::default(),
            limiter: Limiter::default(),
            tz,
            secure_cookies,
            trust_proxy,
        })
    }

    pub fn snapshot(&self) -> Data {
        self.data.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Apply a change, persist it and tell the bell thread. On any failure the
    /// in-memory data is rolled back.
    fn mutate<R>(&self, f: impl FnOnce(&mut Data) -> Result<R, String>) -> Result<R, String> {
        let mut data = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let backup = data.clone();
        let result = match f(&mut data) {
            Ok(r) => r,
            Err(e) => {
                *data = backup;
                return Err(e);
            }
        };
        if let Err(e) = store::save(&self.dir, &data) {
            *data = backup;
            return Err(format!("A mentés sikertelen: {e}"));
        }
        scheduler::lock(&self.shared).active =
            ActiveSchedule::build(&data, &store::sounds_dir(&self.dir));
        Ok(result)
    }

    fn sound_path(&self, sound: &Sound) -> PathBuf {
        store::sounds_dir(&self.dir).join(&sound.file)
    }
}

// ---- auth plumbing ------------------------------------------------------------

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
}

/// Logged-in user. Anyone else is redirected to the login page.
pub struct Authed(pub Identity);

impl FromRequestParts<S> for Authed {
    type Rejection = Redirect;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Redirect> {
        cookie_value(&parts.headers, COOKIE)
            .and_then(|t| state.sessions.lookup(&t))
            .map(Authed)
            .ok_or_else(|| Redirect::to("/login"))
    }
}

fn csrf_ok(id: &Identity, supplied: Option<&String>) -> bool {
    supplied.is_some_and(|s| auth::ct_eq(s, &id.csrf))
}

fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        "Érvénytelen kérés (CSRF). Töltse újra az oldalt, és próbálja újra.",
    )
        .into_response()
}

fn client_ip(parts: &Parts, trust_proxy: bool) -> String {
    if trust_proxy
        && let Some(xff) = parts
            .headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
        && let Some(last) = xff.rsplit(',').next()
    {
        return last.trim().to_string();
    }
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn session_cookie(token: &str, max_age: u64, secure: bool) -> String {
    format!(
        "{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{}",
        if secure { "; Secure" } else { "" }
    )
}

async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    for (k, v) in [
        (
            "content-security-policy",
            "default-src 'none'; style-src 'unsafe-inline'; media-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    res
}

// ---- views --------------------------------------------------------------------

const CSS: &str = "
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#2b2b2b;color:#eee;font:16px/1.45 system-ui,sans-serif}
header{background:#1f1f1f;padding:.6rem 1rem;display:flex;flex-wrap:wrap;gap:1rem;align-items:center}
header a{color:#eee;text-decoration:none;padding:.25rem .5rem;border-radius:4px}
header a.on{background:#444}
header .sp{flex:1}
main{max-width:60rem;margin:0 auto;padding:1rem}
h1{font-size:1.5rem;margin:.2rem 0 1rem}
h2{font-size:1.15rem;margin:1.5rem 0 .5rem}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #444;vertical-align:middle}
button,.btn{font:inherit;border:0;border-radius:4px;padding:.4rem .8rem;cursor:pointer;background:#555;color:#fff;text-decoration:none;display:inline-block}
button.green,.btn.green{background:#007e00}
button.amber{background:#ffc500;color:#000}
button.red,.btn.red{background:#c00000}
button[disabled]{opacity:.4;cursor:not-allowed}
input,select{font:inherit;background:#111;color:#eee;border:1px solid #555;border-radius:4px;padding:.35rem .5rem}
input.t{width:6.5rem}
form.inline{display:inline}
.row{display:flex;gap:.6rem;flex-wrap:wrap;align-items:center;margin:.5rem 0}
.flash{background:#1d4d1d;padding:.5rem .8rem;border-radius:4px;margin-bottom:1rem}
.err{background:#5a1a1a;padding:.5rem .8rem;border-radius:4px;margin:.5rem 0}
.warn{background:#5a4a00;padding:.5rem .8rem;border-radius:4px;margin:.5rem 0}
.pause{color:#ff5555;font-size:1.6rem;font-weight:bold}
.clock{font-size:2rem;font-weight:bold}
.muted{color:#999}
.badge{background:#007e00;border-radius:4px;padding:0 .4rem;font-size:.8rem}
.card{background:#333;border-radius:6px;padding:1rem;max-width:24rem;margin:3rem auto}
label{display:block;margin:.5rem 0 .2rem}
audio{height:2rem;vertical-align:middle}
";

fn flash_text(code: &str) -> Option<&'static str> {
    Some(match code {
        "created" => "A csengetési rend létrejött.",
        "saved" => "Mentve.",
        "copied" => "Másolat létrehozva – itt szerkesztheti.",
        "deleted" => "Törölve.",
        "activated" => "A csengetési rend érvénybe lépett.",
        "paused" => "A csengetés szünetel.",
        "resumed" => "A csengetés újra működik.",
        "uploaded" => "A hangfájl feltöltve.",
        "sound_deleted" => "A hangfájl törölve.",
        "test" => "Lejátszás elindítva a szerveren.",
        _ => return None,
    })
}

fn layout(title: &str, who: Option<&Identity>, nav: &str, flash: Option<&str>, body: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="hu" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " – Csengető" }
                style { (maud::Html::from_already_escaped(CSS.to_string())) }
            }
            body {
                @if let Some(id) = who {
                    header {
                        @for (key, href, label) in [("home", "/", "Főoldal"), ("schedules", "/schedules", "Csengetési rendek"), ("sounds", "/sounds", "Hangok")] {
                            a href=(href) class=(if key == nav { "on" } else { "" }) { (label) }
                        }
                        span class="sp" {}
                        span class="muted" { (id.user) }
                        form class="inline" method="post" action="/logout" {
                            (csrf_field(id))
                            button type="submit" { "Kilépés" }
                        }
                    }
                }
                main {
                    @if let Some(code) = flash && let Some(text) = flash_text(code) {
                        div class="flash" { (text) }
                    }
                    (body)
                }
            }
        }
    }
}

fn csrf_field(id: &Identity) -> Html {
    html! { input type="hidden" name="csrf" value=(id.csrf); }
}

/// A small POST-only form with one button (and optional hidden fields).
fn post_button(
    id: &Identity,
    action: &str,
    fields: &[(&str, &str)],
    label: &str,
    class: &str,
    enabled: bool,
) -> Html {
    html! {
        form class="inline" method="post" action=(action) {
            (csrf_field(id))
            @for (k, v) in fields { input type="hidden" name=(k) value=(v); }
            button type="submit" class=(class) disabled[!enabled] { (label) }
        }
    }
}

fn lessons_table(s: &Schedule) -> Html {
    html! {
        table {
            thead { tr { th { "Óra" } th { "Jelző csengetés" } th { "Becsengetés" } th { "Kicsengetés" } } }
            tbody {
                @for (i, l) in s.lessons.iter().enumerate() {
                    tr { td { (i + 1) "." } td { (l.jelzo) } td { (l.becsengetes) } td { (l.kicsengetes) } }
                }
            }
        }
    }
}

fn login_page(error: Option<&str>) -> Html {
    layout(
        "Belépés",
        None,
        "",
        None,
        html! {
            div class="card" {
                h1 { "Csengető – belépés" }
                @if let Some(e) = error { div class="err" { (e) } }
                form method="post" action="/login" {
                    label for="u" { "Felhasználónév" }
                    input id="u" name="username" autocomplete="username" required autofocus;
                    label for="p" { "Jelszó" }
                    input id="p" name="password" type="password" autocomplete="current-password" required;
                    div class="row" { button class="green" type="submit" { "Belépés" } }
                }
            }
        },
    )
}

// ---- handlers: login / logout ---------------------------------------------------

async fn login_get(State(s): State<S>, parts: Parts) -> Response {
    if cookie_value(&parts.headers, COOKIE)
        .and_then(|t| s.sessions.lookup(&t))
        .is_some()
    {
        return Redirect::to("/").into_response();
    }
    login_page(None).into_response()
}

async fn login_post(
    State(s): State<S>,
    parts: Parts,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let username = f
        .get("username")
        .map(|u| u.trim().to_string())
        .unwrap_or_default();
    let password = f.get("password").cloned().unwrap_or_default();
    let key = format!("{}|{}", client_ip(&parts, s.trust_proxy), username);
    if s.limiter.blocked(&key) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            login_page(Some(
                "Túl sok sikertelen próbálkozás. Próbálja újra 5 perc múlva.",
            )),
        )
            .into_response();
    }
    let dir = s.dir.clone();
    let uname = username.clone();
    let ok = tokio::task::spawn_blocking(move || auth::check_login(&dir, &uname, &password))
        .await
        .unwrap_or(false);
    if !ok {
        s.limiter.failure(&key);
        eprintln!("sikertelen belépés: {key}");
        return (
            StatusCode::UNAUTHORIZED,
            login_page(Some("Hibás felhasználónév vagy jelszó.")),
        )
            .into_response();
    }
    s.limiter.success(&key);
    let (token, _) = s.sessions.create(&username, auth::SESSION_TTL);
    let mut res = Redirect::to("/").into_response();
    if let Ok(v) = HeaderValue::from_str(&session_cookie(
        &token,
        auth::SESSION_TTL.as_secs(),
        s.secure_cookies,
    )) {
        res.headers_mut().insert(header::SET_COOKIE, v);
    }
    res
}

async fn logout(
    State(s): State<S>,
    Authed(id): Authed,
    parts: Parts,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if !csrf_ok(&id, f.get("csrf")) {
        return forbidden();
    }
    if let Some(t) = cookie_value(&parts.headers, COOKIE) {
        s.sessions.remove(&t);
    }
    let mut res = Redirect::to("/login").into_response();
    if let Ok(v) = HeaderValue::from_str(&session_cookie("", 0, s.secure_cookies)) {
        res.headers_mut().insert(header::SET_COOKIE, v);
    }
    res
}

// ---- handlers: dashboard --------------------------------------------------------

type Q = Query<HashMap<String, String>>;

async fn dashboard(State(s): State<S>, Authed(id): Authed, Query(q): Q) -> Html {
    let data = s.snapshot();
    let (paused, last_error) = {
        let sh = scheduler::lock(&s.shared);
        (sh.paused, sh.last_error.clone())
    };
    let now = scheduler::now_in(s.tz);
    let weekend = !scheduler::is_school_day(chrono::Datelike::weekday(&now));
    let cur = data.current_schedule();
    layout("Főoldal", Some(&id), "home", q.get("m").map(String::as_str), html! {
        meta http-equiv="refresh" content="15";
        h1 { "Csengető" }
        div class="clock" { (now.format("%H:%M:%S")) " " span class="muted" style="font-size:1rem" { "(" (s.tz.name()) ")" } }
        @if weekend { div class="warn" { "Ma hétvége van – a csengő hétfőtől péntekig szólal meg." } }
        @if paused { div class="pause" { "CSENGETÉS SZÜNETEL!" } }
        @if let Some(e) = &last_error { div class="err" { "Hangszóró hiba: " (e) } }
        h2 { "Jelenlegi csengetés" }
        @if data.schedules.is_empty() {
            p { "Még nincs csengetési rend. " a href="/schedules/new" { "Hozzon létre egyet." } }
        } @else {
            form method="post" action="/activate" class="row" {
                (csrf_field(&id))
                select name="id" {
                    @if cur.is_none() { option value="" selected { "— nincs kiválasztva —" } }
                    @for sch in &data.schedules {
                        option value=(sch.id) selected[cur.is_some_and(|c| c.id == sch.id)] { (sch.title) }
                    }
                }
                button class="green" type="submit" { "Aktiválás" }
            }
        }
        div class="row" {
            (post_button(&id, "/pause", &[], if paused { "Folytatás" } else { "Szünet" }, "amber", true))
            a class="btn" href="/schedules/new" { "Új csengetési rend" }
        }
        @if let Some(c) = cur {
            (lessons_table(c))
            h2 { "Hangpróba (a szerveren szólal meg)" }
            div class="row" {
                @for bell in Bell::ALL {
                    @if let Some(sid) = c.sounds.get(bell) {
                        (post_button(&id, &format!("/sounds/{sid}/test"), &[], &format!("▶ {}", bell.label()), "", true))
                    }
                }
            }
        }
    })
}

async fn toggle_pause(
    State(s): State<S>,
    Authed(id): Authed,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if !csrf_ok(&id, f.get("csrf")) {
        return forbidden();
    }
    let paused = {
        let mut sh = scheduler::lock(&s.shared);
        sh.paused = !sh.paused;
        sh.paused
    };
    Redirect::to(if paused { "/?m=paused" } else { "/?m=resumed" }).into_response()
}

async fn activate(
    State(s): State<S>,
    Authed(id): Authed,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if !csrf_ok(&id, f.get("csrf")) {
        return forbidden();
    }
    let target = f.get("id").cloned().unwrap_or_default();
    let r = s.mutate(|d| {
        if d.schedule(&target).is_none() {
            return Err("Nincs ilyen csengetési rend.".to_string());
        }
        d.current = Some(target.clone());
        Ok(())
    });
    match r {
        Ok(()) => Redirect::to("/?m=activated").into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, error_page(&id, &e)).into_response(),
    }
}

fn error_page(id: &Identity, msg: &str) -> Html {
    layout(
        "Hiba",
        Some(id),
        "",
        None,
        html! {
            h1 { "Hiba" }
            div class="err" { (msg) }
            p { a class="btn" href="/" { "Vissza a főoldalra" } }
        },
    )
}

// ---- handlers: schedules --------------------------------------------------------

async fn schedules_list(State(s): State<S>, Authed(id): Authed, Query(q): Q) -> Html {
    let data = s.snapshot();
    layout(
        "Csengetési rendek",
        Some(&id),
        "schedules",
        q.get("m").map(String::as_str),
        html! {
            h1 { "Csengetési rendek" }
            p { a class="btn green" href="/schedules/new" { "Új csengetési rend" } }
            @if data.schedules.is_empty() {
                p class="muted" { "Még nincs csengetési rend." }
            } @else {
                table {
                    thead { tr { th { "Név" } th { "Műveletek" } } }
                    tbody {
                        @for sch in &data.schedules {
                            @let is_cur = data.current.as_deref() == Some(sch.id.as_str());
                            tr {
                                td { (sch.title) @if is_cur { " " span class="badge" { "aktív" } } }
                                td {
                                    div class="row" {
                                        (post_button(&id, "/activate", &[("id", &sch.id)], "Aktiválás", "green", !is_cur))
                                        a class="btn" href=(format!("/schedules/{}/edit", sch.id)) { "Szerkesztés" }
                                        (post_button(&id, &format!("/schedules/{}/copy", sch.id), &[], "Másolás", "", true))
                                        a class="btn red" href=(format!("/schedules/{}/delete", sch.id)) { "Törlés" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    )
}

fn schedule_form_page(
    id: &Identity,
    data: &Data,
    v: &FormValues,
    action: &str,
    heading: &str,
    error: Option<&str>,
) -> Html {
    layout(
        heading,
        Some(id),
        "schedules",
        None,
        html! {
            h1 { (heading) }
            @if let Some(e) = error { div class="err" { (e) } }
            @if data.sounds.is_empty() {
                div class="warn" { "Még nincs feltöltött hangfájl. " a href="/sounds" style="color:#ffc500" { "Töltsön fel hangokat" } " a csengetési rend mentése előtt." }
            }
            form method="post" action=(action) {
                (csrf_field(id))
                label for="title" { "Csengetési rend neve" }
                input id="title" name="title" value=(v.title) maxlength="80" required;
                h2 { "Hangok" }
                div class="row" {
                    @for bell in Bell::ALL {
                        div {
                            label for=(format!("sound_{}", bell.index())) { (bell.label()) }
                            select id=(format!("sound_{}", bell.index())) name=(format!("sound_{}", bell.index())) {
                                option value="" selected[v.sounds[bell.index()].is_empty()] { "— válasszon —" }
                                @for snd in &data.sounds {
                                    option value=(snd.id) selected[v.sounds[bell.index()] == snd.id] { (snd.name) }
                                }
                            }
                        }
                    }
                }
                h2 { "Időpontok (ÓÓ:PP, üresen hagyva nem szól)" }
                table {
                    thead { tr { th { "Óra" } th { "Jelző" } th { "Becsengetés" } th { "Kicsengetés" } } }
                    tbody {
                        @for (i, row) in v.times.iter().enumerate() {
                            tr {
                                td { (i + 1) "." }
                                @for k in 0..3 {
                                    td { input class="t" name=(format!("t{i}_{k}")) value=(row[k]) placeholder="ÓÓ:PP" inputmode="numeric" maxlength="5" aria-label=(format!("{}. óra, {}", i + 1, Bell::ALL[k].label())); }
                                }
                            }
                        }
                    }
                }
                div class="row" {
                    button class="green" type="submit" { "Mentés" }
                    a class="btn" href="/schedules" { "Mégse" }
                }
            }
        },
    )
}

async fn schedule_new(State(s): State<S>, Authed(id): Authed) -> Html {
    schedule_form_page(
        &id,
        &s.snapshot(),
        &FormValues::default(),
        "/schedules",
        "Új csengetési rend",
        None,
    )
}

async fn schedule_create(
    State(s): State<S>,
    Authed(id): Authed,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if !csrf_ok(&id, f.get("csrf")) {
        return forbidden();
    }
    let values = FormValues::from_map(&f);
    let result = s.mutate(|d| {
        let (title, sounds, lessons) = values.validate(d, None)?;
        let sid = random_hex(8);
        d.schedules.push(Schedule {
            id: sid.clone(),
            title,
            sounds,
            lessons,
        });
        if d.current.is_none() {
            d.current = Some(sid);
        }
        Ok(())
    });
    match result {
        Ok(()) => Redirect::to("/schedules?m=created").into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            schedule_form_page(
                &id,
                &s.snapshot(),
                &values,
                "/schedules",
                "Új csengetési rend",
                Some(&e),
            ),
        )
            .into_response(),
    }
}

async fn schedule_edit(
    State(s): State<S>,
    Authed(id): Authed,
    Path(sid): Path<String>,
    Query(q): Q,
) -> Response {
    let data = s.snapshot();
    let Some(sch) = data.schedule(&sid) else {
        return not_found(&id);
    };
    let mut page = schedule_form_page(
        &id,
        &data,
        &FormValues::from_schedule(sch),
        &format!("/schedules/{sid}"),
        &format!("Szerkesztés: {}", sch.title),
        None,
    );
    if let Some(text) = q.get("m").and_then(|c| flash_text(c)) {
        page = layout(
            "Szerkesztés",
            Some(&id),
            "schedules",
            None,
            html! { div class="flash" { (text) } (page) },
        );
    }
    page.into_response()
}

async fn schedule_update(
    State(s): State<S>,
    Authed(id): Authed,
    Path(sid): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if !csrf_ok(&id, f.get("csrf")) {
        return forbidden();
    }
    let values = FormValues::from_map(&f);
    let result = s.mutate(|d| {
        let (title, sounds, lessons) = values.validate(d, Some(&sid))?;
        let sch = d
            .schedules
            .iter_mut()
            .find(|x| x.id == sid)
            .ok_or_else(|| "Nincs ilyen csengetési rend.".to_string())?;
        sch.title = title;
        sch.sounds = sounds;
        sch.lessons = lessons;
        Ok(())
    });
    match result {
        Ok(()) => Redirect::to("/schedules?m=saved").into_response(),
        Err(e) => {
            let data = s.snapshot();
            if data.schedule(&sid).is_none() {
                return not_found(&id);
            }
            (
                StatusCode::BAD_REQUEST,
                schedule_form_page(
                    &id,
                    &data,
                    &values,
                    &format!("/schedules/{sid}"),
                    "Szerkesztés",
                    Some(&e),
                ),
            )
                .into_response()
        }
    }
}

async fn schedule_copy(
    State(s): State<S>,
    Authed(id): Authed,
    Path(sid): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if !csrf_ok(&id, f.get("csrf")) {
        return forbidden();
    }
    let result = s.mutate(|d| {
        let src = d
            .schedule(&sid)
            .cloned()
            .ok_or_else(|| "Nincs ilyen csengetési rend.".to_string())?;
        let new_id = random_hex(8);
        let title = d.unique_title(&format!("{} – másolat", src.title));
        d.schedules.push(Schedule {
            id: new_id.clone(),
            title,
            ..src
        });
        Ok(new_id)
    });
    match result {
        Ok(new_id) => Redirect::to(&format!("/schedules/{new_id}/edit?m=copied")).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, error_page(&id, &e)).into_response(),
    }
}

async fn schedule_delete_confirm(
    State(s): State<S>,
    Authed(id): Authed,
    Path(sid): Path<String>,
) -> Response {
    let data = s.snapshot();
    let Some(sch) = data.schedule(&sid) else {
        return not_found(&id);
    };
    layout("Törlés", Some(&id), "schedules", None, html! {
        h1 { "Biztosan törli?" }
        p { "A(z) " strong { (sch.title) } " csengetési rend véglegesen törlődik." }
        @if data.current.as_deref() == Some(sch.id.as_str()) {
            div class="warn" { "Ez a jelenleg aktív csengetési rend – törlés után nem lesz aktív rend." }
        }
        div class="row" {
            (post_button(&id, &format!("/schedules/{sid}/delete"), &[], "Törlés", "red", true))
            a class="btn" href="/schedules" { "Mégse" }
        }
    }).into_response()
}

async fn schedule_delete(
    State(s): State<S>,
    Authed(id): Authed,
    Path(sid): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if !csrf_ok(&id, f.get("csrf")) {
        return forbidden();
    }
    let result = s.mutate(|d| {
        let pos = d
            .schedules
            .iter()
            .position(|x| x.id == sid)
            .ok_or_else(|| "Nincs ilyen csengetési rend.".to_string())?;
        d.schedules.remove(pos);
        if d.current.as_deref() == Some(sid.as_str()) {
            d.current = d.schedules.first().map(|x| x.id.clone());
        }
        Ok(())
    });
    match result {
        Ok(()) => Redirect::to("/schedules?m=deleted").into_response(),
        Err(e) => (StatusCode::NOT_FOUND, error_page(&id, &e)).into_response(),
    }
}

fn not_found(id: &Identity) -> Response {
    (StatusCode::NOT_FOUND, error_page(id, "Nem található.")).into_response()
}

// ---- handlers: sounds -----------------------------------------------------------

fn sounds_page(id: &Identity, data: &Data, flash: Option<&str>, error: Option<&str>) -> Html {
    layout(
        "Hangok",
        Some(id),
        "sounds",
        flash,
        html! {
            h1 { "Hangok" }
            @if let Some(e) = error { div class="err" { (e) } }
            @if data.sounds.is_empty() {
                p class="muted" { "Még nincs feltöltött hangfájl." }
            } @else {
                table {
                    thead { tr { th { "Név" } th { "Meghallgatás" } th { "Használja" } th { "Műveletek" } } }
                    tbody {
                        @for snd in &data.sounds {
                            @let uses = data.sound_uses(&snd.id);
                            tr {
                                td { (snd.name) }
                                td { audio controls preload="none" src=(format!("/sounds/{}/file", snd.id)) {} }
                                td { (uses) " rend" }
                                td {
                                    div class="row" {
                                        (post_button(id, &format!("/sounds/{}/test", snd.id), &[], "▶ Szerveren", "", true))
                                        (post_button(id, &format!("/sounds/{}/delete", snd.id), &[], "Törlés", "red", uses == 0))
                                    }
                                }
                            }
                        }
                    }
                }
            }
            h2 { "Új hangfájl feltöltése (MP3 vagy WAV, legfeljebb 10 MB)" }
            form method="post" action="/sounds" enctype="multipart/form-data" {
                (csrf_field(id))
                label for="name" { "Név (nem kötelező)" }
                input id="name" name="name" maxlength="80";
                label for="file" { "Fájl" }
                input id="file" name="file" type="file" accept=".mp3,.wav,audio/mpeg,audio/wav" required;
                div class="row" { button class="green" type="submit" { "Feltöltés" } }
            }
        },
    )
}

async fn sounds_list(State(s): State<S>, Authed(id): Authed, Query(q): Q) -> Html {
    sounds_page(&id, &s.snapshot(), q.get("m").map(String::as_str), None)
}

/// Detect the audio format from the file's first bytes (never trust the extension).
fn sniff_audio(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() > 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        Some("wav")
    } else if bytes.starts_with(b"ID3")
        || (bytes.len() > 2 && bytes[0] == 0xFF && bytes[1] & 0xE0 == 0xE0)
    {
        Some("mp3")
    } else {
        None
    }
}

fn clean_name(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let name: String = cleaned.trim().chars().take(80).collect();
    if name.is_empty() {
        "Hang".to_string()
    } else {
        name
    }
}

async fn sound_upload(State(s): State<S>, Authed(id): Authed, mut mp: Multipart) -> Response {
    let (mut csrf, mut name, mut file) = (
        None::<String>,
        None::<String>,
        None::<(Option<String>, Vec<u8>)>,
    );
    loop {
        match mp.next_field().await {
            Ok(Some(field)) => match field.name().unwrap_or("") {
                "csrf" => csrf = field.text().await.ok(),
                "name" => name = field.text().await.ok(),
                "file" => {
                    let fname = field.file_name().map(str::to_string);
                    match field.bytes().await {
                        Ok(b) => file = Some((fname, b.to_vec())),
                        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, sounds_page(&id, &s.snapshot(), None, Some("A fájl túl nagy vagy a feltöltés megszakadt (legfeljebb 10 MB)."))).into_response(),
                    }
                }
                _ => {}
            },
            Ok(None) => break,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    sounds_page(&id, &s.snapshot(), None, Some("A feltöltés nem olvasható.")),
                )
                    .into_response();
            }
        }
    }
    if !csrf_ok(&id, csrf.as_ref()) {
        return forbidden();
    }
    let fail = |msg: &str| {
        (
            StatusCode::BAD_REQUEST,
            sounds_page(&id, &s.snapshot(), None, Some(msg)),
        )
            .into_response()
    };
    let Some((fname, bytes)) = file.filter(|(_, b)| !b.is_empty()) else {
        return fail("Nincs kiválasztva fájl.");
    };
    let Some(ext) = sniff_audio(&bytes) else {
        return fail("Csak MP3 és WAV fájl tölthető fel.");
    };
    if rodio::Decoder::new(std::io::Cursor::new(bytes.clone())).is_err() {
        return fail("A fájl nem játszható le (sérült vagy nem támogatott formátum).");
    }
    let display = clean_name(
        &name
            .filter(|n| !n.trim().is_empty())
            .or_else(|| {
                fname.map(|f| {
                    let base = f.rsplit(['/', '\\']).next().unwrap_or(&f).to_string();
                    base.rsplit_once('.')
                        .map(|(a, _)| a.to_string())
                        .unwrap_or(base)
                })
            })
            .unwrap_or_default(),
    );
    let sid = random_hex(8);
    let file_name = format!("{sid}.{ext}");
    let path = store::sounds_dir(&s.dir).join(&file_name);
    if let Err(e) = tokio::fs::write(&path, &bytes).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            sounds_page(
                &id,
                &s.snapshot(),
                None,
                Some(&format!("A fájl mentése sikertelen: {e}")),
            ),
        )
            .into_response();
    }
    let sound = Sound {
        id: sid,
        name: display,
        file: file_name,
    };
    match s.mutate(|d| {
        d.sounds.push(sound);
        Ok(())
    }) {
        Ok(()) => Redirect::to("/sounds?m=uploaded").into_response(),
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                sounds_page(&id, &s.snapshot(), None, Some(&e)),
            )
                .into_response()
        }
    }
}

async fn sound_file(State(s): State<S>, Authed(_): Authed, Path(sid): Path<String>) -> Response {
    let Some(sound) = s.snapshot().sound(&sid).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(bytes) = tokio::fs::read(s.sound_path(&sound)).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let ctype = if sound.file.ends_with(".wav") {
        "audio/wav"
    } else {
        "audio/mpeg"
    };
    ([(header::CONTENT_TYPE, ctype)], bytes).into_response()
}

async fn sound_test(
    State(s): State<S>,
    Authed(id): Authed,
    Path(sid): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if !csrf_ok(&id, f.get("csrf")) {
        return forbidden();
    }
    let Some(sound) = s.snapshot().sound(&sid).cloned() else {
        return not_found(&id);
    };
    {
        let mut sh = scheduler::lock(&s.shared);
        sh.test_request = Some(s.sound_path(&sound));
        sh.last_error = None;
    }
    Redirect::to("/?m=test").into_response()
}

async fn sound_delete(
    State(s): State<S>,
    Authed(id): Authed,
    Path(sid): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if !csrf_ok(&id, f.get("csrf")) {
        return forbidden();
    }
    let result = s.mutate(|d| {
        let pos = d
            .sounds
            .iter()
            .position(|x| x.id == sid)
            .ok_or_else(|| "Nincs ilyen hangfájl.".to_string())?;
        if d.sound_uses(&sid) > 0 {
            return Err(
                "A hangfájl használatban van egy csengetési rendben, ezért nem törölhető."
                    .to_string(),
            );
        }
        Ok(d.sounds.remove(pos))
    });
    match result {
        Ok(sound) => {
            let _ = std::fs::remove_file(s.sound_path(&sound));
            Redirect::to("/sounds?m=sound_deleted").into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            sounds_page(&id, &s.snapshot(), None, Some(&e)),
        )
            .into_response(),
    }
}

// ---- router ---------------------------------------------------------------------

pub fn router(state: S) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/login", get(login_get).post(login_post))
        .route("/logout", post(logout))
        .route("/pause", post(toggle_pause))
        .route("/activate", post(activate))
        .route("/schedules", get(schedules_list).post(schedule_create))
        .route("/schedules/new", get(schedule_new))
        .route("/schedules/{id}", post(schedule_update))
        .route("/schedules/{id}/edit", get(schedule_edit))
        .route("/schedules/{id}/copy", post(schedule_copy))
        .route(
            "/schedules/{id}/delete",
            get(schedule_delete_confirm).post(schedule_delete),
        )
        .route(
            "/sounds",
            get(sounds_list)
                .post(sound_upload)
                .layer(DefaultBodyLimit::max(MAX_UPLOAD + 64 * 1024)),
        )
        .route("/sounds/{id}/file", get(sound_file))
        .route("/sounds/{id}/test", post(sound_test))
        .route("/sounds/{id}/delete", post(sound_delete))
        .layer(axum::middleware::map_response(security_headers))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    const PW: &str = "test password 123";

    struct Client {
        app: Router,
        state: S,
        cookie: Option<String>,
        csrf: String,
    }

    struct Resp {
        status: StatusCode,
        headers: HeaderMap,
        body: String,
    }

    impl Resp {
        fn location(&self) -> &str {
            self.headers
                .get("location")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        }
    }

    fn enc(s: &str) -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    }

    fn wav() -> Vec<u8> {
        let samples = 800u32;
        let mut v = Vec::new();
        v.extend(b"RIFF");
        v.extend((36 + samples).to_le_bytes());
        v.extend(b"WAVEfmt ");
        v.extend(16u32.to_le_bytes());
        v.extend(1u16.to_le_bytes()); // PCM
        v.extend(1u16.to_le_bytes()); // mono
        v.extend(8000u32.to_le_bytes());
        v.extend(8000u32.to_le_bytes());
        v.extend(1u16.to_le_bytes());
        v.extend(8u16.to_le_bytes());
        v.extend(b"data");
        v.extend(samples.to_le_bytes());
        v.extend(std::iter::repeat_n(0x80u8, samples as usize));
        v
    }

    impl Client {
        fn new() -> Client {
            let dir = std::env::temp_dir().join(format!(
                "sbweb-http-{}-{}",
                std::process::id(),
                random_hex(4)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            auth::set_password(&dir, "admin", PW).unwrap();
            let state =
                Arc::new(AppState::new(dir, chrono_tz::Europe::Budapest, false, false).unwrap());
            Client {
                app: router(state.clone()),
                state,
                cookie: None,
                csrf: String::new(),
            }
        }

        async fn send(&mut self, mut req: Request<Body>) -> Resp {
            if let Some(c) = &self.cookie {
                req.headers_mut().insert(
                    header::COOKIE,
                    HeaderValue::from_str(&format!("{COOKIE}={c}")).unwrap(),
                );
            }
            let res = self.app.clone().oneshot(req).await.unwrap();
            let (parts, body) = res.into_parts();
            let body =
                String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).into_owned();
            Resp {
                status: parts.status,
                headers: parts.headers,
                body,
            }
        }

        async fn get(&mut self, uri: &str) -> Resp {
            self.send(Request::get(uri).body(Body::empty()).unwrap())
                .await
        }

        async fn post_raw(&mut self, uri: &str, body: String) -> Resp {
            self.send(
                Request::post(uri)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
        }

        /// POST a form with a valid CSRF token.
        async fn post(&mut self, uri: &str, fields: &[(&str, &str)]) -> Resp {
            let mut body = format!("csrf={}", self.csrf);
            for (k, v) in fields {
                body.push_str(&format!("&{}={}", enc(k), enc(v)));
            }
            self.post_raw(uri, body).await
        }

        async fn login(&mut self) {
            let r = self
                .post_raw("/login", format!("username=admin&password={}", enc(PW)))
                .await;
            assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
            let sc = r
                .headers
                .get(header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(
                sc.contains("HttpOnly") && sc.contains("SameSite=Strict"),
                "{sc}"
            );
            self.cookie = Some(
                sc.split(';')
                    .next()
                    .unwrap()
                    .split_once('=')
                    .unwrap()
                    .1
                    .to_string(),
            );
            let home = self.get("/").await;
            assert_eq!(home.status, StatusCode::OK);
            self.csrf = between(&home.body, "name=\"csrf\" value=\"", "\"").to_string();
            assert_eq!(self.csrf.len(), 64);
        }

        async fn upload(&mut self, name: &str, filename: &str, bytes: &[u8], csrf: &str) -> Resp {
            let b = "XBOUNDARYX";
            let mut body: Vec<u8> = Vec::new();
            for (k, v) in [("csrf", csrf), ("name", name)] {
                body.extend(
                    format!("--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                        .as_bytes(),
                );
            }
            body.extend(format!("--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: audio/wav\r\n\r\n").as_bytes());
            body.extend(bytes);
            body.extend(format!("\r\n--{b}--\r\n").as_bytes());
            self.send(
                Request::post("/sounds")
                    .header("content-type", format!("multipart/form-data; boundary={b}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
        }

        async fn add_sound(&mut self, name: &str) -> String {
            let csrf = self.csrf.clone();
            let r = self.upload(name, "x.wav", &wav(), &csrf).await;
            assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
            self.state
                .snapshot()
                .sounds
                .iter()
                .find(|s| s.name == name)
                .unwrap()
                .id
                .clone()
        }
    }

    fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
        let i = s
            .find(a)
            .unwrap_or_else(|| panic!("{a:?} not found in page"))
            + a.len();
        let j = s[i..].find(b).unwrap() + i;
        &s[i..j]
    }

    fn sched_fields<'a>(
        title: &'a str,
        sounds: &'a [String; 3],
        first: [&'a str; 3],
    ) -> Vec<(String, String)> {
        let mut f = vec![("title".to_string(), title.to_string())];
        for (k, s) in sounds.iter().enumerate() {
            f.push((format!("sound_{k}"), s.clone()));
        }
        for (k, t) in first.iter().enumerate() {
            f.push((format!("t0_{k}"), t.to_string()));
        }
        f
    }

    async fn post_sched(c: &mut Client, uri: &str, fields: &[(String, String)]) -> Resp {
        let f: Vec<(&str, &str)> = fields
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        c.post(uri, &f).await
    }

    #[tokio::test]
    async fn requires_login_everywhere() {
        let mut c = Client::new();
        for uri in [
            "/",
            "/schedules",
            "/schedules/new",
            "/sounds",
            "/sounds/x/file",
            "/schedules/x/edit",
            "/schedules/x/delete",
        ] {
            let r = c.get(uri).await;
            assert_eq!(
                (r.status, r.location()),
                (StatusCode::SEE_OTHER, "/login"),
                "GET {uri}"
            );
        }
        for uri in [
            "/pause",
            "/activate",
            "/schedules",
            "/schedules/x",
            "/schedules/x/copy",
            "/schedules/x/delete",
            "/sounds/x/test",
            "/sounds/x/delete",
            "/logout",
        ] {
            let r = c.post_raw(uri, "csrf=abc".into()).await;
            assert_eq!(
                (r.status, r.location()),
                (StatusCode::SEE_OTHER, "/login"),
                "POST {uri}"
            );
        }
        let r = c.upload("n", "a.wav", &wav(), "x").await;
        assert_eq!(r.location(), "/login");
        assert_eq!(c.get("/login").await.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn login_logout_and_throttling() {
        let mut c = Client::new();
        let r = c
            .post_raw("/login", "username=admin&password=wrong".into())
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert!(r.body.contains("Hibás felhasználónév vagy jelszó"));
        assert!(!r.headers.contains_key(header::SET_COOKIE));
        let r = c
            .post_raw("/login", "username=ghost&password=whatever1234".into())
            .await;
        assert_eq!(
            r.status,
            StatusCode::UNAUTHORIZED,
            "unknown user looks the same"
        );

        c.login().await;
        let r = c.post_raw("/pause", "csrf=nope".into()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "bad CSRF token");
        let r = c.post_raw("/pause", String::new()).await;
        assert!(
            r.status == StatusCode::FORBIDDEN
                || r.status == StatusCode::UNPROCESSABLE_ENTITY
                || r.status == StatusCode::BAD_REQUEST
                || r.status == StatusCode::SEE_OTHER
        );
        assert!(
            !scheduler::lock(&c.state.shared).paused,
            "request without a valid CSRF token must not act"
        );

        let old = c.cookie.clone();
        let r = c.post("/logout", &[]).await;
        assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, "/login"));
        assert!(
            r.headers
                .get(header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
        c.cookie = old;
        assert_eq!(c.get("/").await.location(), "/login", "old session is dead");

        // lock-out after repeated failures, even with the right password
        let mut c = Client::new();
        for _ in 0..5 {
            c.post_raw("/login", "username=admin&password=wrong".into())
                .await;
        }
        let r = c
            .post_raw("/login", format!("username=admin&password={}", enc(PW)))
            .await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn security_headers_and_escaping() {
        let mut c = Client::new();
        let r = c.get("/login").await;
        assert!(
            r.headers["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("default-src 'none'")
        );
        assert_eq!(r.headers["x-frame-options"], "DENY");
        assert_eq!(r.headers["cache-control"], "no-store");

        c.login().await;
        let s = c.add_sound("<b>hang</b>").await;
        let sounds = [s.clone(), s.clone(), s.clone()];
        let evil = "<script>alert(1)</script>\"'&";
        let r = post_sched(
            &mut c,
            "/schedules",
            &sched_fields(evil, &sounds, ["07:45", "", ""]),
        )
        .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        for uri in ["/", "/schedules", "/sounds"] {
            let page = c.get(uri).await.body;
            assert!(!page.contains("<script>alert"), "{uri} leaks raw HTML");
            assert!(!page.contains("<b>hang</b>"), "{uri} leaks raw HTML");
        }
        assert!(c.get("/schedules").await.body.contains("&lt;script&gt;"));
    }

    #[tokio::test]
    async fn schedule_lifecycle_create_edit_copy_delete() {
        let mut c = Client::new();
        c.login().await;

        // no sounds yet -> clear error, form values kept
        let none = [String::new(), String::new(), String::new()];
        let r = post_sched(
            &mut c,
            "/schedules",
            &sched_fields("Normál", &none, ["07:45", "", ""]),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(r.body.contains("Nincs kiválasztva"));
        assert!(r.body.contains("value=\"Normál\""), "typed values are kept");

        let sid = c.add_sound("Csengő").await;
        let sounds = [sid.clone(), sid.clone(), sid.clone()];

        let r = post_sched(
            &mut c,
            "/schedules",
            &sched_fields("Normál", &sounds, ["7:45", "7.50", ""]),
        )
        .await;
        assert_eq!(
            (r.status, r.location()),
            (StatusCode::SEE_OTHER, "/schedules?m=created")
        );
        let d = c.state.snapshot();
        assert_eq!(d.schedules.len(), 1);
        assert_eq!(d.schedules[0].lessons[0].jelzo, "07:45", "normalised");
        assert_eq!(
            d.current.as_deref(),
            Some(d.schedules[0].id.as_str()),
            "first schedule becomes active"
        );
        let first = d.schedules[0].id.clone();
        assert_eq!(
            scheduler::lock(&c.state.shared)
                .active
                .as_ref()
                .unwrap()
                .schedule
                .id,
            first,
            "bell thread was informed"
        );

        // invalid time / duplicate title
        let r = post_sched(
            &mut c,
            "/schedules",
            &sched_fields("Más", &sounds, ["25:99", "", ""]),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(r.body.contains("Hibás időpont"));
        let r = post_sched(
            &mut c,
            "/schedules",
            &sched_fields("Normál", &sounds, ["07:45", "", ""]),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(r.body.contains("Már van"));
        assert_eq!(
            c.state.snapshot().schedules.len(),
            1,
            "failed saves change nothing"
        );

        // edit page is prefilled; update works, and keeps own title
        let page = c.get(&format!("/schedules/{first}/edit")).await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.body.contains("value=\"07:45\"") && page.body.contains("value=\"Normál\""));
        let r = post_sched(
            &mut c,
            &format!("/schedules/{first}"),
            &sched_fields("Normál", &sounds, ["08:00", "08:05", "08:50"]),
        )
        .await;
        assert_eq!(
            (r.status, r.location()),
            (StatusCode::SEE_OTHER, "/schedules?m=saved"),
            "{}",
            r.body
        );
        let d = c.state.snapshot();
        assert_eq!(d.schedules[0].lessons[0].kicsengetes, "08:50");
        assert_eq!(
            scheduler::lock(&c.state.shared)
                .active
                .as_ref()
                .unwrap()
                .schedule
                .lessons[0]
                .jelzo,
            "08:00",
            "edit reaches bell thread"
        );
        assert_eq!(
            c.post("/schedules/nope", &[("title", "x")])
                .await
                .status,
            StatusCode::NOT_FOUND
        );

        // copy (twice -> unique titles), copy opens the editor, original untouched
        let r = c.post(&format!("/schedules/{first}/copy"), &[]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
        assert!(r.location().ends_with("/edit?m=copied"), "{}", r.location());
        let copy1 = r.location().split('/').nth(2).unwrap().to_string();
        let page = c.get(r.location()).await;
        assert!(page.body.contains("Normál – másolat") && page.body.contains("Másolat létrehozva"));
        let r2 = c.post(&format!("/schedules/{first}/copy"), &[]).await;
        let copy2 = r2.location().split('/').nth(2).unwrap().to_string();
        let d = c.state.snapshot();
        assert_eq!(d.schedules.len(), 3);
        assert_eq!(d.schedule(&copy1).unwrap().title, "Normál – másolat");
        assert_eq!(d.schedule(&copy2).unwrap().title, "Normál – másolat (2)");
        assert_eq!(
            d.schedule(&copy1).unwrap().lessons,
            d.schedule(&first).unwrap().lessons
        );
        assert_eq!(
            d.current.as_deref(),
            Some(first.as_str()),
            "copying does not change the active schedule"
        );
        assert_eq!(
            c.post("/schedules/nope/copy", &[]).await.status,
            StatusCode::NOT_FOUND
        );

        // editing the copy does not touch the original
        post_sched(
            &mut c,
            &format!("/schedules/{copy1}"),
            &sched_fields("Rövid nap", &sounds, ["09:00", "", ""]),
        )
        .await;
        let d = c.state.snapshot();
        assert_eq!(d.schedule(&copy1).unwrap().title, "Rövid nap");
        assert_eq!(d.schedule(&first).unwrap().title, "Normál");

        // activate
        let r = c.post("/activate", &[("id", &copy1)]).await;
        assert_eq!(r.location(), "/?m=activated");
        assert_eq!(c.state.snapshot().current.as_deref(), Some(copy1.as_str()));
        assert_eq!(
            c.post("/activate", &[("id", "bogus")]).await.status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(c.state.snapshot().current.as_deref(), Some(copy1.as_str()));

        // delete: confirmation page first (GET changes nothing), then POST
        let r = c.get(&format!("/schedules/{copy1}/delete")).await;
        assert!(r.body.contains("Biztosan törli") && r.body.contains("jelenleg aktív"));
        assert_eq!(c.state.snapshot().schedules.len(), 3);
        let r = c.post(&format!("/schedules/{copy1}/delete"), &[]).await;
        assert_eq!(r.location(), "/schedules?m=deleted");
        let d = c.state.snapshot();
        assert_eq!(d.schedules.len(), 2);
        assert_eq!(
            d.current.as_deref(),
            Some(first.as_str()),
            "falls back to the first remaining schedule"
        );
        assert_eq!(
            c.post(&format!("/schedules/{copy1}/delete"), &[])
                .await
                .status,
            StatusCode::NOT_FOUND
        );

        // data survives a restart
        let reloaded = store::load(&c.state.dir).unwrap();
        assert_eq!(reloaded, c.state.snapshot());
    }

    #[tokio::test]
    async fn sounds_upload_validation_playback_and_delete() {
        let mut c = Client::new();
        c.login().await;
        let csrf = c.csrf.clone();

        let r = c
            .upload("x", "evil.mp3", b"this is not audio at all", &csrf)
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(r.body.contains("Csak MP3 és WAV"));
        let mut broken = wav();
        broken.truncate(30);
        assert_eq!(
            c.upload("x", "broken.wav", &broken, &csrf).await.status,
            StatusCode::BAD_REQUEST,
            "truncated wav"
        );
        assert_eq!(
            c.upload("x", "a.wav", &wav(), "wrong-csrf").await.status,
            StatusCode::FORBIDDEN
        );
        assert!(c.state.snapshot().sounds.is_empty());
        assert_eq!(
            std::fs::read_dir(store::sounds_dir(&c.state.dir))
                .unwrap()
                .count(),
            0,
            "nothing written for rejected uploads"
        );

        // a hostile client filename must never reach the file system
        let r = c.upload("", "../../../tmp/pwned.wav", &wav(), &csrf).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
        let d = c.state.snapshot();
        let snd = d.sounds[0].clone();
        assert_eq!(
            snd.name, "pwned",
            "name derived from filename, display only"
        );
        assert!(snd.file.ends_with(".wav") && !snd.file.contains('/') && !snd.file.contains(".."));
        assert!(store::sounds_dir(&c.state.dir).join(&snd.file).exists());

        // streaming (auth'd) and traversal attempts
        let r = c.get(&format!("/sounds/{}/file", snd.id)).await;
        assert_eq!(
            (r.status, r.headers["content-type"].to_str().unwrap()),
            (StatusCode::OK, "audio/wav")
        );
        for bad in ["..%2F..%2Fdata.json", "..%2Fusers.json", "nope"] {
            assert_eq!(
                c.get(&format!("/sounds/{bad}/file")).await.status,
                StatusCode::NOT_FOUND,
                "{bad}"
            );
        }

        // server-side test play queues the file for the bell thread
        let r = c.post(&format!("/sounds/{}/test", snd.id), &[]).await;
        assert_eq!(r.location(), "/?m=test");
        assert_eq!(
            scheduler::lock(&c.state.shared).test_request.as_deref(),
            Some(store::sounds_dir(&c.state.dir).join(&snd.file).as_path())
        );
        assert_eq!(
            c.post("/sounds/nope/test", &[]).await.status,
            StatusCode::NOT_FOUND
        );

        // in-use sounds cannot be deleted; unused ones can (file removed too)
        let sounds = [snd.id.clone(), snd.id.clone(), snd.id.clone()];
        post_sched(
            &mut c,
            "/schedules",
            &sched_fields("S", &sounds, ["07:45", "", ""]),
        )
        .await;
        let r = c.post(&format!("/sounds/{}/delete", snd.id), &[]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(r.body.contains("használatban"));
        assert_eq!(c.state.snapshot().sounds.len(), 1);
        let other = c.add_sound("Másik").await;
        let r = c.post(&format!("/sounds/{other}/delete"), &[]).await;
        assert_eq!(r.location(), "/sounds?m=sound_deleted");
        assert_eq!(c.state.snapshot().sounds.len(), 1);
        assert_eq!(
            std::fs::read_dir(store::sounds_dir(&c.state.dir))
                .unwrap()
                .count(),
            1,
            "deleted sound's file is gone"
        );
    }

    #[tokio::test]
    async fn pause_toggles_and_dashboard_reports_it() {
        let mut c = Client::new();
        c.login().await;
        assert!(!c.get("/").await.body.contains("CSENGETÉS SZÜNETEL"));
        assert_eq!(c.post("/pause", &[]).await.location(), "/?m=paused");
        assert!(scheduler::lock(&c.state.shared).paused);
        let page = c.get("/?m=paused").await.body;
        assert!(
            page.contains("CSENGETÉS SZÜNETEL")
                && page.contains("Folytatás")
                && page.contains("A csengetés szünetel.")
        );
        assert_eq!(c.post("/pause", &[]).await.location(), "/?m=resumed");
        assert!(!scheduler::lock(&c.state.shared).paused);
        assert!(
            !c.get("/?m=%3Cscript%3Ex%3C/script%3E")
                .await
                .body
                .contains("<script>x"),
            "unknown flash codes are ignored"
        );
    }
}
