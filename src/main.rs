mod auth;
mod form;
mod model;
mod scheduler;
mod store;
mod web;

use chrono_tz::Tz;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

const HELP: &str = "\
schoolbell-web – school bell server with a web interface

USAGE:
  schoolbell-web [serve] [OPTIONS]      start the server (default)
  schoolbell-web set-password USER      create a user / change a password
  schoolbell-web import-xml FILE        import schedules from the old desktop app's schedule.xml

OPTIONS:
  --data DIR         data directory            (env SCHOOLBELL_DATA,   default ./data)
  --listen ADDR      address to listen on      (env SCHOOLBELL_LISTEN, default 127.0.0.1:8080)
  --tz ZONE          time zone for the bells   (env SCHOOLBELL_TZ,     default Europe/Budapest)
  --secure-cookies   mark the session cookie Secure (use when served over HTTPS)
  --trust-proxy      take the client IP from X-Forwarded-For (only behind your own reverse proxy)

set-password reads the password from the terminal, or from SCHOOLBELL_PASSWORD.
";

struct Opts {
    command: String,
    arg: Option<String>,
    data: PathBuf,
    listen: String,
    tz: String,
    secure_cookies: bool,
    trust_proxy: bool,
}

fn parse_args(args: Vec<String>) -> Result<Opts, String> {
    let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
    let mut o = Opts {
        command: String::new(),
        arg: None,
        data: PathBuf::from(env("SCHOOLBELL_DATA", "data")),
        listen: env("SCHOOLBELL_LISTEN", "127.0.0.1:8080"),
        tz: env("SCHOOLBELL_TZ", "Europe/Budapest"),
        secure_cookies: false,
        trust_proxy: false,
    };
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "--data" => o.data = PathBuf::from(value("--data")?),
            "--listen" => o.listen = value("--listen")?,
            "--tz" => o.tz = value("--tz")?,
            "--secure-cookies" => o.secure_cookies = true,
            "--trust-proxy" => o.trust_proxy = true,
            "-h" | "--help" | "help" => o.command = "help".into(),
            s if s.starts_with("--") => return Err(format!("unknown option {s}")),
            s if o.command.is_empty() => o.command = s.to_string(),
            s if o.arg.is_none() => o.arg = Some(s.to_string()),
            s => return Err(format!("unexpected argument {s}")),
        }
    }
    if o.command.is_empty() {
        o.command = "serve".into();
    }
    Ok(o)
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}

#[tokio::main]
async fn main() {
    let opts = parse_args(std::env::args().skip(1).collect())
        .unwrap_or_else(|e| fail(format!("{e}\n\n{HELP}")));
    match opts.command.as_str() {
        "help" => print!("{HELP}"),
        "set-password" => {
            let user = opts
                .arg
                .clone()
                .unwrap_or_else(|| fail("usage: schoolbell-web set-password USER"));
            std::fs::create_dir_all(&opts.data).unwrap_or_else(|e| fail(e));
            let password = match std::env::var("SCHOOLBELL_PASSWORD") {
                Ok(p) => p,
                Err(_) => {
                    let p1 = rpassword::prompt_password("Jelszó: ").unwrap_or_else(|e| fail(e));
                    let p2 =
                        rpassword::prompt_password("Jelszó újra: ").unwrap_or_else(|e| fail(e));
                    if p1 != p2 {
                        fail("a két jelszó nem egyezik");
                    }
                    p1
                }
            };
            auth::set_password(&opts.data, &user, &password).unwrap_or_else(|e| fail(e));
            println!("A(z) {user} felhasználó jelszava beállítva.");
        }
        "import-xml" => {
            let file = opts
                .arg
                .clone()
                .unwrap_or_else(|| fail("usage: schoolbell-web import-xml FILE"));
            let xml = String::from_utf8_lossy(
                &std::fs::read(&file).unwrap_or_else(|e| fail(format!("{file}: {e}"))),
            )
            .into_owned();
            std::fs::create_dir_all(&opts.data).unwrap_or_else(|e| fail(e));
            let mut data = store::load(&opts.data).unwrap_or_else(|e| fail(e));
            let n = store::import_legacy_xml(&mut data, &xml).unwrap_or_else(|e| fail(e));
            store::save(&opts.data, &data).unwrap_or_else(|e| fail(e));
            println!(
                "{n} csengetési rend importálva. A hangfájlokat töltse fel a webes felületen, és rendelje hozzá a rendekhez."
            );
        }
        "serve" => serve(opts).await,
        other => fail(format!("unknown command {other}\n\n{HELP}")),
    }
}

async fn serve(opts: Opts) {
    let tz: Tz = opts.tz.parse().unwrap_or_else(|_| {
        fail(format!(
            "unknown time zone {:?} (example: Europe/Budapest)",
            opts.tz
        ))
    });
    let addr: SocketAddr = opts.listen.parse().unwrap_or_else(|_| {
        fail(format!(
            "bad --listen address {:?} (example: 127.0.0.1:8080)",
            opts.listen
        ))
    });
    let state = Arc::new(
        web::AppState::new(opts.data.clone(), tz, opts.secure_cookies, opts.trust_proxy)
            .unwrap_or_else(|e| fail(e)),
    );

    // First run: create an admin account with a random password.
    if auth::load_users(&opts.data)
        .unwrap_or_else(|e| fail(e))
        .is_empty()
    {
        let password = model::random_hex(10);
        auth::set_password(&opts.data, "admin", &password).unwrap_or_else(|e| fail(e));
        println!("==========================================================");
        println!(" Első indítás: létrehoztam a felhasználót.");
        println!("   felhasználónév: admin");
        println!("   jelszó:         {password}");
        println!(" Változtatás: schoolbell-web set-password admin");
        println!("==========================================================");
    }
    if !addr.ip().is_loopback() && !opts.secure_cookies {
        eprintln!(
            "figyelem: nem helyi címen figyel, de HTTPS nélkül a jelszó titkosítatlanul utazik. Használjon HTTPS-t (pl. Caddy/nginx) és --secure-cookies kapcsolót."
        );
    }

    scheduler::spawn(state.shared.clone(), tz);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|e| fail(format!("{addr}: {e}")));
    println!(
        "Csengető szerver: http://{addr}  (időzóna: {}, adatok: {})",
        tz.name(),
        opts.data.display()
    );
    axum::serve(
        listener,
        web::router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .unwrap_or_else(|e| fail(e));
}
