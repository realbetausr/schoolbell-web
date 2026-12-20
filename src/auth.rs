//! Users, password hashing, sessions, CSRF tokens and login throttling.

use crate::model::random_hex;
use crate::store::write_atomic;
use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const MIN_PASSWORD_LEN: usize = 10;
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const MAX_FAILURES: u32 = 5;
const LOCKOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct User {
    pub name: String,
    /// Argon2id PHC string.
    pub hash: String,
}

fn users_file(dir: &Path) -> PathBuf {
    dir.join("users.json")
}

pub fn load_users(dir: &Path) -> Result<Vec<User>, String> {
    match std::fs::read(users_file(dir)) {
        Ok(b) => {
            serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", users_file(dir).display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{}: {e}", users_file(dir).display())),
    }
}

fn save_users(dir: &Path, users: &[User]) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(users).map_err(|e| e.to_string())?;
    write_atomic(&users_file(dir), &json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(users_file(dir), std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn hash_password(password: &str) -> Result<String, String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

pub fn verify_hash(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

pub fn valid_username(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Create the user or change their password.
pub fn set_password(dir: &Path, name: &str, password: &str) -> Result<(), String> {
    if !valid_username(name) {
        return Err("A felhasználónév 1–32 karakter lehet: betű, szám, '.', '_' vagy '-'.".into());
    }
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(format!(
            "A jelszó legalább {MIN_PASSWORD_LEN} karakter legyen."
        ));
    }
    let mut users = load_users(dir)?;
    let hash = hash_password(password)?;
    match users.iter_mut().find(|u| u.name == name) {
        Some(u) => u.hash = hash,
        None => users.push(User {
            name: name.to_string(),
            hash,
        }),
    }
    save_users(dir, &users)
}

/// Check credentials. Does the same amount of hashing work for unknown users
/// so response time does not reveal which usernames exist.
pub fn check_login(dir: &Path, name: &str, password: &str) -> bool {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let users = load_users(dir).unwrap_or_default();
    let found = users.iter().find(|u| u.name == name);
    let dummy = DUMMY.get_or_init(|| hash_password(&random_hex(16)).unwrap_or_default());
    let ok = verify_hash(found.map(|u| u.hash.as_str()).unwrap_or(dummy), password);
    ok && found.is_some()
}

/// Constant-time string comparison (for tokens).
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---- sessions ----------------------------------------------------------------

#[derive(Clone)]
struct Session {
    user: String,
    csrf: String,
    expires: Instant,
}

#[derive(Default)]
pub struct Sessions {
    map: Mutex<HashMap<String, Session>>,
}

/// What a request learns about its logged-in user.
#[derive(Clone, Debug)]
pub struct Identity {
    pub user: String,
    pub csrf: String,
}

impl Sessions {
    /// Returns `(session token, csrf token)`.
    pub fn create(&self, user: &str, ttl: Duration) -> (String, String) {
        let (token, csrf) = (random_hex(32), random_hex(32));
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        map.retain(|_, s| s.expires > now);
        map.insert(
            token.clone(),
            Session {
                user: user.to_string(),
                csrf: csrf.clone(),
                expires: now + ttl,
            },
        );
        (token, csrf)
    }

    pub fn lookup(&self, token: &str) -> Option<Identity> {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        match map.get(token) {
            Some(s) if s.expires > Instant::now() => Some(Identity {
                user: s.user.clone(),
                csrf: s.csrf.clone(),
            }),
            Some(_) => {
                map.remove(token);
                None
            }
            None => None,
        }
    }

    pub fn remove(&self, token: &str) {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(token);
    }
}

// ---- login throttling -----------------------------------------------------------

#[derive(Default)]
pub struct Limiter {
    map: Mutex<HashMap<String, (u32, Option<Instant>)>>,
}

impl Limiter {
    /// True if this key is currently locked out.
    pub fn blocked(&self, key: &str) -> bool {
        let map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        matches!(map.get(key), Some((_, Some(until))) if *until > Instant::now())
    }

    pub fn failure(&self, key: &str) {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() > 10_000 {
            let now = Instant::now();
            map.retain(|_, (_, until)| until.is_some_and(|u| u > now));
        }
        let e = map.entry(key.to_string()).or_insert((0, None));
        e.0 += 1;
        if e.0 >= MAX_FAILURES {
            *e = (0, Some(Instant::now() + LOCKOUT));
        }
    }

    pub fn success(&self, key: &str) {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir() -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("sbauth-{}-{}", std::process::id(), random_hex(4)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn hash_and_verify() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_hash(&h, "correct horse battery"));
        assert!(!verify_hash(&h, "correct horse batterY"));
        assert!(!verify_hash("garbage", "x"));
        assert_ne!(h, hash_password("correct horse battery").unwrap(), "salted");
    }

    #[test]
    fn user_management_and_login() {
        let d = tmpdir();
        assert!(set_password(&d, "admin", "short").is_err());
        assert!(set_password(&d, "bad name!", "long enough password").is_err());
        assert!(set_password(&d, "../x", "long enough password").is_err());
        set_password(&d, "admin", "first password 1").unwrap();
        assert!(check_login(&d, "admin", "first password 1"));
        assert!(!check_login(&d, "admin", "wrong password!"));
        assert!(!check_login(&d, "nobody", "first password 1"));
        set_password(&d, "admin", "second password 2").unwrap();
        assert!(!check_login(&d, "admin", "first password 1"));
        assert!(check_login(&d, "admin", "second password 2"));
        assert_eq!(load_users(&d).unwrap().len(), 1);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn username_rules() {
        assert!(valid_username("a.b_c-9"));
        assert!(!valid_username(""));
        assert!(!valid_username(&"a".repeat(33)));
        assert!(!valid_username("a b"));
        assert!(!valid_username("ő"));
    }

    #[test]
    fn sessions_expire_and_are_removable() {
        let s = Sessions::default();
        let (t, csrf) = s.create("admin", Duration::from_secs(60));
        let id = s.lookup(&t).unwrap();
        assert_eq!(
            (id.user.as_str(), id.csrf.as_str()),
            ("admin", csrf.as_str())
        );
        assert!(s.lookup("nope").is_none());
        s.remove(&t);
        assert!(s.lookup(&t).is_none());
        let (t2, _) = s.create("admin", Duration::ZERO);
        assert!(s.lookup(&t2).is_none(), "expired");
    }

    #[test]
    fn limiter_locks_after_repeated_failures_and_resets_on_success() {
        let l = Limiter::default();
        for _ in 0..MAX_FAILURES - 1 {
            l.failure("k");
        }
        assert!(!l.blocked("k"));
        l.failure("k");
        assert!(l.blocked("k"));
        assert!(!l.blocked("other"));
        let l = Limiter::default();
        l.failure("k");
        l.success("k");
        for _ in 0..MAX_FAILURES - 1 {
            l.failure("k");
        }
        assert!(!l.blocked("k"), "success cleared the counter");
    }

    #[test]
    fn ct_eq_works() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
        assert!(!ct_eq("", "a"));
    }
}
