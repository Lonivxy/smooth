//! Gmail through Google's OAuth desktop flow and the Gmail API. One worker thread owns the
//! encrypted token vault and talks to Google in order, so a refresh token is never rotated twice
//! at once. The interface only ever sees mailbox data and short error messages.
use crate::jobs::{Link, Msg};
use smooth_core::mail as m;
use smooth_core::store;
use smooth_platform as os;
use smooth_platform::util::{data_dir, now, thread};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

const AUTH_WAIT: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, Default)]
struct Vault {
    client_id: String,
    client_secret: String,
    refresh_token: String,
    access_token: String,
    expires_at: i64,
    email: String,
}
impl Vault {
    fn from_json(bytes: &[u8]) -> Vault {
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(bytes) else { return Vault::default() };
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        Vault {
            client_id: s("client_id"),
            client_secret: s("client_secret"),
            refresh_token: s("refresh_token"),
            access_token: s("access_token"),
            expires_at: v.get("expires_at").and_then(|x| x.as_i64()).unwrap_or(0),
            email: s("email"),
        }
    }
    fn to_json(&self) -> Vec<u8> {
        serde_json::json!({
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "refresh_token": self.refresh_token,
            "access_token": self.access_token,
            "expires_at": self.expires_at,
            "email": self.email,
        })
        .to_string()
        .into_bytes()
    }
}

fn vault_path() -> PathBuf {
    data_dir().join("mail.dat")
}

fn load_vault() -> Vault {
    let path = vault_path();
    let Some(raw) = std::fs::read(&path).ok() else { return Vault::default() };
    let Some(open) = os::vault::unprotect(&raw).ok() else { return Vault::default() };
    Vault::from_json(&open)
}

fn save_vault(v: &Vault) -> Result<(), String> {
    let json = v.to_json();
    let locked = os::vault::protect(&json).map_err(|_| "Windows could not protect the Gmail credentials.".to_string())?;
    store::write_atomic(&vault_path(), &locked).map_err(|e| format!("Could not save the Gmail credentials: {e}"))
}

/// What the worker tells the interface.
#[derive(Debug)]
pub enum MailEvent {
    Status { configured: bool, signed_in: bool, email: String },
    AuthOpened,
    AuthSignedIn(String),
    AuthFailed(String),
    AuthCancelled,
    Inbox { generation: u64, items: Vec<m::MailSummary>, unread: u32, codes: Vec<m::MailCode>, error: Option<String> },
    Message { generation: u64, message: Option<Box<m::MailMessage>>, error: Option<String> },
    Sent { error: Option<String> },
    MarkedRead { error: Option<String> },
    LoggedOut,
}

pub enum Cmd {
    Check,
    SignIn { client_id: String, client_secret: String },
    Inbox { generation: u64, query: String, filter: m::MailFilter },
    MarkAllRead,
    Open { id: String, generation: u64 },
    Send { to: String, subject: String, body: String, thread_id: Option<String>, in_reply_to: Option<String>, references: Option<String> },
    Logout,
    Forget,
}

#[derive(Clone)]
pub struct MailService {
    tx: Sender<Cmd>,
    cancel: Arc<AtomicBool>,
}
impl MailService {
    pub fn send(&self, c: Cmd) {
        let _ = self.tx.send(c);
    }
    /// Stops a sign-in that is waiting for the browser.
    pub fn cancel_auth(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

pub fn start(link: &Link) -> MailService {
    let (tx, rx) = channel::<Cmd>();
    let cancel = Arc::new(AtomicBool::new(false));
    let (link, flag) = (link.clone(), cancel.clone());
    thread("mail", move || {
        let mut w = Worker { link, vault: load_vault(), cancel: flag, code_memo: HashMap::new() };
        w.run(rx);
    });
    MailService { tx, cancel }
}

struct Worker {
    link: Link,
    vault: Vault,
    cancel: Arc<AtomicBool>,
    /// Message id → verification code, or `None` when the whole message was checked and had none.
    code_memo: HashMap<String, Option<String>>,
}

impl Worker {
    fn event(&self, e: MailEvent) {
        self.link.send(Msg::Mail(e));
    }
    fn configured(&self) -> bool {
        !self.vault.client_id.trim().is_empty() && !self.vault.client_secret.trim().is_empty()
    }
    fn signed_in(&self) -> bool {
        !self.vault.refresh_token.is_empty()
    }
    fn status(&self) {
        self.event(MailEvent::Status { configured: self.configured(), signed_in: self.signed_in(), email: self.vault.email.clone() });
    }
    fn logout(&mut self) -> Result<(), String> {
        self.vault.refresh_token.clear();
        self.vault.access_token.clear();
        self.vault.expires_at = 0;
        self.vault.email.clear();
        save_vault(&self.vault)
    }
    fn run(&mut self, rx: Receiver<Cmd>) {
        while let Ok(cmd) = rx.recv() {
            match cmd {
                Cmd::Check => self.status(),
                Cmd::SignIn { client_id, client_secret } => self.sign_in(client_id, client_secret),
                Cmd::Inbox { generation, query, filter } => self.inbox(generation, query, filter),
                Cmd::MarkAllRead => self.mark_all_read(),
                Cmd::Open { id, generation } => self.open(&id, generation),
                Cmd::Send { to, subject, body, thread_id, in_reply_to, references } => self.send(crate::mail::SendArgs { to, subject, body, thread_id, in_reply_to, references }),
                Cmd::Logout => {
                    self.code_memo.clear();
                    if let Err(e) = self.logout() {
                        self.event(MailEvent::Inbox { generation: 0, items: vec![], unread: 0, codes: vec![], error: Some(e) });
                    }
                    self.status();
                    self.event(MailEvent::LoggedOut);
                }
                Cmd::Forget => {
                    let _ = std::fs::remove_file(vault_path());
                    self.vault = Vault::default();
                    self.code_memo.clear();
                    self.status();
                    self.event(MailEvent::LoggedOut);
                }
            }
        }
    }

    // ------------------------------------------------------------ OAuth

    fn sign_in(&mut self, client_id: String, client_secret: String) {
        let client_id = if client_id.trim().is_empty() { self.vault.client_id.clone() } else { client_id.trim().to_string() };
        let client_secret = if client_secret.trim().is_empty() { self.vault.client_secret.clone() } else { client_secret.trim().to_string() };
        if client_id.is_empty() || client_secret.is_empty() {
            self.event(MailEvent::AuthFailed("Paste both the OAuth client ID and the client secret first.".into()));
            return;
        }
        self.cancel.store(false, Ordering::SeqCst);
        match self.oauth(&client_id, &client_secret) {
            Ok((access, refresh, expires_in, email)) => {
                self.vault.client_id = client_id;
                self.vault.client_secret = client_secret;
                self.vault.access_token = access;
                self.vault.refresh_token = refresh;
                self.vault.expires_at = now() + expires_in.unwrap_or(3600);
                self.vault.email = email.clone();
                if let Err(e) = save_vault(&self.vault) {
                    self.event(MailEvent::AuthFailed(e));
                    return;
                }
                self.event(MailEvent::AuthSignedIn(email));
            }
            Err(e) if e == CANCELLED => self.event(MailEvent::AuthCancelled),
            Err(e) => self.event(MailEvent::AuthFailed(e)),
        }
    }

    fn oauth(&self, client_id: &str, client_secret: &str) -> Result<(String, String, Option<i64>, String), String> {
        let mut state_bytes = [0u8; 24];
        let mut verifier_bytes = [0u8; 48];
        os::vault::random(&mut state_bytes).map_err(|_| "Windows could not generate a sign-in state.".to_string())?;
        os::vault::random(&mut verifier_bytes).map_err(|_| "Windows could not generate a sign-in verifier.".to_string())?;
        let state = m::base64url(&state_bytes);
        let verifier = m::base64url(&verifier_bytes);
        let challenge = m::pkce_challenge(&verifier);
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("Could not listen for the Google sign-in reply: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let redirect = format!("http://127.0.0.1:{port}");
        let url = m::auth_url(client_id, &redirect, &state, &challenge, "");
        self.event(MailEvent::AuthOpened);
        if !os::util::open(&url) {
            return Err("Could not open your browser for Google sign-in.".into());
        }
        let code = wait_for_code(listener, &state, &self.cancel)?;
        // Exchange the code for tokens.
        let form =
            m::form(&[("grant_type", "authorization_code"), ("code", &code), ("client_id", client_id), ("client_secret", client_secret), ("redirect_uri", &redirect), ("code_verifier", &verifier)]);
        let (status, body) = https("POST", m::TOKEN_URL, &[("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json")], Some(form.as_bytes()))?;
        if !(200..300).contains(&status) {
            return Err(m::friendly_error(status as u16, &body));
        }
        let reply = m::parse_token_reply(&body);
        let access = reply.access_token.filter(|s| !s.is_empty()).ok_or_else(|| m::friendly_error(status as u16, &body))?;
        let refresh = reply
            .refresh_token
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Google did not return a refresh token. Remove Smooth from your Google account's third-party access and sign in again.".to_string())?;
        let email = gmail_profile(&access)?;
        Ok((access, refresh, reply.expires_in, email))
    }

    // ------------------------------------------------------------ Gmail API

    fn token(&mut self, force: bool) -> Result<String, String> {
        let t = now();
        if !force && !self.vault.access_token.is_empty() && self.vault.expires_at > t + 90 {
            return Ok(self.vault.access_token.clone());
        }
        if self.vault.refresh_token.is_empty() {
            return Err("Google sign-in expired. Sign in again.".into());
        }
        let form = m::form(&[("grant_type", "refresh_token"), ("refresh_token", &self.vault.refresh_token), ("client_id", &self.vault.client_id), ("client_secret", &self.vault.client_secret)]);
        let (status, body) = https("POST", m::TOKEN_URL, &[("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json")], Some(form.as_bytes()))?;
        if !(200..300).contains(&status) {
            let e = m::friendly_error(status as u16, &body);
            let parsed = m::parse_token_reply(&body);
            if parsed.error.as_deref() == Some("invalid_grant") || status == 400 && body.contains("invalid_grant") {
                self.vault.refresh_token.clear();
                self.vault.access_token.clear();
                let _ = save_vault(&self.vault);
            }
            return Err(e);
        }
        let reply = m::parse_token_reply(&body);
        let access = reply.access_token.filter(|s| !s.is_empty()).ok_or_else(|| "Google did not return an access token.".to_string())?;
        if let Some(r) = reply.refresh_token.filter(|s| !s.is_empty()) {
            self.vault.refresh_token = r;
        }
        self.vault.access_token = access.clone();
        self.vault.expires_at = t + reply.expires_in.unwrap_or(3600);
        save_vault(&self.vault)?;
        Ok(access)
    }

    /// An authorized JSON request. Refreshes once on 401 and returns the body of a 2xx answer.
    fn api(&mut self, method: &str, url: &str, json: Option<&str>) -> Result<String, String> {
        for attempt in 0..2 {
            let token = self.token(attempt > 0)?;
            let auth = format!("Bearer {token}");
            let mut headers = vec![("Authorization", auth.as_str()), ("Accept", "application/json")];
            if json.is_some() {
                headers.push(("Content-Type", "application/json"));
            }
            let (status, body) = https(method, url, &headers, json.map(str::as_bytes))?;
            if status == 401 && attempt == 0 {
                self.vault.access_token.clear();
                continue;
            }
            if (200..300).contains(&status) {
                return Ok(body);
            }
            return Err(m::friendly_error(status as u16, &body));
        }
        Err("Google sign-in expired. Sign in again.".into())
    }

    /// Marks every unread conversation in Inbox as read. Gathers the unread ids page by page and
    /// sends them to Gmail's batchModify, 1000 at a time.
    fn mark_all_read(&mut self) {
        if !self.signed_in() {
            self.event(MailEvent::MarkedRead { error: Some("Sign in to Gmail first.".into()) });
            return;
        }
        let mut ids: Vec<String> = vec![];
        let mut page: Option<String> = None;
        for _ in 0..10 {
            let mut url = format!("{}/messages?maxResults=500&q={}", m::API_BASE, m::url_encode("in:inbox is:unread"));
            if let Some(token) = &page {
                url.push_str("&pageToken=");
                url.push_str(&m::url_encode(token));
            }
            match self.api("GET", &url, None) {
                Ok(json) => {
                    let (mut found, next) = m::parse_list_page(&json);
                    ids.append(&mut found);
                    page = next;
                    if page.is_none() || ids.len() >= 2000 {
                        break;
                    }
                }
                Err(e) => {
                    if self.vault.refresh_token.is_empty() {
                        self.status();
                    }
                    self.event(MailEvent::MarkedRead { error: Some(e) });
                    return;
                }
            }
        }
        let url = format!("{}/messages/batchModify", m::API_BASE);
        for chunk in ids.chunks(1000) {
            let body = serde_json::json!({ "ids": chunk, "removeLabelIds": ["UNREAD"] }).to_string();
            if let Err(e) = self.api("POST", &url, Some(&body)) {
                if self.vault.refresh_token.is_empty() {
                    self.status();
                }
                self.event(MailEvent::MarkedRead { error: Some(e) });
                return;
            }
        }
        self.code_memo.clear();
        self.event(MailEvent::MarkedRead { error: None });
    }

    fn inbox(&mut self, generation: u64, query: String, filter: m::MailFilter) {
        let fail = |w: &mut Worker, generation: u64, error: String| {
            let lost = w.vault.refresh_token.is_empty();
            if lost {
                w.status();
            }
            w.event(MailEvent::Inbox { generation, items: vec![], unread: 0, codes: vec![], error: Some(error) });
        };
        if !self.signed_in() {
            fail(self, generation, "Sign in to Gmail first.".into());
            return;
        }
        let q = filter.with_search(&query);
        let list_url = format!("{}/messages?maxResults={}&q={}", m::API_BASE, m::LIST_MOST, m::url_encode(&q));
        let list = match self.api("GET", &list_url, None) {
            Ok(v) => v,
            Err(e) => return fail(self, generation, e),
        };
        let ids = m::parse_list_ids(&list);
        let label_url = format!("{}/labels/INBOX", m::API_BASE);
        let unread = self.api("GET", &label_url, None).ok().and_then(|v| m::parse_unread(&v)).unwrap_or(0);
        let mut items = Vec::with_capacity(ids.len());
        for id in ids.iter().take(m::LIST_MOST) {
            let id = m::url_encode(id);
            let url = format!("{m}/messages/{id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date", m = m::API_BASE);
            match self.api("GET", &url, None) {
                Ok(v) => {
                    if let Some(s) = m::parse_summary(&v) {
                        items.push(s);
                    }
                }
                Err(e) => {
                    if self.vault.refresh_token.is_empty() {
                        return fail(self, generation, e);
                    }
                }
            }
        }
        let lost = self.vault.refresh_token.is_empty();
        if lost {
            self.status();
        }
        let codes = if lost { vec![] } else { self.codes_for(&items, unread) };
        self.event(MailEvent::Inbox { generation, items, unread, codes, error: if lost { Some("Google sign-in expired. Sign in again.".into()) } else { None } });
    }

    /// Verification codes in recent unread mail. The snippet is checked first; up to three full
    /// messages per refresh are fetched when the snippet does not carry the code. Results are
    /// remembered per message id so a refresh is cheap.
    fn codes_for(&mut self, items: &[m::MailSummary], unread: u32) -> Vec<m::MailCode> {
        if unread == 0 {
            self.code_memo.clear();
            return vec![];
        }
        let ids: std::collections::HashSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
        self.code_memo.retain(|k, _| ids.contains(k.as_str()));
        if self.code_memo.len() > 240 {
            self.code_memo.clear();
        }
        let now = now();
        let mut codes = vec![];
        let mut fetched = 0usize;
        for item in items {
            if !item.unread || (item.date > 0 && item.date < now - 86_400) {
                continue;
            }
            if let Some(code) = self.code_for(item, &mut fetched) {
                codes.push(m::MailCode {
                    message_id: item.id.clone(),
                    from: if item.from.is_empty() { item.email.clone() } else { item.from.clone() },
                    subject: item.subject.clone(),
                    code,
                    date: item.date,
                });
                if codes.len() >= 6 {
                    break;
                }
            }
        }
        codes
    }

    fn code_for(&mut self, item: &m::MailSummary, fetched: &mut usize) -> Option<String> {
        if let Some(cached) = self.code_memo.get(&item.id) {
            return cached.clone();
        }
        if let Some(code) = m::extract_code(&item.subject, &item.snippet) {
            self.code_memo.insert(item.id.clone(), Some(code.clone()));
            return Some(code);
        }
        if *fetched >= 3 {
            return None;
        }
        *fetched += 1;
        let url = format!("{}/messages/{}?format=full", m::API_BASE, m::url_encode(&item.id));
        let Ok(json) = self.api("GET", &url, None) else {
            return None;
        };
        let Some(msg) = m::parse_message(&json) else {
            return None;
        };
        let code = m::extract_code(&msg.subject, &msg.body).or_else(|| m::extract_code(&item.subject, &item.snippet));
        self.code_memo.insert(item.id.clone(), code.clone());
        code
    }

    fn open(&mut self, id: &str, generation: u64) {
        let url = format!("{}/messages/{}?format=full", m::API_BASE, m::url_encode(id));
        let json = match self.api("GET", &url, None) {
            Ok(v) => v,
            Err(e) => {
                let lost = self.vault.refresh_token.is_empty();
                if lost {
                    self.status();
                }
                self.event(MailEvent::Message { generation, message: None, error: Some(e) });
                return;
            }
        };
        let Some(msg) = m::parse_message(&json) else {
            self.event(MailEvent::Message { generation, message: None, error: Some("Google sent a message Smooth could not read.".into()) });
            return;
        };
        // Reading it marks it read; a failure here must not stop it from being shown.
        let modify = format!("{}/messages/{}/modify", m::API_BASE, m::url_encode(id));
        let _ = self.api("POST", &modify, Some(r#"{"removeLabelIds":["UNREAD"]}"#));
        self.event(MailEvent::Message { generation, message: Some(Box::new(msg)), error: None });
    }

    fn send(&mut self, a: SendArgs) {
        let raw = match m::build_raw_message(&a.to, &a.subject, &a.body, a.in_reply_to.as_deref(), a.references.as_deref()) {
            Ok(v) => v,
            Err(e) => {
                self.event(MailEvent::Sent { error: Some(e) });
                return;
            }
        };
        let mut payload = serde_json::Map::new();
        payload.insert("raw".into(), serde_json::Value::String(raw));
        if let Some(t) = a.thread_id.filter(|s| !s.is_empty()) {
            payload.insert("threadId".into(), serde_json::Value::String(t));
        }
        let body = serde_json::Value::Object(payload).to_string();
        let url = format!("{}/messages/send", m::API_BASE);
        match self.api("POST", &url, Some(&body)) {
            Ok(_) => self.event(MailEvent::Sent { error: None }),
            Err(e) => {
                if self.vault.refresh_token.is_empty() {
                    self.status();
                }
                self.event(MailEvent::Sent { error: Some(e) });
            }
        }
    }
}

pub struct SendArgs {
    pub to: String,
    pub subject: String,
    pub body: String,
    pub thread_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Option<String>,
}

const CANCELLED: &str = "__cancelled__";

fn https(method: &str, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Result<(u32, String), String> {
    match os::web::request(method, url, headers, body, 4 << 20, |_| {}) {
        Ok(r) => Ok((r.status, String::from_utf8_lossy(&r.body).into_owned())),
        Err(e) => Err(format!("Google could not be reached. {}", e.message())),
    }
}

fn gmail_profile(access: &str) -> Result<String, String> {
    let auth = format!("Bearer {access}");
    let url = format!("{}/profile", m::API_BASE);
    let (status, body) = https("GET", &url, &[("Authorization", &auth), ("Accept", "application/json")], None)?;
    if !(200..300).contains(&status) {
        return Err(m::friendly_error(status as u16, &body));
    }
    m::parse_profile_email(&body).ok_or_else(|| "Google did not say which Gmail account signed in.".to_string())
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let h = |c: u8| match c {
                    b'0'..=b'9' => Some(c - b'0'),
                    b'a'..=b'f' => Some(c - b'a' + 10),
                    b'A'..=b'F' => Some(c - b'A' + 10),
                    _ => None,
                };
                if let (Some(a), Some(c)) = (h(b[i + 1]), h(b[i + 2])) {
                    out.push(a << 4 | c);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const PAGE: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Smooth</title><style>body{font:16px system-ui;background:#111827;color:#f3f4f6;display:grid;place-items:center;height:100vh;margin:0}main{max-width:420px;padding:32px;border-radius:24px;background:#1f2937;text-align:center}h1{font-size:20px}p{color:#9ca3af;line-height:1.5}</style></head><body><main><h1>Smooth</h1><p>{}</p></main></body></html>";

fn page(ok: bool, text: &str) -> String {
    let body = if ok { text.to_string() } else { text.to_string() };
    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{}", body.len(), PAGE.replacen("{}", &body, 1))
}

fn wait_for_code(listener: TcpListener, want_state: &str, cancel: &AtomicBool) -> Result<String, String> {
    let deadline = Instant::now() + AUTH_WAIT;
    while Instant::now() < deadline {
        if cancel.load(Ordering::SeqCst) {
            return Err(CANCELLED.into());
        }
        match listener.accept() {
            Ok((mut stream, _)) => match handle_callback(&mut stream, want_state) {
                Callback::Code(c) => return Ok(c),
                Callback::Denied(e) => return Err(e),
                Callback::Ignore => continue,
            },
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(40)),
            Err(_) => std::thread::sleep(Duration::from_millis(40)),
        }
    }
    Err("Google sign-in timed out. Try again.".into())
}

enum Callback {
    Code(String),
    Denied(String),
    Ignore,
}

fn handle_callback(stream: &mut TcpStream, want_state: &str) -> Callback {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 32_768 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let req = String::from_utf8_lossy(&buf);
    let Some(line) = req.lines().next() else { return Callback::Ignore };
    let mut bits = line.split_whitespace();
    let (Some("GET"), Some(target)) = (bits.next(), bits.next()) else {
        let _ = stream.write_all(page(false, "Open Smooth and try signing in again.").as_bytes());
        return Callback::Ignore;
    };
    let Some(query) = target.split_once('?').map(|(_, q)| q) else {
        let _ = stream.write_all(page(false, "Open Smooth and try signing in again.").as_bytes());
        return Callback::Ignore;
    };
    let mut code = None;
    let mut state = None;
    let mut error = None;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "code" => code = Some(percent_decode(v)),
            "state" => state = Some(percent_decode(v)),
            "error" => error = Some(percent_decode(v)),
            _ => {}
        }
    }
    if let Some(e) = error {
        let text = if e == "access_denied" { "Google sign-in was cancelled. You can close this tab." } else { "Google did not finish signing in. Return to Smooth and try again." };
        let _ = stream.write_all(page(false, text).as_bytes());
        return Callback::Denied(m::friendly_error(0, &format!(r#"{{"error":"{e}"}}"#)));
    }
    let (Some(code), Some(state)) = (code.filter(|s| !s.is_empty()), state) else {
        let _ = stream.write_all(page(false, "Open Smooth and try signing in again.").as_bytes());
        return Callback::Ignore;
    };
    if state != want_state {
        let _ = stream.write_all(page(false, "That sign-in reply could not be verified. Return to Smooth and try again.").as_bytes());
        return Callback::Denied("Google sign-in reply could not be verified. Try again.".into());
    }
    let _ = stream.write_all(page(true, "Google sign-in is complete. You can close this tab and return to Smooth.").as_bytes());
    let _ = stream.flush();
    Callback::Code(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_pages_are_self_contained_and_query_decoding_is_bounded() {
        let html = page(true, "All done");
        assert!(html.starts_with("HTTP/1.1 200 OK"));
        assert!(html.contains("All done"));
        assert!(!html.contains("http://") && !html.contains("https://"));
        assert_eq!(percent_decode("a+b%20c%E4%B8%AD%ZZ"), "a b c中%ZZ");
    }

    fn callback(request: &str, want: &str) -> (Callback, String) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let req = request.to_string();
        let client = std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(req.as_bytes()).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut back = String::new();
            let _ = s.read_to_string(&mut back);
            back
        });
        let (mut stream, _) = listener.accept().unwrap();
        let out = handle_callback(&mut stream, want);
        drop(stream);
        (out, client.join().unwrap_or_default())
    }

    #[test]
    fn loopback_callback_takes_only_its_own_state_and_code() {
        let (r, html) = callback("GET /?code=abc123&state=xyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "xyz");
        assert!(matches!(r, Callback::Code(c) if c == "abc123"));
        assert!(html.contains("sign-in is complete") && html.contains("HTTP/1.1 200 OK"));
        let (r, html) = callback("GET /?code=abc123&state=other HTTP/1.1\r\n\r\n", "xyz");
        assert!(matches!(r, Callback::Denied(_)));
        assert!(html.contains("could not be verified"));
        let (r, html) = callback("GET /?error=access_denied&state=xyz HTTP/1.1\r\n\r\n", "xyz");
        assert!(matches!(r, Callback::Denied(e) if e.contains("cancelled")));
        assert!(html.contains("cancelled"));
        let (r, _) = callback("GET /favicon.ico HTTP/1.1\r\n\r\n", "xyz");
        assert!(matches!(r, Callback::Ignore));
    }
}
