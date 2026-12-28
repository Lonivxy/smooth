//! Gmail without Windows: OAuth helpers, Gmail JSON parsing, MIME and HTML, all pure and tested.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const API_BASE: &str = "https://gmail.googleapis.com/gmail/v1/users/me";
pub const SCOPE: &str = "https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/gmail.send";
pub const CONSOLE_URL: &str = "https://console.cloud.google.com/apis/credentials";
pub const GMAIL_API_URL: &str = "https://console.cloud.google.com/apis/library/gmail.googleapis.com";
/// Most characters shown for one message.
pub const BODY_MOST: usize = 30_000;
/// Most messages in one list.
pub const LIST_MOST: usize = 20;

/// A row in the mailbox list.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MailSummary {
    pub id: String,
    pub thread_id: String,
    pub from: String,
    pub email: String,
    pub subject: String,
    pub snippet: String,
    /// Seconds since 1970, UTC.
    pub date: i64,
    pub unread: bool,
}

/// One opened message.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MailMessage {
    pub id: String,
    pub thread_id: String,
    pub from: String,
    pub from_email: String,
    pub to: String,
    pub subject: String,
    /// Seconds since 1970, UTC.
    pub date: i64,
    pub body: String,
    /// The message's HTML body, when it has one; rendered with `parse_html`.
    pub html: Option<String>,
    /// The RFC 5322 Message-ID, for threading a reply.
    pub message_id: String,
}

/// How the inbox list is narrowed. Mirrors Gmail's own tabs and marks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MailFilter {
    #[default]
    All,
    Primary,
    Important,
    Social,
    Promotions,
    Updates,
    Forums,
    Unread,
}
impl MailFilter {
    pub const ALL: [MailFilter; 8] =
        [MailFilter::All, MailFilter::Primary, MailFilter::Important, MailFilter::Social, MailFilter::Promotions, MailFilter::Updates, MailFilter::Forums, MailFilter::Unread];
    pub fn label(self) -> &'static str {
        match self {
            MailFilter::All => "All",
            MailFilter::Primary => "Primary",
            MailFilter::Important => "Important",
            MailFilter::Social => "Social",
            MailFilter::Promotions => "Promotions",
            MailFilter::Updates => "Updates",
            MailFilter::Forums => "Forums",
            MailFilter::Unread => "Unread",
        }
    }
    /// The Gmail search fragment for this view.
    pub fn query(self) -> &'static str {
        match self {
            MailFilter::All => "in:inbox",
            MailFilter::Primary => "in:inbox category:primary",
            MailFilter::Important => "in:inbox is:important",
            MailFilter::Social => "in:inbox category:social",
            MailFilter::Promotions => "in:inbox category:promotions",
            MailFilter::Updates => "in:inbox category:updates",
            MailFilter::Forums => "in:inbox category:forums",
            MailFilter::Unread => "in:inbox is:unread",
        }
    }
    /// With search text, Gmail is searched across all mail (not only the selected category), so a
    /// new message cannot hide behind a tab like Important. Without text the chosen view applies.
    pub fn with_search(self, search: &str) -> String {
        let q = search.trim();
        if q.is_empty() {
            self.query().to_string()
        } else {
            q.to_string()
        }
    }
}

/// A verification code found in an unread message.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MailCode {
    pub message_id: String,
    pub from: String,
    pub subject: String,
    pub code: String,
    /// Seconds since 1970, UTC.
    pub date: i64,
}

/// A new-mail notice kept in Smooth's notification list until dismissed or cleared.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MailNotice {
    pub id: String,
    pub from: String,
    pub email: String,
    pub subject: String,
    pub snippet: String,
    /// Seconds since 1970, UTC.
    pub at: i64,
    /// A verification code found in the message, shown in the notification and its reader.
    pub code: Option<String>,
}
impl MailNotice {
    pub fn from_summary(n: &MailSummary, code: Option<String>, now: i64) -> MailNotice {
        MailNotice {
            id: n.id.clone(),
            from: if n.from.is_empty() { n.email.clone() } else { n.from.clone() },
            email: n.email.clone(),
            subject: n.subject.clone(),
            snippet: n.snippet.clone(),
            at: if n.date > 0 { n.date } else { now },
            code,
        }
    }
}

/// What Google's token endpoint gives back.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct TokenReply {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expires_in: Option<i64>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

// ---------------------------------------------------------------- text coding

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        out.push(B64[(n >> 18 & 63) as usize] as char);
        out.push(B64[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6 & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[(n & 63) as usize] as char } else { '=' });
    }
    out
}

pub fn base64url(data: &[u8]) -> String {
    base64(data).trim_end_matches('=').replace('+', "-").replace('/', "_")
}

fn unbase64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4 + 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

pub fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    unbase64(s)
}

/// Percent encoding for URLs and forms: everything but RFC 3986 unreserved characters.
pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn form(fields: &[(&str, &str)]) -> String {
    fields.iter().map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v))).collect::<Vec<_>>().join("&")
}

pub fn auth_url(client_id: &str, redirect_uri: &str, state: &str, challenge: &str, login_hint: &str) -> String {
    let mut fields = vec![
        ("access_type", "offline"),
        ("prompt", "consent"),
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", SCOPE),
        ("state", state),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ];
    if !login_hint.is_empty() {
        fields.push(("login_hint", login_hint));
    }
    format!("{AUTH_URL}?{}", form(&fields))
}

// ---------------------------------------------------------------- SHA-256 and PKCE

/// SHA-256 (FIPS 180-4). Only used for PKCE; no secret is ever hashed with it.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut m = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&bits.to_be_bytes());
    for block in m.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, b) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 32];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

pub fn pkce_challenge(verifier: &str) -> String {
    base64url(&sha256(verifier.as_bytes()))
}

// ---------------------------------------------------------------- RFC 2047 headers

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_q(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'_' => out.push(b' '),
            b'=' if i + 2 < bytes.len() => match (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                (Some(a), Some(b)) => {
                    out.push(a << 4 | b);
                    i += 2;
                }
                _ => out.push(b'='),
            },
            b => out.push(b),
        }
        i += 1;
    }
    out
}

/// Decode RFC 2047 encoded words (`=?UTF-8?B?...?=` and `Q`), joining adjacent ones.
pub fn decode_header(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find("=?") {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 2..];
        let Some(q1) = tail.find('?') else {
            out.push_str(&rest[start..]);
            return out.replace("\r", " ").replace("\n", " ");
        };
        let charset = &tail[..q1];
        let after = &tail[q1 + 1..];
        let Some(q2) = after.find('?') else {
            out.push_str(&rest[start..]);
            return out.replace("\r", " ").replace("\n", " ");
        };
        let enc = &after[..q2];
        let after = &after[q2 + 1..];
        let Some(end) = after.find("?=") else {
            out.push_str(&rest[start..]);
            return out.replace("\r", " ").replace("\n", " ");
        };
        let payload = &after[..end];
        let bytes = match enc.to_ascii_uppercase().as_str() {
            "B" => unbase64(payload).unwrap_or_else(|| payload.as_bytes().to_vec()),
            "Q" => decode_q(payload.as_bytes()),
            _ => payload.as_bytes().to_vec(),
        };
        let text = if charset.eq_ignore_ascii_case("utf-8") || charset.eq_ignore_ascii_case("us-ascii") {
            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            // Gmail uses UTF-8; other single-byte charsets still read better as Latin-1 than as nothing.
            bytes.iter().map(|b| *b as char).collect()
        };
        out.push_str(&text);
        rest = &after[end + 2..];
        // Whitespace between two encoded words is not part of the text; any other space stays.
        let trimmed = rest.trim_start_matches([' ', '\t', '\r', '\n']);
        if trimmed.starts_with("=?") {
            rest = trimmed;
        }
    }
    out.push_str(rest);
    out.replace(['\r', '\n'], " ").trim().to_string()
}

fn encode_word(s: &str) -> String {
    let mut parts = vec![];
    let mut chunk = String::new();
    for c in s.chars() {
        if chunk.len() + c.len_utf8() > 30 && !chunk.is_empty() {
            parts.push(format!("=?UTF-8?B?{}?=", base64(chunk.as_bytes())));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        parts.push(format!("=?UTF-8?B?{}?=", base64(chunk.as_bytes())));
    }
    parts.join("\r\n ")
}

fn needs_encoding(s: &str) -> bool {
    s.chars().any(|c| c as u32 > 126 || (c as u32) < 32)
}

fn header_text(s: &str) -> String {
    s.chars().map(|c| if c == '\r' || c == '\n' || c.is_control() { ' ' } else { c }).collect::<String>().trim().to_string()
}

/// Decode an address list's display names and keep addresses useful.
fn encode_addresses(s: &str) -> Result<String, String> {
    if s.contains(['\r', '\n']) {
        return Err("Addresses cannot contain line breaks".into());
    }
    let mut out = vec![];
    for raw in s.split(',') {
        let part = raw.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(open) = part.rfind('<') {
            let name = part[..open].trim().trim_matches('"');
            let addr = part[open + 1..].trim().trim_end_matches('>').trim();
            if addr.is_empty() || !addr.contains('@') || addr.contains(['<', '>', ' ']) {
                return Err(format!("That address does not look right: {addr}"));
            }
            let name = if name.is_empty() {
                String::new()
            } else if needs_encoding(name) {
                format!("{} ", encode_word(name))
            } else {
                format!("\"{}\" ", name.replace('\\', "\\\\").replace('"', "\\\""))
            };
            out.push(format!("{name}<{addr}>"));
        } else if part.contains('@') && !part.contains(' ') {
            out.push(part.to_string());
        } else {
            return Err(format!("That address does not look right: {part}"));
        }
    }
    if out.is_empty() {
        return Err("Add at least one recipient".into());
    }
    Ok(out.join(", "))
}

// ---------------------------------------------------------------- Gmail reading

fn header_value(headers: &[(String, String)], name: &str) -> String {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).unwrap_or_default()
}

/// `"Last, First" <a@b.c>` → ("Last, First", "a@b.c").
pub fn parse_from(raw: &str) -> (String, String) {
    let s = decode_header(raw);
    if let (Some(open), Some(close)) = (s.rfind('<'), s.rfind('>')) {
        if open < close {
            let addr = s[open + 1..close].trim().to_string();
            let mut name = s[..open].trim().trim_matches('"').trim().to_string();
            name = name.replace("\\\"", "\"").replace("\\\\", "\\");
            if name.is_empty() {
                return (addr.clone(), addr);
            }
            return (name, addr);
        }
    }
    let addr = s.trim().trim_matches(['<', '>']).to_string();
    let name = addr.split('@').next().unwrap_or(&addr).to_string();
    (if name.is_empty() { addr.clone() } else { name }, addr)
}

fn unescape_json(s: &str) -> String {
    s.to_string()
}

fn parse_headers(v: &serde_json::Value) -> Vec<(String, String)> {
    v.get("headers").and_then(|h| h.as_array()).map_or_else(Vec::new, |arr| arr.iter().filter_map(|h| Some((h.get("name")?.as_str()?.to_string(), h.get("value")?.as_str()?.to_string()))).collect())
}

fn secs_from_ms(v: &serde_json::Value) -> i64 {
    let ms = match v {
        serde_json::Value::String(s) => s.parse::<i64>().unwrap_or(0),
        serde_json::Value::Number(n) => n.as_i64().unwrap_or(0),
        _ => 0,
    };
    if ms > 100_000_000_000 {
        ms / 1000
    } else {
        ms
    }
}

/// One entry of the list response.
pub fn parse_summary_json(v: &serde_json::Value) -> MailSummary {
    let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let thread_id = v.get("threadId").and_then(|x| x.as_str()).unwrap_or(&id).to_string();
    let headers = v.get("payload").map(|p| parse_headers(p)).unwrap_or_default();
    let (from, email) = parse_from(&header_value(&headers, "From"));
    let subject = decode_header(&header_value(&headers, "Subject"));
    let labels: Vec<&str> = v.get("labelIds").and_then(|x| x.as_array()).map_or_else(Vec::new, |a| a.iter().filter_map(|l| l.as_str()).collect());
    MailSummary {
        id,
        thread_id,
        from,
        email,
        subject: if subject.is_empty() { "(no subject)".into() } else { subject },
        snippet: unescape_json(v.get("snippet").and_then(|x| x.as_str()).unwrap_or("")).trim().to_string(),
        date: v.get("internalDate").map(secs_from_ms).unwrap_or(0),
        unread: labels.contains(&"UNREAD"),
    }
}

/// Parses the response of `GET /users/me/messages/{id}?format=metadata`.
pub fn parse_summary(json: &str) -> Option<MailSummary> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    v.get("id")?.as_str()?;
    Some(parse_summary_json(&v))
}

/// Ids and the next-page token from `GET /users/me/messages`.
pub fn parse_list_page(json: &str) -> (Vec<String>, Option<String>) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else { return (vec![], None) };
    let ids = v.get("messages").and_then(|m| m.as_array()).map_or_else(Vec::new, |a| a.iter().filter_map(|m| m.get("id")?.as_str().map(str::to_string)).collect());
    let next = v.get("nextPageToken").and_then(|t| t.as_str()).filter(|t| !t.is_empty()).map(str::to_string);
    (ids, next)
}

/// Ids from `GET /users/me/messages`.
pub fn parse_list_ids(json: &str) -> Vec<String> {
    parse_list_page(json).0
}

/// Unread count of a label response.
pub fn parse_unread(json: &str) -> Option<u32> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    Some(v.get("messagesUnread")?.as_u64()? as u32)
}

pub fn parse_profile_email(json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    Some(v.get("emailAddress")?.as_str()?.to_string())
}

/// Recursively gathers the readable text of a Gmail payload.
fn collect_body(v: &serde_json::Value, plain: &mut String, html: &mut String, depth: u8) {
    if depth > 8 {
        return;
    }
    let mime = v.get("mimeType").and_then(|x| x.as_str()).unwrap_or("");
    let filename = v.get("filename").and_then(|x| x.as_str()).unwrap_or("");
    let data = v.get("body").and_then(|b| b.get("data")).and_then(|d| d.as_str());
    if let Some(data) = data.filter(|_| filename.is_empty() && mime != "multipart/alternative" && mime != "multipart/mixed") {
        if let Some(bytes) = unbase64(data) {
            let text = String::from_utf8_lossy(&bytes);
            match mime {
                "text/plain" if plain.len() < BODY_MOST * 2 => {
                    plain.push_str(&text);
                    plain.push('\n');
                }
                "text/html" if html.len() < BODY_MOST * 4 => {
                    html.push_str(&text);
                    html.push('\n');
                }
                _ => {}
            }
        }
    }
    if let Some(parts) = v.get("parts").and_then(|p| p.as_array()) {
        for part in parts {
            collect_body(part, plain, html, depth + 1);
        }
    }
}

fn tidy_text(s: &str) -> String {
    let s = s.replace("\r\n", "\n").replace('\r', "\n").replace('\0', "");
    let mut lines: Vec<String> = s.lines().map(|l| l.trim_end().to_string()).collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    for line in lines.drain(..) {
        if line.trim().is_empty() && out.last().is_some_and(|l| l.trim().is_empty()) {
            continue;
        }
        out.push(line);
    }
    while out.first().is_some_and(|l| l.trim().is_empty()) {
        out.remove(0);
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    let mut text = out.join("\n").trim().to_string();
    if text.chars().count() > BODY_MOST {
        text = text.chars().take(BODY_MOST).collect::<String>() + "\n…";
    }
    text
}

/// Gmail's full message as a readable message, preferring plain text and falling back to HTML.
pub fn parse_message(json: &str) -> Option<MailMessage> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let id = v.get("id")?.as_str()?.to_string();
    let thread_id = v.get("threadId").and_then(|x| x.as_str()).unwrap_or(&id).to_string();
    let payload = v.get("payload");
    let headers = payload.map(parse_headers).unwrap_or_default();
    let (from, from_email) = parse_from(&header_value(&headers, "From"));
    let subject = decode_header(&header_value(&headers, "Subject"));
    let mut plain = String::new();
    let mut html = String::new();
    if let Some(p) = payload {
        collect_body(p, &mut plain, &mut html, 0);
    }
    let mut body = tidy_text(&plain);
    if body.is_empty() && !html.is_empty() {
        body = tidy_text(&html_to_text(&html));
    }
    if body.is_empty() {
        body = tidy_text(v.get("snippet").and_then(|x| x.as_str()).unwrap_or(""));
    }
    Some(MailMessage {
        id,
        thread_id,
        from,
        from_email,
        to: decode_header(&header_value(&headers, "To")),
        subject: if subject.is_empty() { "(no subject)".into() } else { subject },
        date: v.get("internalDate").map(secs_from_ms).unwrap_or(0),
        body,
        html: (!html.trim().is_empty()).then(|| html.chars().take(400_000).collect()),
        message_id: header_value(&headers, "Message-ID").trim().to_string(),
    })
}

fn decode_entity(ent: &str) -> Option<char> {
    match ent {
        "nbsp" => Some('\u{00a0}'),
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" | "#39" => Some('\''),
        "mdash" => Some('—'),
        "ndash" => Some('–'),
        "hellip" => Some('…'),
        "rsquo" => Some('\u{2019}'),
        "lsquo" => Some('\u{2018}'),
        "ldquo" => Some('\u{201c}'),
        "rdquo" => Some('\u{201d}'),
        "copy" => Some('©'),
        "reg" => Some('®'),
        "trade" => Some('™'),
        "zwnj" => Some('\u{200c}'),
        "zwj" => Some('\u{200d}'),
        "middot" => Some('·'),
        "bull" => Some('•'),
        "laquo" => Some('«'),
        "raquo" => Some('»'),
        "times" => Some('×'),
        _ => ent
            .strip_prefix("#x")
            .or_else(|| ent.strip_prefix("#X"))
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse::<u32>().ok()))
            .and_then(char::from_u32),
    }
}

fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s.as_bytes()[i] == b'&' {
            if let Some(k) = s[i..].find(';').filter(|k| *k <= 12) {
                if let Some(c) = decode_entity(&s[i + 1..i + k]) {
                    out.push(c);
                    i += k + 1;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Readable text from HTML mail. Drops scripts, styles and tags, keeps line breaks and entities.
pub fn html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let lower = html.to_ascii_lowercase();
    let mut i = 0;
    let n = html.len();
    while i < n {
        let b = html.as_bytes()[i];
        if b == b'<' {
            let rest = &lower[i..];
            let skip_to = ["script", "style", "head", "title"].iter().find_map(|tag| {
                let pat = format!("<{tag}");
                rest.starts_with(&pat).then(|| {
                    let close = format!("</{tag}");
                    lower[i..].find(&close).map_or(n, |k| i + k + close.len())
                })
            });
            if let Some(end) = skip_to {
                let after = &lower[end..];
                i = end + after.find('>').map_or(0, |k| k + 1);
                continue;
            }
            let Some(close) = html[i..].find('>') else { break };
            let tag = html[i + 1..i + close].trim().to_ascii_lowercase();
            let name: String = tag.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
            let newline = matches!(name.as_str(), "br" | "p" | "div" | "tr" | "li" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "blockquote" | "table" | "ul" | "ol");
            if newline && !out.ends_with('\n') && !out.is_empty() {
                out.push('\n');
            }
            if name == "li" {
                out.push('•');
                out.push(' ');
            } else if newline {
                out.push('\n');
            }
            i += close + 1;
            continue;
        }
        if b == b'&' {
            if let Some(semi) = html[i..].find(';').filter(|k| *k <= 10) {
                let ent = &html[i + 1..i + semi];
                let decoded = decode_entity(ent);
                if let Some(c) = decoded {
                    out.push(c);
                    i += semi + 1;
                    continue;
                }
            }
        }
        let ch = html[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    // A little HTML whitespace collapsing, but keep line breaks.
    let mut clean = String::with_capacity(out.len());
    let mut space = false;
    for c in out.chars() {
        if c == '\r' || c == '\n' {
            if !clean.ends_with('\n') {
                clean.push('\n');
            }
            space = false;
        } else if c == ' ' || c == '\t' || c == '\u{00a0}' {
            if !space && !clean.is_empty() && !clean.ends_with('\n') {
                clean.push(' ');
            }
            space = true;
        } else {
            clean.push(c);
            space = false;
        }
    }
    clean.lines().map(str::trim_end).collect::<Vec<_>>().join("\n").trim().to_string()
}

// ---------------------------------------------------------------- Rich HTML mail

/// A block in an HTML mail, sanitised into readable structure. No scripts, styles, remote
/// images or hidden preview text survive.
#[derive(Clone, Debug, PartialEq)]
pub enum HtmlKind {
    Paragraph,
    Heading(u8),
    Code,
    Rule,
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HtmlSpan {
    pub text: String,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub code: bool,
    /// Only `http`, `https` and `mailto` links survive.
    pub link: Option<String>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct HtmlBlock {
    pub kind: HtmlKind,
    pub spans: Vec<HtmlSpan>,
    pub indent: u8,
    pub marker: Option<String>,
    pub quote: bool,
}

enum HtmlToken {
    Open { name: String, attrs: String, self_closing: bool },
    Close(String),
    Text(String),
}

fn tokenize_html(html: &str) -> Vec<HtmlToken> {
    let b = html.as_bytes();
    let n = b.len();
    let mut out = vec![];
    let mut i = 0;
    while i < n {
        if b[i] == b'<' {
            if html[i..].starts_with("<!--") {
                i = html[i + 4..].find("-->").map_or(n, |k| i + 4 + k + 3);
                continue;
            }
            if html[i..].starts_with("<!") || html[i..].starts_with("<?") {
                i = html[i..].find('>').map_or(n, |k| i + k + 1);
                continue;
            }
            let mut j = i + 1;
            let mut quote = 0u8;
            while j < n {
                let c = b[j];
                if quote != 0 {
                    if c == quote {
                        quote = 0;
                    }
                } else if c == b'"' || c == b'\'' {
                    quote = c;
                } else if c == b'>' {
                    break;
                }
                j += 1;
            }
            if j >= n {
                break;
            }
            let raw = html[i + 1..j].trim();
            i = j + 1;
            if raw.is_empty() {
                continue;
            }
            let bytes = raw.as_bytes();
            let closing = bytes[0] == b'/';
            let start = usize::from(closing);
            let mut k = start;
            while k < bytes.len() && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'-' | b':' | b'_')) {
                k += 1;
            }
            if k == start {
                continue;
            }
            let name = raw[start..k].to_ascii_lowercase();
            let attrs = raw[k..].to_string();
            if closing {
                out.push(HtmlToken::Close(name));
            } else {
                out.push(HtmlToken::Open { name, self_closing: attrs.trim_end().ends_with('/'), attrs });
            }
        } else {
            let next = html[i..].find('<').map_or(n, |k| i + k);
            out.push(HtmlToken::Text(html[i..next].to_string()));
            i = next;
        }
    }
    out
}

fn attr_value(attrs: &str, name: &str) -> Option<String> {
    let b = attrs.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'/' {
            i += 1;
        }
        if start == i {
            i += 1;
            continue;
        }
        let key = attrs[start..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let vstart = i;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                value = attrs[vstart..i].to_string();
                if i < b.len() {
                    i += 1;
                }
            } else {
                let vstart = i;
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                    i += 1;
                }
                value = attrs[vstart..i].to_string();
            }
        }
        if key == name {
            return Some(value);
        }
    }
    None
}

#[derive(Clone, Copy, Default)]
struct StyleFlags {
    bold: bool,
    italic: bool,
    underline: bool,
}
impl StyleFlags {
    fn any(self) -> bool {
        self.bold || self.italic || self.underline
    }
}

fn style_flags(attrs: &str) -> StyleFlags {
    let mut flags = StyleFlags::default();
    let Some(style) = attr_value(attrs, "style") else { return flags };
    for decl in style.split(';') {
        let Some((prop, value)) = decl.split_once(':') else { continue };
        let (prop, value) = (prop.trim().to_ascii_lowercase(), value.trim().to_ascii_lowercase());
        match prop.as_str() {
            "font-weight" => {
                if value == "bold" || value == "bolder" || value.parse::<u32>().is_ok_and(|n| n >= 600) {
                    flags.bold = true;
                }
            }
            "font-style" => {
                if value.starts_with("italic") || value.starts_with("oblique") {
                    flags.italic = true;
                }
            }
            "text-decoration" | "text-decoration-line" => {
                if value.contains("underline") {
                    flags.underline = true;
                }
            }
            _ => {}
        }
    }
    flags
}

fn clean_href(raw: &str) -> Option<String> {
    let decoded = decode_entities(raw.trim());
    let s: String = decoded.chars().filter(|c| !c.is_control()).collect();
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("mailto:") {
        Some(s)
    } else if s.starts_with("//") {
        Some(format!("https:{s}"))
    } else {
        None
    }
}

fn collapse_ws(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let ws = |c: char| c.is_whitespace() || c == '\u{00a0}';
    let lead = s.chars().next().is_some_and(ws);
    let trail = s.chars().last().is_some_and(ws);
    let mut out = String::new();
    let mut pending = false;
    for ch in s.chars() {
        if ws(ch) {
            if !out.is_empty() {
                pending = true;
            }
        } else {
            if pending {
                out.push(' ');
                pending = false;
            }
            out.push(ch);
        }
    }
    if out.is_empty() {
        return " ".into();
    }
    let mut res = String::new();
    if lead {
        res.push(' ');
    }
    res.push_str(&out);
    if trail && !res.ends_with(' ') {
        res.push(' ');
    }
    res
}

struct HtmlBuilder {
    blocks: Vec<HtmlBlock>,
    spans: Vec<HtmlSpan>,
    style: HtmlSpan,
    /// Previous style for each open inline/formatting tag.
    style_stack: Vec<(String, HtmlSpan)>,
    kind: HtmlKind,
    quote_depth: u8,
    /// Each list: (ordered, next counter).
    lists: Vec<(bool, u32)>,
    pending_marker: Option<String>,
    in_pre: bool,
}

impl HtmlBuilder {
    fn new() -> Self {
        HtmlBuilder { blocks: vec![], spans: vec![], style: HtmlSpan::default(), style_stack: vec![], kind: HtmlKind::Paragraph, quote_depth: 0, lists: vec![], pending_marker: None, in_pre: false }
    }
    fn push_style(&mut self, tag: &str) {
        self.style_stack.push((tag.to_string(), self.style.clone()));
    }
    fn pop_style(&mut self, tag: &str) {
        if let Some(pos) = self.style_stack.iter().rposition(|(n, _)| n == tag) {
            while self.style_stack.len() > pos {
                if let Some((_, prev)) = self.style_stack.pop() {
                    self.style = prev;
                }
            }
        }
    }
    fn apply_flags(&mut self, flags: StyleFlags) {
        self.style.bold |= flags.bold;
        self.style.italic |= flags.italic;
        self.style.underline |= flags.underline;
    }
    fn push_text(&mut self, raw: &str) {
        let decoded = decode_entities(raw);
        let text = if self.in_pre { decoded.replace("\r\n", "\n").replace('\r', "\n") } else { collapse_ws(&decoded.replace('\0', "")) };
        if text.is_empty() {
            return;
        }
        let mut span = self.style.clone();
        span.text = text;
        self.spans.push(span);
    }
    fn push_literal(&mut self, text: &str) {
        let mut span = self.style.clone();
        span.text = text.to_string();
        self.spans.push(span);
    }
    fn set_marker(&mut self) {
        if let Some((ordered, counter)) = self.lists.last_mut() {
            if *ordered {
                *counter += 1;
                self.pending_marker = Some(format!("{}.", *counter));
            } else {
                self.pending_marker = Some("•".into());
            }
        }
    }
    fn flush(&mut self) {
        let marker = self.pending_marker.take();
        if self.kind == HtmlKind::Code {
            let text: String = self.spans.drain(..).map(|s| s.text).collect();
            let text = text.trim_matches('\n');
            if !text.trim().is_empty() {
                self.blocks.push(HtmlBlock {
                    kind: HtmlKind::Code,
                    spans: vec![HtmlSpan { text: text.to_string(), code: true, ..Default::default() }],
                    indent: (self.lists.len() as u8).min(6),
                    marker,
                    quote: self.quote_depth > 0,
                });
            }
            return;
        }
        // Trim spaces at the edges of the block, then merge look-alike neighbours.
        while let Some(first) = self.spans.first_mut() {
            let trimmed = first.text.trim_start().to_string();
            if trimmed.is_empty() {
                self.spans.remove(0);
            } else {
                first.text = trimmed;
                break;
            }
        }
        while let Some(last) = self.spans.last_mut() {
            let trimmed = last.text.trim_end().to_string();
            if trimmed.is_empty() {
                self.spans.pop();
            } else {
                last.text = trimmed;
                break;
            }
        }
        let mut merged: Vec<HtmlSpan> = vec![];
        for span in self.spans.drain(..) {
            if span.text.is_empty() {
                continue;
            }
            if let Some(last) = merged.last_mut() {
                if last.bold == span.bold && last.italic == span.italic && last.underline == span.underline && last.code == span.code && last.link == span.link {
                    last.text.push_str(&span.text);
                    continue;
                }
            }
            merged.push(span);
        }
        if !merged.is_empty() {
            let kind = std::mem::replace(&mut self.kind, HtmlKind::Paragraph);
            self.blocks.push(HtmlBlock { kind, spans: merged, indent: (self.lists.len() as u8).min(6), marker, quote: self.quote_depth > 0 });
        }
    }
}

/// Turns an HTML mail body into simple blocks and inline spans that Smooth can draw: headings,
/// paragraphs, bold/italic/underline/inline code, safe links, lists, quotes, code blocks and rules.
/// Scripts, styles, hidden preview text and remote images are dropped.
pub fn parse_html(html: &str) -> Vec<HtmlBlock> {
    let mut b = HtmlBuilder::new();
    let mut skip: Option<(String, usize)> = None;
    for tok in tokenize_html(html) {
        match tok {
            HtmlToken::Text(t) => {
                if skip.is_none() {
                    b.push_text(&t);
                }
            }
            HtmlToken::Open { name, attrs, self_closing } => {
                if let Some((stag, depth)) = &mut skip {
                    if !self_closing && *stag == name {
                        *depth += 1;
                    }
                    continue;
                }
                let lower_attrs = attrs.to_ascii_lowercase();
                let hidden = ["display:none", "display: none", "visibility:hidden", "visibility: hidden", "mso-hide:all"].iter().any(|x| lower_attrs.replace(' ', "").contains(&x.replace(' ', "")));
                if !self_closing && (matches!(name.as_str(), "script" | "style" | "head" | "title" | "noscript" | "svg" | "template") || hidden) {
                    skip = Some((name, 1));
                    continue;
                }
                match name.as_str() {
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        b.flush();
                        b.kind = HtmlKind::Heading(name[1..].parse::<u8>().unwrap_or(2));
                    }
                    "p" | "div" | "section" | "article" | "header" | "footer" | "main" | "aside" | "center" | "table" | "tbody" | "thead" | "tr" | "td" | "th" => {
                        b.flush();
                        let flags = style_flags(&attrs);
                        if flags.any() {
                            b.push_style(&name);
                            b.apply_flags(flags);
                        }
                    }
                    "ul" | "ol" => {
                        b.flush();
                        b.lists.push((name == "ol", 0));
                    }
                    "li" => {
                        b.flush();
                        b.set_marker();
                    }
                    "blockquote" => {
                        b.flush();
                        b.quote_depth = b.quote_depth.saturating_add(1);
                    }
                    "pre" => {
                        b.flush();
                        b.kind = HtmlKind::Code;
                        b.in_pre = true;
                    }
                    "hr" => {
                        b.flush();
                        b.blocks.push(HtmlBlock { kind: HtmlKind::Rule, spans: vec![], indent: 0, marker: None, quote: false });
                    }
                    "br" => {
                        if b.in_pre {
                            b.push_literal("\n");
                        } else {
                            b.flush();
                        }
                    }
                    "b" | "strong" => {
                        b.push_style(&name);
                        b.style.bold = true;
                    }
                    "i" | "em" => {
                        b.push_style(&name);
                        b.style.italic = true;
                    }
                    "u" | "ins" => {
                        b.push_style(&name);
                        b.style.underline = true;
                    }
                    "code" | "kbd" | "samp" | "tt" => {
                        b.push_style(&name);
                        b.style.code = true;
                    }
                    "a" => {
                        b.push_style(&name);
                        b.style.link = attr_value(&attrs, "href").and_then(|h| clean_href(&h));
                    }
                    "span" | "font" | "small" | "label" | "sub" | "sup" => {
                        let flags = style_flags(&attrs);
                        if flags.any() {
                            b.push_style(&name);
                            b.apply_flags(flags);
                        }
                    }
                    _ => {}
                }
            }
            HtmlToken::Close(name) => {
                if let Some((stag, depth)) = &mut skip {
                    if *stag == name {
                        *depth = depth.saturating_sub(1);
                        if *depth == 0 {
                            skip = None;
                        }
                    }
                    continue;
                }
                match name.as_str() {
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        b.flush();
                        b.kind = HtmlKind::Paragraph;
                    }
                    "p" | "div" | "section" | "article" | "header" | "footer" | "main" | "aside" | "center" | "table" | "tbody" | "thead" | "tr" | "td" | "th" => {
                        b.flush();
                        b.pop_style(&name);
                    }
                    "li" => b.flush(),
                    "ul" | "ol" => {
                        b.flush();
                        b.lists.pop();
                    }
                    "blockquote" => {
                        b.flush();
                        b.quote_depth = b.quote_depth.saturating_sub(1);
                    }
                    "pre" => {
                        b.flush();
                        b.in_pre = false;
                        b.kind = HtmlKind::Paragraph;
                    }
                    "b" | "strong" | "i" | "em" | "u" | "ins" | "code" | "kbd" | "samp" | "tt" | "a" | "span" | "font" | "small" | "label" | "sub" | "sup" => b.pop_style(&name),
                    _ => {}
                }
            }
        }
    }
    b.flush();
    b.blocks
}

// ---------------------------------------------------------------- Verification codes

const CODE_STRONG: &[&str] = &[
    "verification code",
    "verification",
    "verify your",
    "security code",
    "login code",
    "sign-in code",
    "sign in code",
    "one-time code",
    "one time code",
    "one-time password",
    "passcode",
    "authentication code",
    "auth code",
    "confirmation code",
    "2fa code",
    "guard code",
    "two-factor",
    "two factor",
    "otp",
    "验证码",
    "驗證碼",
    "校验码",
    "安全码",
    "动态码",
    "動態碼",
    "短信码",
    "登录验证码",
    "認証コード",
    "認証番号",
    "인증번호",
    "인증 코드",
];

const CODE_PROMO: &[&str] = &["promo", "discount", "coupon", "offer", "sale", "off your", "unsubscribe", "shop now", "优惠", "折扣", "促销"];

fn has_strong(s: &str) -> bool {
    let l = s.to_lowercase();
    CODE_STRONG.iter().any(|k| l.contains(k))
}

fn has_code_word(s: &str) -> bool {
    let l = s.to_lowercase();
    l.contains("code") || l.contains("passcode") || l.contains("pin") || s.contains("验证") || s.contains("驗證") || s.contains("校验") || s.contains("認証") || s.contains("인증")
}

fn is_promo(s: &str) -> bool {
    let l = s.to_lowercase();
    CODE_PROMO.iter().any(|k| l.contains(k))
}

#[derive(Clone, Debug)]
struct FoundCode {
    code: String,
    score: i32,
}

fn clean_number(line: &str, start: usize, end: usize, lenient: bool) -> Option<FoundCode> {
    let b = line.as_bytes();
    let len = end - start;
    if !(4..=8).contains(&len) || (lenient && len != 6) {
        return None;
    }
    let bad = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'/' | b'_' | b'+');
    if start > 0 && bad(b[start - 1]) || end < b.len() && bad(b[end]) {
        return None;
    }
    // A full stop or colon is sentence punctuation after a code, but a decimal point, thousands
    // separator or time separator when another digit sits on its other side.
    let digit_at = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    if start > 0 && matches!(b[start - 1], b'.' | b':') && start >= 2 && digit_at(start - 2) {
        return None;
    }
    if end < b.len() && matches!(b[end], b'.' | b':') && digit_at(end + 1) {
        return None;
    }
    // Number grouping with commas: 123,456 is not a code.
    if b.get(end) == Some(&b',') && b.get(end + 1).is_some_and(u8::is_ascii_digit) || start >= 2 && b.get(start - 1) == Some(&b',') && b[start - 2].is_ascii_digit() {
        return None;
    }
    let value: u32 = line[start..end].parse().ok()?;
    // A four-digit year is not a code.
    if len == 4 && (1900..=2100).contains(&value) {
        return None;
    }
    let score = match len {
        6 => 100,
        4 => 80,
        8 => 75,
        5 => 60,
        _ => 45,
    };
    Some(FoundCode { code: line[start..end].to_string(), score })
}

fn numeric_codes(line: &str, lenient: bool) -> Vec<FoundCode> {
    let b = line.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if let Some(c) = clean_number(line, start, i, lenient) {
                out.push(c);
            }
        } else {
            i += 1;
        }
    }
    out
}

fn alpha_codes(line: &str) -> Vec<FoundCode> {
    let b = line.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphanumeric() {
            let start = i;
            while i < b.len() && b[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let token = &line[start..i];
            let len = token.len();
            if (5..=8).contains(&len) && token.bytes().any(|c| c.is_ascii_digit()) && token.bytes().any(|c| c.is_ascii_alphabetic()) {
                out.push(FoundCode { code: token.to_string(), score: 55 });
            }
        } else {
            i += 1;
        }
    }
    out
}

/// The best code on one line: six digits beat other lengths; mixed letters and digits only when
/// the line calls it a verification code, so a discount code like SAVE20 is not mistaken for one.
fn best_on_line(line: &str, lenient: bool, allow_alpha: bool) -> Option<String> {
    let nums = numeric_codes(line, lenient);
    if let Some(c) = nums.into_iter().min_by(|a, b| b.score.cmp(&a.score)) {
        return Some(c.code);
    }
    if allow_alpha {
        if let Some(c) = alpha_codes(line).into_iter().next() {
            return Some(c.code);
        }
    }
    None
}

/// Finds a verification code in a mail's subject and readable text. Conservative on purpose:
/// no verification wording, no code; years, dates, amounts and grouped numbers are ignored.
pub fn extract_code(subject: &str, text: &str) -> Option<String> {
    let subj_strong = has_strong(subject);
    let subj_generic = has_code_word(subject) && !is_promo(subject);
    if subj_strong || subj_generic {
        if let Some(c) = best_on_line(subject, !subj_strong, subj_strong) {
            return Some(c);
        }
    }
    let lines: Vec<&str> = text.lines().take(400).collect();
    // 1. A line that itself says verification code.
    for line in &lines {
        if has_strong(line) {
            if let Some(c) = best_on_line(line, false, true) {
                return Some(c);
            }
        }
    }
    // 2. The code on the line just before or after a verification heading.
    for (i, line) in lines.iter().enumerate() {
        if has_strong(line) {
            for j in [usize::MAX, 1, 2] {
                let idx = if j == usize::MAX { i.checked_sub(1) } else { Some(i + j) };
                if let Some(next) = idx.and_then(|k| lines.get(k)) {
                    if let Some(c) = best_on_line(next, false, true) {
                        return Some(c);
                    }
                }
            }
        }
    }
    // 3. Generic wording: only a plain number, never a mixed promo code.
    for line in &lines {
        if has_code_word(line) && !is_promo(line) {
            if let Some(c) = best_on_line(line, false, false) {
                return Some(c);
            }
        }
    }
    // 4. Verification wording somewhere, but the code is on its own or in a table. Look near the top.
    let head: String = text.chars().take(1800).collect();
    let nums: Vec<FoundCode> = head.lines().flat_map(|l| numeric_codes(l, false)).collect();
    if (subj_strong || has_strong(text)) && !nums.is_empty() {
        if let Some(c) = nums.into_iter().min_by(|a, b| b.score.cmp(&a.score)) {
            return Some(c.code);
        }
    }
    // 5. A subject that says "verification" and mixed letter-digit codes in the opening lines.
    if subj_strong {
        for line in head.lines().take(12) {
            if let Some(c) = alpha_codes(line).into_iter().next() {
                return Some(c.code);
            }
        }
    }
    None
}

/// Whether a subject or snippet is worth fetching the whole message for, looking for a code.
pub fn mentions_verification(subject: &str, text: &str) -> bool {
    has_strong(subject) || has_code_word(subject) || has_strong(text) || has_code_word(text)
}

// ---------------------------------------------------------------- Gmail batch

/// Gmail's batch endpoint: several REST calls in one HTTPS round trip.
pub const BATCH_URL: &str = "https://gmail.googleapis.com/batch/gmail/v1";

/// One call inside a multipart batch response.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BatchPart {
    pub status: u16,
    pub body: String,
}

/// Builds the multipart request for GET calls, in the order given. `Content-ID` is `<itemN>`.
pub fn batch_body(boundary: &str, paths: &[&str]) -> String {
    let mut out = String::new();
    for (i, path) in paths.iter().enumerate() {
        out.push_str("--");
        out.push_str(boundary);
        out.push_str("\r\nContent-Type: application/http\r\nContent-ID: <item");
        out.push_str(&i.to_string());
        out.push_str(">\r\n\r\nGET ");
        out.push_str(path);
        out.push_str(" HTTP/1.1\r\n\r\n");
    }
    out.push_str("--");
    out.push_str(boundary);
    out.push_str("--\r\n");
    out
}

fn batch_boundary(content_type: &str) -> Option<String> {
    content_type.split(';').find_map(|p| {
        let p = p.trim();
        p.strip_prefix("boundary=").map(|b| b.trim().trim_matches('"').to_string()).filter(|b| !b.is_empty())
    })
}

/// Reads the parts of a `multipart/mixed` batch response, in order. Sub-request failures stay in
/// their part (for example 404 with a JSON error); the batch itself is still a 200.
pub fn parse_batch_response(content_type: &str, body: &str) -> Vec<BatchPart> {
    let Some(boundary) = batch_boundary(content_type) else { return vec![] };
    let normalized = body.replace("\r\n", "\n");
    let delimiter = format!("--{boundary}");
    let mut parts = vec![];
    for raw in normalized.split(&delimiter) {
        let seg = raw.trim_start_matches('\n');
        if seg.is_empty() || seg.starts_with("--") {
            continue;
        }
        // Outer part headers (Content-Type: application/http, Content-ID) end at the first blank line.
        let content = match seg.split_once("\n\n") {
            Some((outer, rest)) if !outer.trim_start().starts_with("HTTP/") => rest.trim_start_matches('\n'),
            _ => seg,
        };
        let (status_line, rest) = content.split_once('\n').unwrap_or((content, ""));
        if !status_line.starts_with("HTTP/") {
            continue;
        }
        let Some(status) = status_line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()) else { continue };
        let payload = rest.split_once("\n\n").map_or("", |(_, b)| b).trim_end();
        parts.push(BatchPart { status, body: payload.to_string() });
    }
    parts
}

// ---------------------------------------------------------------- Gmail sending

/// A raw RFC 5322 message, URL-safe base64 as the Gmail API wants it.
pub fn build_raw_message(to: &str, subject: &str, body: &str, in_reply_to: Option<&str>, references: Option<&str>) -> Result<String, String> {
    let to = encode_addresses(to)?;
    let subject = header_text(subject);
    if subject.is_empty() {
        return Err("Add a subject".into());
    }
    let subject = if needs_encoding(&subject) { encode_word(&subject) } else { subject };
    let mut raw = String::new();
    raw.push_str(&format!("To: {to}\r\n"));
    raw.push_str(&format!("Subject: {subject}\r\n"));
    for (name, value) in [("In-Reply-To", in_reply_to), ("References", references)] {
        if let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) {
            let inner = v.strip_prefix('<').and_then(|s| s.strip_suffix('>')).unwrap_or(v);
            if inner.is_empty() || inner.contains(['\r', '\n', '<', '>']) {
                return Err("That reply cannot be threaded".into());
            }
            raw.push_str(&format!("{name}: <{inner}>\r\n"));
        }
    }
    raw.push_str("MIME-Version: 1.0\r\n");
    raw.push_str("Content-Type: text/plain; charset=UTF-8\r\n");
    raw.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    if normalized.trim().is_empty() {
        return Err("Write something first".into());
    }
    let encoded = base64(normalized.as_bytes());
    for chunk in encoded.as_bytes().chunks(76) {
        raw.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        raw.push_str("\r\n");
    }
    Ok(base64url(raw.as_bytes()))
}

/// What went wrong, in words that suggest what to do.
pub fn friendly_error(status: u16, body: &str) -> String {
    let v: Option<serde_json::Value> = serde_json::from_str(body).ok();
    let error = v.as_ref().and_then(|v| v.pointer("/error/status").or_else(|| v.get("error"))).and_then(|x| x.as_str()).unwrap_or("");
    let description =
        v.as_ref().and_then(|v| v.pointer("/error/message").or_else(|| v.get("error_description")).or_else(|| v.get("error").filter(|x| x.is_string()))).and_then(|x| x.as_str()).unwrap_or("");
    match (status, error) {
        (_, "invalid_grant") => "Google sign-in expired or was revoked. Sign in again.".into(),
        (_, "invalid_client") => "Google did not accept the OAuth client ID or secret.".into(),
        (_, "redirect_uri_mismatch") => "This OAuth client does not allow desktop loopback sign-in. Create a Desktop app client.".into(),
        (_, "access_denied") => "Google sign-in was cancelled.".into(),
        (401, _) | (403, _) if error == "insufficientPermissions" || description.to_ascii_lowercase().contains("scope") => "Google did not grant Gmail access. Sign in again and allow Gmail.".into(),
        (403, _) if error == "accessNotConfigured" || description.to_ascii_lowercase().contains("gmail api") => "Enable the Gmail API in your Google Cloud project first.".into(),
        (403, _) | (429, _) if error == "rateLimitExceeded" || error == "userRateLimitExceeded" => "Gmail is rate limiting requests. Try again in a minute.".into(),
        (401, _) => "Google sign-in expired. Sign in again.".into(),
        _ if status == 0 => {
            if description.is_empty() {
                "Google could not be reached.".into()
            } else {
                description.to_string()
            }
        }
        _ => {
            let base = if description.is_empty() { format!("Google answered HTTP {status}.") } else { description.to_string() };
            if base.chars().count() > 180 {
                base.chars().take(180).collect::<String>() + "…"
            } else {
                base
            }
        }
    }
}

/// Parse one token reply or an error reply.
pub fn parse_token_reply(json: &str) -> TokenReply {
    serde_json::from_str(json).unwrap_or_default()
}

/// Headers of a Gmail message for tests and callers that already have JSON.
pub fn header_map(v: &serde_json::Value) -> HashMap<String, String> {
    v.get("payload").map(parse_headers).unwrap_or_default().into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_all_paddings() {
        for s in ["", "a", "ab", "abc", "abcd", "hello world", "中文"] {
            assert_eq!(String::from_utf8(unbase64(&base64(s.as_bytes())).unwrap()).unwrap(), s);
            assert_eq!(base64url_decode(&base64url(s.as_bytes())).unwrap(), s.as_bytes());
        }
        assert_eq!(base64url(&[251, 255, 190]), "-_--");
        assert_eq!(url_encode("a b&c/中"), "a%20b%26c%2F%E4%B8%AD");
    }

    #[test]
    fn sha256_and_pkce_match_the_standards() {
        assert_eq!(sha256(b"abc").iter().map(|b| format!("{b:02x}")).collect::<String>(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha256(b"").iter().map(|b| format!("{b:02x}")).collect::<String>(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        // RFC 7636 appendix B.
        assert_eq!(pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let u = auth_url("id.apps.googleusercontent.com", "http://127.0.0.1:43210", "st ate", "chal", "");
        assert!(u.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
        for part in
            ["access_type=offline", "prompt=consent", "response_type=code", "code_challenge_method=S256", "code_challenge=chal", "state=st%20ate", "redirect_uri=http%3A%2F%2F127.0.0.1%3A43210"]
        {
            assert!(u.contains(part), "{part} missing in {u}");
        }
    }

    #[test]
    fn encoded_words_decode_and_encode() {
        assert_eq!(decode_header("=?UTF-8?B?5L2g5aW9?= =?UTF-8?B?5LiW55WM?="), "你好世界");
        assert_eq!(decode_header("=?utf-8?Q?Hello_=E4=B8=96=E7=95=8C?="), "Hello 世界");
        assert_eq!(decode_header("Re: =?UTF-8?B?5rWL6K+V?= mail"), "Re: 测试 mail");
        let word = encode_word("Weekly 中文 digest");
        assert!(word.contains("=?UTF-8?B?"));
        assert_eq!(decode_header(&word), "Weekly 中文 digest");
    }

    #[test]
    fn senders_are_split_into_name_and_address() {
        assert_eq!(parse_from("\"Last, First\" <a@b.c>"), ("Last, First".into(), "a@b.c".into()));
        assert_eq!(parse_from("=?UTF-8?B?5byg5LiJ?= <z@example.com>"), ("张三".into(), "z@example.com".into()));
        assert_eq!(parse_from("<only@example.com>"), ("only@example.com".into(), "only@example.com".into()));
        assert_eq!(parse_from("bare@example.com"), ("bare".into(), "bare@example.com".into()));
    }

    #[test]
    fn html_mail_becomes_readable_text() {
        let html = "<html><head><style>p{color:red}</style></head><body><p>Hello&nbsp;<b>world</b>,</p><script>bad()</script><p>5 &lt; 6 &amp; &#x4E2D;&#25991;</p><ul><li>One</li><li>Two</li></ul></body></html>";
        let text = html_to_text(html);
        assert!(text.contains("Hello world,"), "{text}");
        assert!(text.contains("5 < 6 & 中文"), "{text}");
        assert!(text.contains("• One"), "{text}");
        assert!(!text.contains("bad()") && !text.contains("color:red"), "{text}");
    }

    #[test]
    fn mime_message_is_urlsafe_and_threads_replies() {
        let raw = build_raw_message("Alice <alice@example.com>", "测试 subject", "Hello\nWorld", Some("<m1@mail>"), Some("<m1@mail>")).unwrap();
        let decoded = String::from_utf8(base64url_decode(&raw).unwrap()).unwrap();
        assert!(decoded.contains("In-Reply-To: <m1@mail>\r\n"), "{decoded}");
        assert!(decoded.contains("References: <m1@mail>\r\n"));
        assert!(decoded.contains("Subject: =?UTF-8?B?"));
        assert!(decoded.contains("Content-Transfer-Encoding: base64"));
        let body = decoded.split("\r\n\r\n").nth(1).unwrap().replace("\r\n", "");
        assert_eq!(String::from_utf8(unbase64(&body).unwrap()).unwrap(), "Hello\nWorld");
        assert!(build_raw_message("a@b.c\r\nBcc: x@y.z", "s", "b", None, None).is_err());
        assert!(build_raw_message("not an address", "s", "b", None, None).is_err());
        assert!(build_raw_message("a@b.c", " ", "b", None, None).is_err());
        assert!(build_raw_message("a@b.c", "s", " \n", None, None).is_err());
        assert!(build_raw_message("a@b.c", "s", "b", Some("<x\r\nBcc: y>"), None).is_err());
    }

    #[test]
    fn verification_codes_are_found_without_grasping_at_other_numbers() {
        assert_eq!(extract_code("Your verification code", "Your verification code is 482913. It expires in 10 minutes.").as_deref(), Some("482913"));
        assert_eq!(extract_code("Security alert", "Verification code:\n\n  918264\n\nDo not share it.").as_deref(), Some("918264"));
        assert_eq!(extract_code("登录提醒", "您的验证码是 482913，5 分钟内有效。").as_deref(), Some("482913"));
        assert_eq!(extract_code("Your login code", "4829 is your login code.").as_deref(), Some("4829"));
        assert_eq!(extract_code("Your Steam Guard code", "Steam Guard\n\nK7X9P").as_deref(), Some("K7X9P"));
        assert_eq!(extract_code("Verify your email", "Sent on 2026-12-28. Order 123,456 is ready. Use code 731904 to verify your email.").as_deref(), Some("731904"));
        // A four-digit year is not a code, and dates are not numbers of their own.
        assert_eq!(extract_code("Your verification code", "Copyright 2026. Verification code: 482913. Date: 2026-12-28.").as_deref(), Some("482913"));
        assert_eq!(extract_code("Your verification code", "Date: 2026-12-28. Copyright 2026."), None);
        // No verification wording: no notification, even for a prominent number.
        assert_eq!(extract_code("Your order", "Order 918264 has shipped and will arrive on Tuesday."), None);
        assert_eq!(extract_code("Weekly sale", "Use code SAVE20 for 20% off your next order."), None);
        assert_eq!(extract_code("Your verification code", "Code: 12:45 and 123,456 and 2026."), None);
    }

    #[test]
    fn batch_requests_and_responses_keep_their_parts_in_order() {
        let request = batch_body("smooth_b1", &["/gmail/v1/users/me/labels/INBOX", "/gmail/v1/users/me/messages/abc?format=metadata"]);
        assert!(request.starts_with("--smooth_b1\r\nContent-Type: application/http\r\nContent-ID: <item0>\r\n\r\nGET /gmail/v1/users/me/labels/INBOX HTTP/1.1\r\n\r\n"));
        assert!(request.contains("Content-ID: <item1>\r\n\r\nGET /gmail/v1/users/me/messages/abc?format=metadata HTTP/1.1\r\n\r\n--smooth_b1--\r\n"));
        let response = "--smooth_b1\r\nContent-Type: application/http\r\nContent-ID: <response-item0>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{\r\n  \"messagesUnread\": 2055\r\n}\r\n--smooth_b1\r\nContent-Type: application/http\r\nContent-ID: <response-item1>\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n{\"error\":{\"code\":404}}\r\n--smooth_b1--\r\n";
        let parts = parse_batch_response("multipart/mixed; boundary=smooth_b1", response);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].status, 200);
        assert_eq!(parse_unread(&parts[0].body), Some(2055));
        assert_eq!(parts[1].status, 404);
        assert!(parts[1].body.contains("\"code\":404"));
        assert_eq!(parse_batch_response("multipart/mixed; boundary=\"smooth_b1\"", response).len(), 2);
        assert!(parse_batch_response("application/json", "{}").is_empty());
        assert!(mentions_verification("Security alert", "Use your passcode"));
        assert!(!mentions_verification("Weekly digest", "Five interesting links"));
    }

    #[test]
    fn html_mail_becomes_styled_safe_blocks() {
        let html = r##"<html><head><style>.x{color:red}</style></head><body>
            <div style="display:none">Secret preheader</div>
            <h1>Move your model config</h1>
            <p>Hi <b>Lonivxy</b>, <a href="https://openrouter.ai/x?a=1&amp;b=2">create a preset</a> today.</p>
            <hr>
            <ul><li>First <i>item</i></li><li>Second</li></ul>
            <ol><li>Step one</li></ol>
            <blockquote><p>Quoted advice</p></blockquote>
            <pre>line 1
line 2</pre>
            <script>alert(1)</script>
            <p><a href="javascript:alert(1)">bad link</a></p>
        </body></html>"##;
        let blocks = parse_html(html);
        assert_eq!(blocks[0].kind, HtmlKind::Heading(1));
        assert_eq!(blocks[0].spans[0].text, "Move your model config");
        assert!(!blocks.iter().any(|b| b.spans.iter().any(|s| s.text.contains("Secret"))));
        assert!(!blocks.iter().any(|b| b.spans.iter().any(|s| s.text.contains("alert"))));
        let para = blocks.iter().find(|b| b.spans.first().is_some_and(|s| s.text.starts_with("Hi "))).unwrap();
        assert!(para.spans.iter().any(|s| s.text == "Lonivxy" && s.bold));
        let link = para.spans.iter().find(|s| s.link.is_some()).unwrap();
        assert_eq!(link.text, "create a preset");
        assert_eq!(link.link.as_deref(), Some("https://openrouter.ai/x?a=1&b=2"));
        assert!(blocks.iter().any(|b| b.kind == HtmlKind::Rule));
        let items: Vec<_> = blocks.iter().filter(|b| b.marker.is_some()).collect();
        assert_eq!(items.iter().map(|b| b.marker.clone().unwrap()).collect::<Vec<_>>(), ["•", "•", "1."]);
        assert!(items[0].spans.iter().any(|s| s.text == "item" && s.italic));
        assert!(blocks.iter().any(|b| b.quote && b.spans[0].text == "Quoted advice"));
        let code = blocks.iter().find(|b| b.kind == HtmlKind::Code).unwrap();
        assert!(blocks.iter().any(|b| b.kind == HtmlKind::Code && b.spans[0].text == "line 1\nline 2"), "{code:?}");
        let bad = blocks.iter().find(|b| b.spans.first().is_some_and(|s| s.text == "bad link")).unwrap();
        assert!(bad.spans[0].link.is_none());
        // A display:none style with spacing must hide its content too.
        assert!(parse_html("<div style=\"display: none\">hidden</div><p>shown</p>").iter().all(|b| b.spans.iter().all(|s| s.text != "hidden")));
    }

    #[test]
    fn gmail_json_is_read() {
        let list = r#"{"messages":[{"id":"m1","threadId":"t1"},{"id":"m2"}],"nextPageToken":"page2"}"#;
        assert_eq!(parse_list_ids(list), vec!["m1", "m2"]);
        assert_eq!(parse_list_page(list).1.as_deref(), Some("page2"));
        assert_eq!(parse_list_page(r#"{"messages":[]}"#).1, None);
        assert_eq!(MailFilter::Important.with_search(" invoice "), "invoice");
        assert_eq!(MailFilter::Important.with_search("  "), "in:inbox is:important");
        assert_eq!(MailFilter::Promotions.with_search(""), "in:inbox category:promotions");
        assert_eq!(MailFilter::ALL.len(), 8);
        assert_eq!(parse_unread(r#"{"messagesUnread":7}"#), Some(7));
        assert_eq!(parse_profile_email(r#"{"emailAddress":"me@example.com"}"#), Some("me@example.com".into()));
        let meta = r#"{"id":"m1","threadId":"t1","labelIds":["INBOX","UNREAD"],"snippet":"A peek","internalDate":"1767225600123","payload":{"headers":[{"name":"From","value":"=?UTF-8?B?5byg5LiJ?= <z@example.com>"},{"name":"Subject","value":"=?UTF-8?B?5L2g5aW9?="}]}}"#;
        let s = parse_summary(meta).unwrap();
        assert_eq!(s.from, "张三");
        assert_eq!(s.email, "z@example.com");
        assert_eq!(s.subject, "你好");
        assert_eq!(s.date, 1_767_225_600);
        assert!(s.unread);
        assert_eq!(s.snippet, "A peek");
        let full = r#"{"id":"m2","threadId":"t2","snippet":"snip","internalDate":"1767225600000","payload":{"mimeType":"multipart/alternative","headers":[{"name":"From","value":"A <a@b.c>"},{"name":"To","value":"Me <me@b.c>"},{"name":"Subject","value":"Hi"},{"name":"Message-ID","value":"<m2@mail>"}],"parts":[{"mimeType":"text/plain","body":{"data":"UGxhaW4gdGV4dA"}},{"mimeType":"text/html","body":{"data":"PGI+SFRNTDwvYj4"}}]}}"#;
        let m = parse_message(full).unwrap();
        assert_eq!(m.body, "Plain text");
        assert_eq!(m.to, "Me <me@b.c>");
        assert_eq!(m.message_id, "<m2@mail>");
        assert_eq!(m.from_email, "a@b.c");
        assert!(m.html.as_deref().is_some_and(|h| h.contains("<b>HTML</b>")));
        let html_only = full.replace("UGxhaW4gdGV4dA", "");
        let hm = parse_message(&html_only).unwrap();
        assert_eq!(hm.body, "HTML");
        assert!(hm.html.is_some());
        let tok = parse_token_reply(r#"{"access_token":"at","refresh_token":"rt","expires_in":3599}"#);
        assert_eq!((tok.access_token.as_deref(), tok.refresh_token.as_deref(), tok.expires_in), (Some("at"), Some("rt"), Some(3599)));
        assert!(friendly_error(400, r#"{"error":"invalid_grant","error_description":"Bad Request"}"#).contains("expired"));
        assert!(friendly_error(403, r#"{"error":{"status":"PERMISSION_DENIED","message":"Gmail API has not been used"}}"#).contains("Gmail API"));
    }
}
