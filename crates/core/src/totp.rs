//! Time-based one-time passwords (RFC 6238) for the 2FA codes on the bar.
//!
//! Secrets never leave this PC: they are kept in `totp.json` in Smooth's data folder and
//! the codes are computed here, without any network or new dependency.

use serde_json::Value;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha256,
}

/// One authenticator entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpAccount {
    pub name: String,
    /// The decoded base32 secret. Never shown in the interface.
    pub secret: Vec<u8>,
    pub digits: usize,
    pub period: u64,
    pub hash: Hash,
}

impl TotpAccount {
    /// The code at a Unix time in seconds.
    pub fn code_at(&self, unix: i64) -> String {
        let period = self.period.max(1);
        let counter = unix.max(0) as u64 / period;
        let mac: Vec<u8> = match self.hash {
            Hash::Sha1 => hmac_sha1(&self.secret, &counter.to_be_bytes()).to_vec(),
            Hash::Sha256 => hmac_sha256(&self.secret, &counter.to_be_bytes()).to_vec(),
        };
        let off = (mac[mac.len() - 1] & 0x0f) as usize;
        let bin = ((mac[off] as u32 & 0x7f) << 24)
            | ((mac[off + 1] as u32) << 16)
            | ((mac[off + 2] as u32) << 8)
            | mac[off + 3] as u32;
        let digits = self.digits.clamp(4, 10) as u32;
        format!("{:0width$}", bin as u64 % 10u64.pow(digits), width = digits as usize)
    }

    /// Seconds until the current code changes, from `1` to `period`.
    pub fn left_at(&self, unix: i64) -> u64 {
        let period = self.period.max(1) as i64;
        (period - unix.rem_euclid(period)) as u64
    }

    /// How much of the current code's life has passed, `0.0` to `1.0`.
    pub fn progress_at(&self, unix: i64) -> f32 {
        let period = self.period.max(1) as f32;
        let left = self.left_at(unix) as f32;
        (1.0 - left / period).clamp(0.0, 1.0)
    }
}

/// Reads either `{"accounts": [...]}` or a bare list of entries. An entry has a `name` and either
/// a raw base32 `secret` (with optional `digits`, `period`, `algorithm`) or an `otpauth://totp/...`
/// `uri`. A `name` always wins over the one inside the URI.
pub fn parse_accounts(text: &str) -> Result<Vec<TotpAccount>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
    let list = match &v {
        Value::Array(a) => a,
        Value::Object(o) => o.get("accounts").and_then(|a| a.as_array()).ok_or("expected {\"accounts\": [...]} or a list")?,
        _ => return Err("expected {\"accounts\": [...]} or a list".into()),
    };
    let mut out = Vec::new();
    for (i, item) in list.iter().enumerate() {
        let at = format!("account {}: ", i + 1);
        let name = item.get("name").and_then(|x| x.as_str()).map(str::trim).unwrap_or("");
        let mut acc = match item.get("uri").or_else(|| item.get("otpauth")).and_then(|x| x.as_str()) {
            Some(uri) => from_uri(uri).map_err(|e| at + &e)?,
            None => {
                let secret = item.get("secret").and_then(|x| x.as_str()).ok_or_else(|| at.clone() + "missing secret or uri")?;
                let key = base32_decode(secret).map_err(|e| at.clone() + &e)?;
                let digits = item.get("digits").and_then(|x| x.as_u64()).unwrap_or(6) as usize;
                let period = item.get("period").and_then(|x| x.as_u64()).unwrap_or(30);
                let hash = parse_hash(item.get("algorithm").and_then(|x| x.as_str()).unwrap_or("SHA1")).map_err(|e| at + &e)?;
                TotpAccount { name: String::new(), secret: key, digits, period, hash }
            }
        };
        if !name.is_empty() {
            acc.name = name.to_string();
        }
        if acc.name.is_empty() {
            acc.name = format!("2FA {}", i + 1);
        }
        out.push(acc);
    }
    Ok(out)
}

fn from_uri(uri: &str) -> Result<TotpAccount, String> {
    let rest = uri.strip_prefix("otpauth://").ok_or("not an otpauth:// URI")?;
    let (kind, rest) = rest.split_once('/').ok_or("missing label")?;
    if !kind.eq_ignore_ascii_case("totp") {
        return Err(format!("unsupported type '{kind}', only totp is supported"));
    }
    let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
    let label = pct_decode(label);
    let mut secret: Option<String> = None;
    let mut digits = 6usize;
    let mut period = 30u64;
    let mut hash = Hash::Sha1;
    let mut issuer = String::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = pct_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(v),
            "digits" => digits = v.parse().map_err(|_| "digits is not a number")?,
            "period" => period = v.parse().map_err(|_| "period is not a number")?,
            "algorithm" => hash = parse_hash(&v)?,
            "issuer" => issuer = v,
            _ => {}
        }
    }
    let key = base32_decode(secret.as_deref().ok_or("missing secret")?).map_err(|e| e.to_string())?;
    if period == 0 {
        return Err("period must be at least 1".into());
    }
    // "GitHub:alice@example.com" → GitHub; otherwise the label, then the issuer.
    let label = label.trim();
    let name = match label.split_once(':') {
        Some((a, _)) if !a.trim().is_empty() => a.trim().to_string(),
        _ if !label.is_empty() => label.to_string(),
        _ => issuer.trim().to_string(),
    };
    Ok(TotpAccount { name, secret: key, digits, period, hash })
}

fn parse_hash(s: &str) -> Result<Hash, String> {
    match s.trim().to_ascii_uppercase().replace('-', "").as_str() {
        "SHA1" | "" => Ok(Hash::Sha1),
        "SHA256" => Ok(Hash::Sha256),
        other => Err(format!("unsupported algorithm '{other}' (use SHA1 or SHA256)")),
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// RFC 4648 base32, as authenticator apps show it: case does not matter, spaces and dashes are
/// ignored, padding is optional.
pub fn base32_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for ch in s.chars() {
        if ch == '=' || ch == ' ' || ch == '-' || ch == '_' || ch == '\t' || ch == '\n' || ch == '\r' {
            continue;
        }
        let u = ch.to_ascii_uppercase();
        let v = match u {
            'A'..='Z' => u as u32 - 'A' as u32,
            '2'..='7' => u as u32 - '2' as u32 + 26,
            _ => return Err(format!("invalid base32 character '{ch}'")),
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    if out.is_empty() {
        return Err("secret is empty".into());
    }
    Ok(out)
}

pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..20].copy_from_slice(&sha1(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let ih = sha1(&inner);
    let mut outer = Vec::with_capacity(84);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&ih);
    sha1(&outer)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let ih = sha256(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&ih);
    sha256(&outer)
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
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
        let add = [a, b, c, d, e, f, g, hh];
        for (x, y) in h.iter_mut().zip(add) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn hashes_match_their_standard_vectors() {
        assert_eq!(hex(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&hmac_sha1(b"key", b"The quick brown fox jumps over the lazy dog")), "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");
    }

    #[test]
    fn base32_round_trips() {
        for s in ["JBSWY3DPEHPK3PXP", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "MFRGGZDFMY"] {
            let bytes = base32_decode(s).unwrap();
            assert_eq!(base32_decode(&base32_encode(&bytes)).unwrap(), bytes);
        }
        assert_eq!(base32_decode("jbsw y3dp ehpk 3pxp").unwrap(), base32_decode("JBSWY3DPEHPK3PXP").unwrap());
        assert_eq!(base32_decode("JBSWY3DPEHPK3PXP====").unwrap(), base32_decode("JBSWY3DPEHPK3PXP").unwrap());
        assert!(base32_decode("JBSWY3DP1").is_err());
        assert!(base32_decode("").is_err());
    }

    #[test]
    fn totp_matches_rfc_6238_sha1() {
        let acc = TotpAccount { name: "RFC".into(), secret: b"12345678901234567890".to_vec(), digits: 8, period: 30, hash: Hash::Sha1 };
        for (t, code) in [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ] {
            assert_eq!(acc.code_at(t), code, "at {t}");
        }
    }

    #[test]
    fn totp_matches_rfc_6238_sha256() {
        let acc = TotpAccount { name: "RFC".into(), secret: b"12345678901234567890123456789012".to_vec(), digits: 8, period: 30, hash: Hash::Sha256 };
        for (t, code) in [(59, "46119246"), (1111111109, "68084774"), (1111111111, "67062674"), (1234567890, "91819424"), (2000000000, "90698825")] {
            assert_eq!(acc.code_at(t), code, "at {t}");
        }
    }

    #[test]
    fn countdown_and_progress() {
        let acc = TotpAccount { name: "x".into(), secret: b"12345678901234567890".to_vec(), digits: 6, period: 30, hash: Hash::Sha1 };
        assert_eq!(acc.left_at(0), 30);
        assert_eq!(acc.left_at(29), 1);
        assert_eq!(acc.left_at(30), 30);
        assert_eq!(acc.left_at(31), 29);
        assert_eq!(acc.left_at(59), 1);
        assert!((acc.progress_at(15) - 0.5).abs() < 0.001);
        assert_eq!(acc.code_at(59), acc.code_at(30));
        assert_ne!(acc.code_at(29), acc.code_at(30));
    }

    #[test]
    fn reads_json_and_otpauth() {
        let text = r#"{
            "accounts": [
                {"name": "GitHub", "secret": "JBSWY3DPEHPK3PXP"},
                {"uri": "otpauth://totp/Google%3Ame%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Google&digits=8&period=60"},
                {"name": "Mine", "uri": "otpauth://totp/Old:me?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256"},
                {"secret": "JBSW Y3DP EHPK 3PXP", "digits": 7, "period": 45}
            ]
        }"#;
        let a = parse_accounts(text).unwrap();
        assert_eq!(a.len(), 4);
        assert_eq!((a[0].name.as_str(), a[0].digits, a[0].period, a[0].hash), ("GitHub", 6, 30, Hash::Sha1));
        assert_eq!((a[1].name.as_str(), a[1].digits, a[1].period), ("Google", 8, 60));
        assert_eq!((a[2].name.as_str(), a[2].hash), ("Mine", Hash::Sha256));
        assert_eq!((a[3].name.as_str(), a[3].digits, a[3].period), ("2FA 4", 7, 45));
        let bare = parse_accounts(r#"[{"name":"A","secret":"JBSWY3DPEHPK3PXP"}]"#).unwrap();
        assert_eq!(bare.len(), 1);
        assert!(parse_accounts(r#"[{"name":"A"}]"#).unwrap_err().contains("missing secret"));
        assert!(parse_accounts(r#"[{"secret":"NOPE1"}]"#).unwrap_err().contains("invalid base32"));
        assert!(parse_accounts(r#"[{"uri":"https://example.com"}]"#).unwrap_err().contains("otpauth"));
        assert!(parse_accounts("not json").is_err());
    }
}
