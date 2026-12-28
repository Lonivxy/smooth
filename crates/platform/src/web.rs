//! Fetching documents, and new versions of the program.
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::c_void;
use windows::core::*;
use windows::Win32::Foundation::E_INVALIDARG;
use windows::Win32::Networking::WinHttp::*;

struct Handle(*mut c_void);
impl Handle {
    fn new(p: *mut c_void) -> Result<Handle> {
        if p.is_null() {
            Err(Error::from_thread())
        } else {
            Ok(Handle(p))
        }
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = WinHttpCloseHandle(self.0);
        }
    }
}

const LIMIT: usize = 8 << 20;

/// A complete HTTPS response, whatever its status code.
pub struct HttpResponse {
    pub status: u32,
    pub body: Vec<u8>,
    /// The response's Content-Type header (for example the boundary of a multipart batch).
    pub content_type: String,
}

/// An HTTPS connection pool for one worker thread. Keeping the WinHTTP session and each host's
/// connection handle open lets successive requests reuse the TLS connection instead of resolving
/// DNS and shaking hands again every time. Gmail makes many small requests per refresh, so this
/// is the difference between seconds and a fraction of a second.
pub struct Client {
    // Fields drop in declaration order: connections first, then the session that owns them.
    connects: RefCell<HashMap<(String, u16), Handle>>,
    session: Handle,
}
impl Client {
    pub fn new() -> Result<Client> {
        let agent = HSTRING::from(concat!("Smooth/", env!("CARGO_PKG_VERSION")));
        unsafe {
            let session = Handle::new(WinHttpOpen(&agent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, None, None, 0))?;
            WinHttpSetTimeouts(session.0, 5000, 5000, 8000, 15000)?;
            Ok(Client { connects: RefCell::new(HashMap::new()), session })
        }
    }

    /// Any HTTPS request. The body may be JSON or a form; headers are sent as given. Redirects are
    /// deliberately not followed, so a bearer token never travels to wherever a redirect points.
    pub fn request(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>, limit: usize, mut so_far: impl FnMut(usize)) -> Result<HttpResponse> {
        unsafe {
            let (host, port, host_h, path) = parse_https(url, method)?;
            let key = (host, port);
            let mut attempt = |client: &Client, fresh: bool| -> Result<HttpResponse> {
                let connect = {
                    let mut map = client.connects.borrow_mut();
                    if fresh {
                        map.remove(&key);
                    }
                    if !map.contains_key(&key) {
                        let h = Handle::new(WinHttpConnect(client.session.0, &host_h, port, 0))?;
                        map.insert(key.clone(), h);
                    }
                    map[&key].0
                };
                send_on(client.session.0, connect, method, &path, headers, body, limit, &mut so_far)
            };
            match attempt(self, false) {
                // A pooled connection can be closed by the server while it sits idle. Retrying an
                // idempotent GET on a fresh connection is safe; a POST is never sent twice.
                Err(_) if method == "GET" => attempt(self, true),
                other => other,
            }
        }
    }
}

fn parse_https(url: &str, method: &str) -> Result<(String, u16, HSTRING, HSTRING)> {
    unsafe {
        let wide: Vec<u16> = url.encode_utf16().collect();
        if wide.is_empty() || method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(E_INVALIDARG.into());
        }
        let mut u = URL_COMPONENTS { dwStructSize: size_of::<URL_COMPONENTS>() as u32, dwHostNameLength: u32::MAX, dwUrlPathLength: u32::MAX, ..Default::default() };
        WinHttpCrackUrl(&wide, 0, &mut u)?;
        // Nothing the shell sends has a reason to travel unencrypted.
        if u.nScheme != WINHTTP_INTERNET_SCHEME_HTTPS {
            return Err(E_INVALIDARG.into());
        }
        let host_slice = std::slice::from_raw_parts(u.lpszHostName.0, u.dwHostNameLength as usize);
        let host = String::from_utf16_lossy(host_slice);
        // SAFETY: the host pointer lies inside wide, which outlives this block.
        let after = u.lpszHostName.0.offset_from(wide.as_ptr()) as usize + u.dwHostNameLength as usize;
        let path = HSTRING::from_wide(&request_path(&wide[after..]));
        Ok((host, u.nPort, HSTRING::from_wide(host_slice), path))
    }
}

/// Sends one request on an already open connection. The request handle is closed when this
/// returns, while the connection handle stays open for the next request.
fn send_on(
    session: *mut c_void,
    connect: *mut c_void,
    method: &str,
    path: &HSTRING,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    limit: usize,
    so_far: &mut impl FnMut(usize),
) -> Result<HttpResponse> {
    unsafe {
        let verb = HSTRING::from(method);
        // The session is passed only for timeouts set at creation; requests open on the connection.
        let _ = session;
        let r = Handle::new(WinHttpOpenRequest(connect, &verb, path, None, None, std::ptr::null(), WINHTTP_FLAG_SECURE))?;
        let mut head = String::new();
        for (k, v) in headers {
            if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
                return Err(E_INVALIDARG.into());
            }
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        let head: Vec<u16> = head.encode_utf16().collect();
        let head = (!head.is_empty()).then_some(head.as_slice());
        let (ptr, len) = match body.filter(|b| !b.is_empty()) {
            Some(b) => (Some(b.as_ptr() as *const c_void), b.len() as u32),
            None => (None, 0),
        };
        WinHttpSendRequest(r.0, head, ptr, len, len, 0)?;
        WinHttpReceiveResponse(r.0, std::ptr::null_mut())?;
        let (mut code, mut n) = (0u32, 4u32);
        WinHttpQueryHeaders(r.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, None, Some(&mut code as *mut _ as _), &mut n, std::ptr::null_mut())?;
        // A batch response's multipart boundary is chosen by the server, so read Content-Type.
        let mut ctype = String::new();
        let mut need = 0u32;
        if WinHttpQueryHeaders(r.0, WINHTTP_QUERY_CONTENT_TYPE, None, None, &mut need, std::ptr::null_mut()).is_err() && need > 0 {
            let mut buf = vec![0u16; (need as usize).div_ceil(2) + 1];
            if WinHttpQueryHeaders(r.0, WINHTTP_QUERY_CONTENT_TYPE, None, Some(buf.as_mut_ptr() as *mut _), &mut need, std::ptr::null_mut()).is_ok() {
                let len = (need as usize / 2).min(buf.len());
                ctype = String::from_utf16_lossy(&buf[..len]).trim_matches('\0').trim().to_string();
            }
        }
        let mut out = vec![];
        let mut b = [0u8; 16384];
        loop {
            let mut n = 0;
            WinHttpReadData(r.0, b.as_mut_ptr() as _, b.len() as u32, &mut n)?;
            if n == 0 {
                break;
            }
            let take = (n as usize).min(limit.saturating_sub(out.len()));
            out.extend_from_slice(&b[..take]);
            so_far(out.len());
            if out.len() >= limit {
                break;
            }
        }
        Ok(HttpResponse { status: code, body: out, content_type: ctype })
    }
}

pub fn get(url: &str) -> Result<String> {
    fetch(url, LIMIT, |_| {}).map(|b| String::from_utf8_lossy(&b).into_owned())
}
/// The server has answered that there is no such thing.
pub fn missing(e: &Error) -> bool {
    e.code() == status(404)
}
fn status(code: u32) -> HRESULT {
    HRESULT(0x8019_0000u32 as i32 | code as i32)
}

/// Not more than about `limit` bytes. `so_far` hears how many there are.
pub fn fetch(url: &str, limit: usize, so_far: impl FnMut(usize)) -> Result<Vec<u8>> {
    let r = request("GET", url, &[], None, limit, so_far)?;
    if r.status != 200 {
        return Err(Error::new(status(r.status), format!("HTTP {}", r.status)));
    }
    Ok(r.body)
}

/// One HTTPS request on a fresh session. Workers that send several requests should keep a
/// [`Client`] instead so their connection is reused.
pub fn request(method: &str, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>, limit: usize, so_far: impl FnMut(usize)) -> Result<HttpResponse> {
    Client::new()?.request(method, url, headers, body, limit, so_far)
}

/// What follows the host in a URL, as the path of a request: `:port` is dropped, a missing path
/// becomes `/` (also before a query), and the `#fragment` is never sent.
fn request_path(rest: &[u16]) -> Vec<u16> {
    let rest = rest.strip_prefix(&[b':' as u16]).map_or(rest, |r| {
        let n = r.iter().take_while(|c| (b'0' as u16..=b'9' as u16).contains(c)).count();
        &r[n..]
    });
    let rest = &rest[..rest.iter().position(|c| *c == b'#' as u16).unwrap_or(rest.len())];
    let mut out = vec![];
    if rest.first() != Some(&(b'/' as u16)) {
        out.push(b'/' as u16);
    }
    out.extend_from_slice(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn path(s: &str) -> String {
        String::from_utf16(&request_path(&s.encode_utf16().collect::<Vec<_>>())).unwrap()
    }
    #[test]
    fn a_missing_path_is_the_root() {
        assert_eq!(path(""), "/");
        assert_eq!(path("?ics=1"), "/?ics=1");
        assert_eq!(path(":8443"), "/");
        assert_eq!(path(":8443?x=1#f"), "/?x=1");
    }
    #[test]
    fn paths_stay_and_fragments_go() {
        assert_eq!(path("/a/b?x=1#frag"), "/a/b?x=1");
        assert_eq!(path(":443/cal.ics#top"), "/cal.ics");
    }
    #[test]
    fn only_https_is_fetched() {
        assert!(fetch("http://example.com/a", 10, |_| {}).is_err());
        assert!(fetch("", 10, |_| {}).is_err());
        assert!(request("POST", "http://example.com/a", &[], Some(b"x"), 10, |_| {}).is_err());
        assert!(request("get", "https://example.com/", &[], None, 10, |_| {}).is_err());
        assert!(request("GET", "https://example.com/", &[("X-Test", "a\r\nInjected: 1")], None, 10, |_| {}).is_err());
    }

    #[test]
    #[ignore = "uses the live network"]
    fn live_google_accepts_https_post_and_reports_a_bad_client() {
        let body = b"grant_type=refresh_token&refresh_token=not-a-token&client_id=not-a-client&client_secret=not-a-secret";
        let r = request("POST", "https://oauth2.googleapis.com/token", &[("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json")], Some(body), 1 << 20, |_| {}).unwrap();
        assert!(matches!(r.status, 400 | 401), "{}", String::from_utf8_lossy(&r.body));
        let text = String::from_utf8_lossy(&r.body);
        assert!(text.contains("invalid_client") || text.contains("invalid_grant") || text.contains("invalid_request"), "{text}");
        let client = Client::new().unwrap();
        for _ in 0..2 {
            let r = client.request("GET", "https://gmail.googleapis.com/gmail/v1/users/me/profile", &[("Accept", "application/json")], None, 1 << 20, |_| {}).unwrap();
            assert_eq!(r.status, 401);
        }
    }
}
