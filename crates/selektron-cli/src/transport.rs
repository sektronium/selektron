//! MCP transports: stdio, Streamable HTTP, and Legacy HTTP+SSE.
//!
//! All three sit behind one small synchronous trait, [`McpTransport`], so
//! the client logic in `client.rs` never sees which transport it uses. Every
//! transport enforces the same fail-closed rules from the coordination
//! contract:
//!
//! * 4 MiB cap per frame / response / SSE event ([`MAX_PAYLOAD_BYTES`]);
//! * MCP `protocolVersion` allowlist (enforced by the client, see
//!   `client.rs`);
//! * no automatic redirects (ureq is built with `redirects(0)`, and any
//!   3xx status is rejected explicitly — ureq returns a 3xx response as
//!   `Ok` when redirects are disabled, so the status must be checked);
//! * only `http://` and `https://` URLs;
//! * DNS hostnames are resolved and every resolved address is re-checked
//!   with `selektron-ssrf` (see [`check_http_target`]) — an IP-literal host
//!   is used exactly as the operator typed it, because pointing the tool at
//!   an explicit local address (for example a mock on `127.0.0.1`) is a
//!   deliberate choice, while a DNS name can be rebound to an internal
//!   address between the operator's check and the connection.

use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::ToSocketAddrs;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use selektron_core::{parse_strict, JsonValue, MAX_DISCARDED_HEARTBEATS, MAX_PAYLOAD_BYTES};
use selektron_ssrf::classify;

use crate::headers::RedactedHeader;

/// How long to wait for a TCP connection to establish.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a single read may block.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Fixed discard buffer used when draining an over-limit line.
const DISCARD_BUF_BYTES: usize = 8 * 1024;
/// How much of a dead stdio server's stderr is kept for diagnosis.
const STDERR_CAP_BYTES: usize = selektron_core::MAX_STDERR_BYTES;

/// What a transport reports when it fails. Every variant maps to exit
/// code 3 (transport / protocol error) in the CLI.
#[derive(Debug)]
pub enum TransportError {
    /// I/O failure (spawn, broken pipe, DNS failure, ureq transport error).
    Io(String),
    /// A frame / response / SSE event exceeded the 4 MiB cap. The stream
    /// was drained back into sync; the request itself failed.
    Oversize { limit: usize },
    /// Malformed JSON-RPC, unexpected id, EOF, wrong status, version or
    /// same-origin violation, too many discarded messages.
    Protocol(String),
    /// The server answered with an HTTP error status.
    HttpStatus(u16, String),
    /// A DNS-resolved HTTP target address is not public.
    SsrfBlocked(String),
    /// A JSON-RPC error object came back from the server.
    Rpc { code: i64, message: String },
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m) => write!(f, "I/O error: {m}"),
            Self::Oversize { limit } => {
                write!(f, "frame/response exceeded the {limit}-byte cap")
            }
            Self::Protocol(m) => write!(f, "protocol error: {m}"),
            Self::HttpStatus(status, m) => write!(f, "HTTP status {status}: {m}"),
            Self::SsrfBlocked(m) => write!(f, "SSRF blocked: {m}"),
            Self::Rpc { code, message } => {
                write!(f, "JSON-RPC error {code}: {message}")
            }
        }
    }
}

impl std::error::Error for TransportError {}

fn io_err(context: &str, err: impl fmt::Display) -> TransportError {
    TransportError::Io(format!("{context}: {err}"))
}

fn protocol(message: impl Into<String>) -> TransportError {
    TransportError::Protocol(message.into())
}

/// Read one `\n`-terminated line, capped at `limit` payload bytes.
///
/// A line that reaches the cap without a newline is drained in a fixed
/// discard buffer up to the next `\n`/EOF and then reported as
/// [`TransportError::Oversize`], leaving the stream in sync for the next
/// read. Returns `Ok(None)` on EOF with no bytes read.
fn read_line_capped<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<String>, TransportError> {
    let mut drain_buf = Vec::new();
    read_line_capped_hint(reader, limit, 0, &mut drain_buf)
}

/// Byte-based capped line reader (V12-STAB + V12-PERF): reads raw bytes up to
/// `limit + 1` before UTF-8 validation so an over-limit frame split mid-UTF-8
/// code point still drains cleanly to `\n` and returns `TransportError::Oversize`
/// with the stream synchronized. Reuses `drain_buf` and pre-sizes from `hint_cap`.
fn read_line_capped_hint<R: BufRead>(
    reader: &mut R,
    limit: usize,
    hint_cap: usize,
    drain_buf: &mut Vec<u8>,
) -> Result<Option<String>, TransportError> {
    let mut raw = Vec::with_capacity(hint_cap.min(512 * 1024));
    let n = reader
        .by_ref()
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut raw)
        .map_err(|e| io_err("reading line", e))?;
    if n == 0 {
        return Ok(None);
    }
    if raw.len() > limit && !raw.ends_with(b"\n") {
        drain_to_next_line_with_buf(reader, drain_buf)?;
        return Err(TransportError::Oversize { limit });
    }
    String::from_utf8(raw)
        .map(Some)
        .map_err(|e| io_err("reading line", e))
}

/// Drain the rest of an over-limit line in a fixed reused buffer, up to the
/// next `\n` or EOF. Never allocates proportionally to the discarded input.
fn drain_to_next_line_with_buf<R: BufRead>(
    reader: &mut R,
    chunk: &mut Vec<u8>,
) -> Result<(), TransportError> {
    loop {
        chunk.clear();
        let n = reader
            .by_ref()
            .take(DISCARD_BUF_BYTES as u64)
            .read_until(b'\n', chunk)
            .map_err(|e| io_err("draining over-limit line", e))?;
        if n == 0 || chunk.ends_with(b"\n") {
            return Ok(());
        }
    }
}

// ---------------------------------------------------------------------------
// SSE
// ---------------------------------------------------------------------------

/// One dispatched Server-Sent Event. An event with empty `event` and `data`
/// is a heartbeat (a blank line with nothing accumulated).
#[derive(Debug, Clone, Default)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
    /// The SSE `id:` field, parsed per spec. It is not used for
    /// correlation (the JSON-RPC `id` inside `data` is), but it is part
    /// of the event and is retained for completeness.
    #[allow(dead_code)]
    pub id: Option<String>,
}

/// Incremental `text/event-stream` parser (`event:` / `data:` / `id:` /
/// `: comment`). Multiple `data:` lines are joined with `\n`. The
/// accumulated data of one event is capped at [`MAX_PAYLOAD_BYTES`].
pub struct SseParser<R: Read> {
    reader: BufReader<R>,
    pending_event: String,
    pending_data: Vec<String>,
    pending_data_bytes: usize,
    pending_id: Option<String>,
    pending: bool,
    eof: bool,
}

impl<R: Read> SseParser<R> {
    #[must_use]
    pub fn new(inner: R) -> Self {
        Self {
            reader: BufReader::new(inner),
            pending_event: String::new(),
            pending_data: Vec::new(),
            pending_data_bytes: 0,
            pending_id: None,
            pending: false,
            eof: false,
        }
    }

    /// The next dispatched event, or `Ok(None)` at EOF with nothing
    /// pending. Total non-data lines per event (comments, `id:`, `event:`,
    /// unknown fields) are capped at [`MAX_DISCARDED_HEARTBEATS`] so neither
    /// a comment flood nor interleaved `id:`/`: comment` lines can hang the
    /// client without dispatching an event.
    pub fn next_event(&mut self) -> Result<Option<SseEvent>, TransportError> {
        let mut non_data_lines = 0usize;
        loop {
            if self.eof {
                return Ok(None);
            }
            let line = read_line_capped(&mut self.reader, MAX_PAYLOAD_BYTES)?;
            let Some(line) = line else {
                self.eof = true;
                if self.pending {
                    self.pending = false;
                    return Ok(Some(self.take_pending()));
                }
                return Ok(None);
            };
            let line = line.strip_suffix('\n').unwrap_or(&line);
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() {
                let event = self.take_pending();
                self.pending = false;
                return Ok(Some(event));
            }
            if line.starts_with(':') {
                non_data_lines += 1;
                if non_data_lines > MAX_DISCARDED_HEARTBEATS {
                    return Err(protocol(format!(
                        "more than {MAX_DISCARDED_HEARTBEATS} non-data SSE lines without dispatching an event"
                    )));
                }
                continue;
            }
            self.pending = true;
            let (field, value) = match line.split_once(':') {
                Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
                None => (line, ""),
            };
            match field {
                "data" => {
                    self.pending_data_bytes += value.len() + 1;
                    if self.pending_data_bytes > MAX_PAYLOAD_BYTES {
                        return Err(TransportError::Oversize {
                            limit: MAX_PAYLOAD_BYTES,
                        });
                    }
                    self.pending_data.push(value.to_string());
                }
                "event" => {
                    non_data_lines += 1;
                    if non_data_lines > MAX_DISCARDED_HEARTBEATS {
                        return Err(protocol(format!(
                            "more than {MAX_DISCARDED_HEARTBEATS} non-data SSE lines without dispatching an event"
                        )));
                    }
                    self.pending_event = value.to_string();
                }
                "id" => {
                    non_data_lines += 1;
                    if non_data_lines > MAX_DISCARDED_HEARTBEATS {
                        return Err(protocol(format!(
                            "more than {MAX_DISCARDED_HEARTBEATS} non-data SSE lines without dispatching an event"
                        )));
                    }
                    self.pending_id = Some(value.to_string());
                }
                _ => {
                    non_data_lines += 1;
                    if non_data_lines > MAX_DISCARDED_HEARTBEATS {
                        return Err(protocol(format!(
                            "more than {MAX_DISCARDED_HEARTBEATS} non-data SSE lines without dispatching an event"
                        )));
                    }
                }
            }
        }
    }

    fn take_pending(&mut self) -> SseEvent {
        let data = std::mem::take(&mut self.pending_data);
        self.pending_data_bytes = 0;
        SseEvent {
            event: std::mem::take(&mut self.pending_event),
            data: data.join("\n"),
            id: self.pending_id.take(),
        }
    }
}

// ---------------------------------------------------------------------------
// Transport trait
// ---------------------------------------------------------------------------

/// One synchronous MCP transport. `request` sends a complete JSON-RPC
/// request object (with the given numeric `id`) and returns the parsed
/// `result` value, after discarding unsolicited notifications and
/// correlating the response by `id`. `notify` sends a notification
/// (no `id`, no response expected). `close` performs a best-effort clean
/// termination; dropping the transport always terminates the peer.
/// Result of [`McpTransport::request_cached_result`]: either an exact
/// byte-for-byte hit against a previously strictly-parsed `"result"` payload
/// (zero re-parsing, mathematically identical to full `parse_strict`), or a
/// freshly parsed `JsonValue` with its optional raw `"result"` bytes (V8-PERF).
pub enum CachedRpcResult {
    Unchanged,
    Parsed {
        result: JsonValue,
        raw_result: Option<Vec<u8>>,
    },
}

pub trait McpTransport {
    fn request(&mut self, id: u64, request_json: &str) -> Result<JsonValue, TransportError>;
    fn request_cached_result(
        &mut self,
        id: u64,
        request_json: &str,
        _expected_raw_result: Option<&[u8]>,
    ) -> Result<CachedRpcResult, TransportError> {
        let result = self.request(id, request_json)?;
        Ok(CachedRpcResult::Parsed {
            result,
            raw_result: None,
        })
    }
    fn notify(&mut self, notification_json: &str) -> Result<(), TransportError>;
    fn close(&mut self);
}

/// Where a server lives: a stdio child command, or an already-running
/// HTTP(S) server.
#[derive(Debug, Clone)]
pub enum ServerSource {
    Command(Vec<String>),
    Url(String),
}

/// Build the transport for a server source. HTTP targets get the DNS /
/// SSRF check in [`check_http_target`]; the transport type (Streamable
/// vs Legacy) is decided by probing: a POST that answers JSON or SSE is
/// Streamable, a GET that yields an `endpoint` event is Legacy. The probe
/// is the `initialize` request itself, so no extra round trip is spent:
/// [`StreamableHttpTransport`] is tried first and, only if the server
/// answers the POST with 404/405 (no streamable endpoint here), the
/// client falls back to [`LegacyHttpTransport`]. The fallback is recorded
/// in the returned transport; a server that answers neither way is a
/// transport error.
pub fn connect(
    source: &ServerSource,
    headers: &[RedactedHeader],
) -> Result<Box<dyn McpTransport>, TransportError> {
    match source {
        ServerSource::Command(cmd) => {
            if cmd.is_empty() {
                return Err(protocol("--server-command must name a program"));
            }
            Ok(Box::new(StdioTransport::new(cmd)?))
        }
        ServerSource::Url(url) => {
            let parsed = parse_url(url)?;
            let pinned = resolve_and_pin_http_target(&parsed)?;
            Ok(Box::new(HttpTransport::with_pinned_timeout(
                url.clone(),
                headers,
                READ_TIMEOUT,
                pinned,
            )?))
        }
    }
}

// ---------------------------------------------------------------------------
// URL parsing + DNS/SSRF check for HTTP targets
// ---------------------------------------------------------------------------

/// A parsed `http(s)://host[:port][/path]` URL.
#[derive(Debug, Clone)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl ParsedUrl {
    /// Host formatted for URL assembly (IPv6 wrapped in `[...]`, N-08).
    #[must_use]
    pub fn formatted_host(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// `scheme://host:port` — the origin, for same-origin comparison.
    #[must_use]
    pub fn origin(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.formatted_host(), self.port)
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

/// Parse an HTTP(S) URL without extra dependencies. Only `http` and
/// `https` are accepted; control/whitespace bytes, backslashes in authority,
/// and userinfo (`@`) are rejected fail-closed (N-01).
pub fn parse_url(url: &str) -> Result<ParsedUrl, TransportError> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(protocol(format!(
            "URL {url:?} contains forbidden whitespace or control characters"
        )));
    }
    let (scheme, rest) = url.split_once("://").ok_or_else(|| {
        protocol(format!(
            "URL {url:?} has no scheme (only http:// and https:// are allowed)"
        ))
    })?;
    let scheme = scheme.to_ascii_lowercase();
    let port_default = default_port(&scheme).ok_or_else(|| {
        protocol(format!(
            "unsupported URL scheme {scheme:?} (only http:// and https://)"
        ))
    })?;
    let auth_end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    if rest.as_bytes().get(auth_end) == Some(&b'\\') {
        return Err(protocol(format!(
            "URL {url:?} contains a backslash in authority"
        )));
    }
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];
    let path = if tail.starts_with('/') {
        tail.to_string()
    } else if tail.is_empty() {
        "/".to_string()
    } else {
        format!("/{tail}")
    };
    if authority.contains('@') {
        return Err(protocol(format!(
            "URL {url:?} must not contain userinfo (@)"
        )));
    }
    if authority.is_empty() {
        return Err(protocol(format!("URL {url:?} has no host")));
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed
            .split_once(']')
            .ok_or_else(|| protocol(format!("URL {url:?} has a malformed IPv6 host")))?;
        let port = if after.is_empty() {
            port_default
        } else if let Some(p) = after.strip_prefix(':') {
            parse_port(p, url)?
        } else {
            return Err(protocol(format!(
                "URL {url:?} has unexpected characters after IPv6 host"
            )));
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() {
            (h.to_string(), parse_port(p, url)?)
        } else {
            return Err(protocol(format!("URL {url:?} has an invalid port {p:?}")));
        }
    } else {
        (authority.to_string(), port_default)
    };
    if host.is_empty() {
        return Err(protocol(format!("URL {url:?} has no host")));
    }
    Ok(ParsedUrl {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
        path,
    })
}

fn parse_port(text: &str, url: &str) -> Result<u16, TransportError> {
    text.parse::<u16>()
        .map_err(|_| protocol(format!("URL {url:?} has an invalid port {text:?}")))
}

/// Resolve a DNS hostname and re-check every resolved address with
/// `selektron-ssrf`. An IP-literal host is used exactly as typed (the
/// operator chose it explicitly); a DNS name is denied if it resolves to
/// any non-public address (DNS rebinding / `localhost` included), or if
/// it resolves to nothing.
/// Pinned DNS resolver for `ureq::AgentBuilder` (V14-SEC): returns the exact
/// `SocketAddr` list already validated by [`resolve_and_pin_http_target`],
/// eliminating the DNS-rebinding TOCTOU window between SSRF validation and
/// TCP socket connection. Any unexpected `netloc` fails closed.
#[derive(Debug, Clone)]
pub(crate) struct PinnedResolver {
    expected_netloc: String,
    addrs: Vec<std::net::SocketAddr>,
}

impl ureq::Resolver for PinnedResolver {
    fn resolve(&self, netloc: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
        if netloc.eq_ignore_ascii_case(&self.expected_netloc) {
            Ok(self.addrs.clone())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("DNS pinning blocked unexpected target {netloc:?}"),
            ))
        }
    }
}

/// Resolve and SSRF-validate an HTTP target once, returning a [`PinnedResolver`]
/// bound to the exact validated `SocketAddr`s (V14-SEC).
pub(crate) fn resolve_and_pin_http_target(
    url: &ParsedUrl,
) -> Result<PinnedResolver, TransportError> {
    let expected_netloc = format!("{}:{}", url.formatted_host(), url.port);
    if let Ok(ip) = url.host.parse::<std::net::IpAddr>() {
        // Explicit IP literal: operator's choice; pin directly to that socket addr.
        return Ok(PinnedResolver {
            expected_netloc,
            addrs: vec![std::net::SocketAddr::new(ip, url.port)],
        });
    }
    let addrs: Vec<std::net::SocketAddr> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| io_err(&format!("resolving host {:?}", url.host), e))?
        .collect();
    if addrs.is_empty() {
        return Err(protocol(format!(
            "host {:?} resolved to no addresses",
            url.host
        )));
    }
    for addr in &addrs {
        let ip = addr.ip();
        let class = classify(&ip);
        if !class.is_public() {
            return Err(TransportError::SsrfBlocked(format!(
                "host {:?} resolves to {ip} ({})",
                url.host,
                class.as_str()
            )));
        }
    }
    Ok(PinnedResolver {
        expected_netloc,
        addrs,
    })
}

#[cfg(test)]
pub fn check_http_target(url: &ParsedUrl) -> Result<(), TransportError> {
    resolve_and_pin_http_target(url).map(|_| ())
}

/// Resolve a possibly-relative endpoint URL against a base URL, and check
/// strict same-origin (scheme, host, port). Used by the Legacy transport.
fn resolve_endpoint(base: &ParsedUrl, endpoint: &str) -> Result<String, TransportError> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return Err(protocol("empty endpoint event in SSE stream"));
    }
    if endpoint.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(protocol(format!(
            "endpoint {endpoint:?} contains forbidden whitespace or control characters"
        )));
    }
    if endpoint.starts_with("//") || endpoint.starts_with("\\") {
        return Err(protocol(format!(
            "endpoint {endpoint:?} uses a protocol-relative authority"
        )));
    }
    let eb = endpoint.as_bytes();
    let is_http = (eb.len() >= 7 && eb[..7].eq_ignore_ascii_case(b"http://"))
        || (eb.len() >= 8 && eb[..8].eq_ignore_ascii_case(b"https://"));
    let host_fmt = base.formatted_host();
    let absolute = if is_http {
        endpoint.to_string()
    } else if endpoint.contains("://") {
        return Err(protocol(format!(
            "endpoint {endpoint:?} uses a disallowed scheme"
        )));
    } else if let Some(path) = endpoint.strip_prefix('/') {
        format!("{}://{}:{}/{}", base.scheme, host_fmt, base.port, path)
    } else {
        let base_path_only = base.path.split(['?', '#']).next().unwrap_or("/");
        let dir = match base_path_only.rfind('/') {
            Some(i) => &base_path_only[..i + 1],
            None => "/",
        };
        format!(
            "{}://{}:{}{}{}",
            base.scheme, host_fmt, base.port, dir, endpoint
        )
    };
    let parsed = parse_url(&absolute)?;
    if parsed.scheme != base.scheme || parsed.host != base.host || parsed.port != base.port {
        return Err(protocol(format!(
            "endpoint {endpoint:?} is not same-origin as {} (scheme/host/port mismatch)",
            base.origin()
        )));
    }
    Ok(absolute)
}

// ---------------------------------------------------------------------------
// stdio transport
// ---------------------------------------------------------------------------

/// MCP over a child process's stdio. Owns the child; the [`Drop`]
/// implementation kills and waits for it on every exit path, so no
/// zombie is left behind. Stderr is drained on a background thread with a
/// 64 KiB cap, purely for diagnosis.
pub struct StdioTransport {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_rx: Receiver<Result<Option<String>, TransportError>>,
    read_timeout: Duration,
    stderr_text: Arc<Mutex<String>>,
    write_buf: Vec<u8>,
}

/// Truncate `text` to at most `max_bytes` without ever splitting a
/// multi-byte UTF-8 character (N-04, zero-panic).
fn truncate_utf8_cap(text: &mut String, max_bytes: usize) {
    if text.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
}

impl StdioTransport {
    pub fn new(command: &[String]) -> Result<Self, TransportError> {
        Self::new_with_timeout(command, READ_TIMEOUT)
    }

    /// Spawn a stdio child process with an explicit per-request read timeout
    /// (REL-1: prevents a silent or hanging stdio server from blocking forever).
    pub fn new_with_timeout(
        command: &[String],
        read_timeout: Duration,
    ) -> Result<Self, TransportError> {
        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| io_err(&format!("spawning {:?}", command[0]), e))?;
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| protocol("stdio child has no stdout"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| protocol("stdio child has no stderr"))?;
        let (tx, stdout_rx) = mpsc::sync_channel::<Result<Option<String>, TransportError>>(16);
        std::thread::spawn(move || {
            // V8+V12-PERF: 256 KiB BufReader + adaptive pre-sized frame buffer + reused drain buffer.
            let mut reader = BufReader::with_capacity(256 * 1024, stdout);
            let mut hint_cap = 0usize;
            let mut drain_buf = Vec::new();
            loop {
                let item =
                    read_line_capped_hint(&mut reader, MAX_PAYLOAD_BYTES, hint_cap, &mut drain_buf);
                if let Ok(Some(ref line)) = item {
                    hint_cap = line.len().min(512 * 1024);
                }
                let stop = matches!(item, Ok(None))
                    || matches!(item, Err(ref e) if !matches!(e, TransportError::Oversize { .. }));
                if tx.send(item).is_err() || stop {
                    break;
                }
            }
        });
        let stderr_text: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let shared = Arc::clone(&stderr_text);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut buf = [0u8; DISCARD_BUF_BYTES];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = shared.lock() {
                            if guard.len() < STDERR_CAP_BYTES {
                                let text = String::from_utf8_lossy(&buf[..n]);
                                guard.push_str(&text);
                                truncate_utf8_cap(&mut guard, STDERR_CAP_BYTES);
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            child,
            stdin,
            stdout_rx,
            read_timeout,
            stderr_text,
            write_buf: Vec::with_capacity(256),
        })
    }

    fn stderr_snippet(&self) -> String {
        match self.stderr_text.lock() {
            Ok(guard) => {
                let text: String = guard.chars().take(500).collect();
                if text.is_empty() {
                    String::new()
                } else {
                    format!(" (server stderr: {text})")
                }
            }
            Err(_) => String::new(),
        }
    }

    fn send_line(&mut self, line: &str) -> Result<(), TransportError> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(protocol("stdio child stdin is closed"));
        };
        self.write_buf.clear();
        self.write_buf.reserve(line.len() + 1);
        self.write_buf.extend_from_slice(line.as_bytes());
        self.write_buf.push(b'\n');
        stdin
            .write_all(&self.write_buf)
            .and_then(|()| stdin.flush())
            .map_err(|e| io_err("writing to stdio server", e))
    }

    fn request_inner(
        &mut self,
        id: u64,
        request_json: &str,
        expected_raw_result: Option<&[u8]>,
        capture_raw_result: bool,
    ) -> Result<CachedRpcResult, TransportError> {
        self.send_line(request_json)?;
        let expected_id_val = JsonValue::Number(id as f64);
        let exact_prefix = if expected_raw_result.is_some() || capture_raw_result {
            Some(format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":"))
        } else {
            None
        };
        let deadline = Instant::now() + self.read_timeout;
        let mut discarded = 0usize;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = self.child.kill();
                return Err(io_err(
                    "reading from stdio server",
                    format!(
                        "timed out after {}ms waiting for response {id}{}",
                        self.read_timeout.as_millis(),
                        self.stderr_snippet()
                    ),
                ));
            }
            let received = match self.stdout_rx.recv_timeout(remaining) {
                Ok(item) => item?,
                Err(RecvTimeoutError::Timeout) => {
                    let _ = self.child.kill();
                    return Err(io_err(
                        "reading from stdio server",
                        format!(
                            "timed out after {}ms waiting for response {id}{}",
                            self.read_timeout.as_millis(),
                            self.stderr_snippet()
                        ),
                    ));
                }
                Err(RecvTimeoutError::Disconnected) => None,
            };
            let line = received.ok_or_else(|| {
                protocol(format!(
                    "stdio server closed stdout while waiting for response {id}{}",
                    self.stderr_snippet()
                ))
            })?;
            let trimmed = line.trim_end();
            if trimmed.is_empty() {
                continue;
            }
            // V8-PERF exact-bytes snapshot verification: byte-for-byte memcmp
            // against an already strictly-parsed `"result"` slice (zero hash
            // collision risk; any 1-byte mutation falls through to parse_strict).
            if let (Some(expected_bytes), Some(prefix)) =
                (expected_raw_result, exact_prefix.as_deref())
            {
                let tb = trimmed.as_bytes();
                let pb = prefix.as_bytes();
                if tb.len() == pb.len() + expected_bytes.len() + 1
                    && tb.starts_with(pb)
                    && tb.ends_with(b"}")
                    && &tb[pb.len()..tb.len() - 1] == expected_bytes
                {
                    return Ok(CachedRpcResult::Unchanged);
                }
            }
            let value = parse_strict(trimmed)
                .map_err(|e| protocol(format!("stdio server sent invalid JSON: {e}")))?;
            let obj = match &value {
                JsonValue::Object(_) => &value,
                _ => {
                    return Err(protocol("stdio server sent a non-object JSON-RPC message"));
                }
            };
            match obj.get("id") {
                None => {
                    discarded += 1;
                }
                Some(got) if got != &expected_id_val => {
                    discarded += 1;
                }
                Some(_) => {
                    let raw_result = if capture_raw_result {
                        exact_prefix.as_deref().and_then(|prefix| {
                            let tb = trimmed.as_bytes();
                            let pb = prefix.as_bytes();
                            if tb.len() > pb.len() + 1 && tb.starts_with(pb) && tb.ends_with(b"}") {
                                Some(tb[pb.len()..tb.len() - 1].to_vec())
                            } else {
                                None
                            }
                        })
                    } else {
                        None
                    };
                    let result = json_rpc_result(value)?;
                    return Ok(CachedRpcResult::Parsed { result, raw_result });
                }
            }
            if discarded > MAX_DISCARDED_HEARTBEATS {
                return Err(protocol(format!(
                    "more than {MAX_DISCARDED_HEARTBEATS} consecutive unsolicited messages while waiting for response {id}"
                )));
            }
        }
    }
}

impl Drop for StdioTransport {
    fn drop(&mut self) {
        // Close stdin first (EOF for the child), then guarantee termination.
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl McpTransport for StdioTransport {
    fn request(&mut self, id: u64, request_json: &str) -> Result<JsonValue, TransportError> {
        match self.request_inner(id, request_json, None, false)? {
            CachedRpcResult::Parsed { result, .. } => Ok(result),
            CachedRpcResult::Unchanged => Err(protocol("unexpected unchanged cache hit")),
        }
    }

    fn request_cached_result(
        &mut self,
        id: u64,
        request_json: &str,
        expected_raw_result: Option<&[u8]>,
    ) -> Result<CachedRpcResult, TransportError> {
        self.request_inner(id, request_json, expected_raw_result, true)
    }

    fn notify(&mut self, notification_json: &str) -> Result<(), TransportError> {
        self.send_line(notification_json)
    }

    fn close(&mut self) {
        // EOF the child; Drop (kill+wait) runs right after in practice.
        drop(self.stdin.take());
        let _ = self.child.try_wait();
    }
}

/// Extract the `result` of a JSON-RPC response object by MOVE (zero deep-clone,
/// V8-PERF), or turn its `error` object into [`TransportError::Rpc`].
fn json_rpc_result(value: JsonValue) -> Result<JsonValue, TransportError> {
    let JsonValue::Object(entries) = value else {
        return Err(protocol("JSON-RPC response is not an object"));
    };
    let mut found_result: Option<JsonValue> = None;
    for (k, v) in entries {
        if k == "error" {
            let code = v
                .get("code")
                .and_then(JsonValue::as_f64)
                .map(|n| n as i64)
                .unwrap_or(0);
            let message = v
                .get("message")
                .and_then(JsonValue::as_str)
                .unwrap_or("unknown error")
                .to_string();
            return Err(TransportError::Rpc { code, message });
        } else if k == "result" {
            found_result = Some(v);
        }
    }
    found_result.ok_or_else(|| protocol("JSON-RPC response has neither `result` nor `error`"))
}

/// Check a response id against the expected numeric id.
fn id_matches(value: &JsonValue, expected: u64) -> bool {
    value
        .get("id")
        .is_some_and(|id| id == &JsonValue::Number(expected as f64))
}

// ---------------------------------------------------------------------------
// HTTP transports
// ---------------------------------------------------------------------------

/// Agent for single HTTP request/response cycles (Streamable POST and Legacy
/// POST). Configures `.timeout(read_timeout)` so a slow-headers or slow-body
/// drip server cannot defeat `SO_RCVTIMEO` (W4-HIGH-1 R1).
fn build_post_agent(read_timeout: Duration, pinned: PinnedResolver) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .redirects(0) // never follow redirects; a 3xx is an error below
        .resolver(pinned)
        .timeout_connect(CONNECT_TIMEOUT.min(read_timeout))
        .timeout_read(read_timeout)
        .timeout(read_timeout)
        .build()
}

/// Agent for long-lived Legacy SSE GET streams: keeps the stream open across
/// multiple requests while each individual wait enforces an absolute deadline
/// via [`SseChannel::next_event_before`] (W3-HIGH-1 R2).
fn build_sse_agent(read_timeout: Duration, pinned: PinnedResolver) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .redirects(0)
        .resolver(pinned)
        .timeout_connect(CONNECT_TIMEOUT.min(read_timeout))
        .timeout_read(read_timeout)
        .build()
}

fn ureq_err(context: &str, err: ureq::Error) -> TransportError {
    match err {
        ureq::Error::Status(status, _) => {
            if (300..400).contains(&status) {
                TransportError::HttpStatus(
                    status,
                    "redirect received but redirects are disabled".to_string(),
                )
            } else {
                TransportError::HttpStatus(status, "server returned an error status".to_string())
            }
        }
        ureq::Error::Transport(e) => io_err(context, e),
    }
}

/// Hard upper bound on concurrent background HTTP/SSE reader threads (V9-STAB):
/// prevents unbounded thread accumulation if repeated requests time out against
/// a slow/hostile server. Fail-closed when saturated.
const MAX_INFLIGHT_READERS: usize = 64;
static INFLIGHT_READERS: AtomicUsize = AtomicUsize::new(0);

struct InflightReaderGuard;

impl InflightReaderGuard {
    fn try_acquire() -> Result<Self, TransportError> {
        let mut cur = INFLIGHT_READERS.load(Ordering::Acquire);
        loop {
            if cur >= MAX_INFLIGHT_READERS {
                return Err(protocol(format!(
                    "concurrent transport reader limit ({MAX_INFLIGHT_READERS}) exceeded"
                )));
            }
            match INFLIGHT_READERS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Self),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for InflightReaderGuard {
    fn drop(&mut self) {
        INFLIGHT_READERS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Read an HTTP response body capped by BOTH `MAX_PAYLOAD_BYTES` and an
/// absolute wall-clock `deadline` (W4-HIGH-1 R1 + V9-STAB bounded reader cap).
fn read_capped_body_bytes_before(
    response: ureq::Response,
    deadline: Instant,
    timeout_label: Duration,
) -> Result<Vec<u8>, TransportError> {
    let guard = InflightReaderGuard::try_acquire()?;
    let (tx, rx) = mpsc::sync_channel::<Result<Vec<u8>, TransportError>>(1);
    std::thread::spawn(move || {
        let _guard = guard;
        let mut body = Vec::new();
        let res = match response
            .into_reader()
            .take((MAX_PAYLOAD_BYTES + 1) as u64)
            .read_to_end(&mut body)
        {
            Err(e) => Err(io_err("reading HTTP response body", e)),
            Ok(_) if body.len() > MAX_PAYLOAD_BYTES => Err(TransportError::Oversize {
                limit: MAX_PAYLOAD_BYTES,
            }),
            Ok(_) => Ok(body),
        };
        let _ = tx.send(res);
    });
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io_err(
            "reading HTTP response body",
            format!("timed out after {}ms", timeout_label.as_millis()),
        ));
    }
    match rx.recv_timeout(remaining) {
        Ok(res) => res,
        Err(RecvTimeoutError::Timeout) => Err(io_err(
            "reading HTTP response body",
            format!("timed out after {}ms", timeout_label.as_millis()),
        )),
        Err(RecvTimeoutError::Disconnected) => {
            Err(protocol("HTTP body reader terminated unexpectedly"))
        }
    }
}

fn check_status(status: u16) -> Result<(), TransportError> {
    match status {
        200 | 202 => Ok(()),
        300..=399 => Err(TransportError::HttpStatus(
            status,
            "redirect received but redirects are disabled".to_string(),
        )),
        _ => Err(TransportError::HttpStatus(
            status,
            "server returned an error status".to_string(),
        )),
    }
}

fn apply_headers(
    mut request: ureq::Request,
    headers: &[RedactedHeader],
    session_id: Option<&str>,
) -> ureq::Request {
    if let Some(session) = session_id {
        request = request.set("Mcp-Session-Id", session);
    }
    for header in headers {
        request = request.set(header.name(), header.value());
    }
    request
}

/// POST a JSON-RPC request and return the live `ureq::Response` so callers can
/// stream `text/event-stream` responses incrementally without blocking on EOF
/// (N-07).
fn post_raw(
    agent: &ureq::Agent,
    url: &str,
    headers: &[RedactedHeader],
    session_id: Option<&str>,
    body: &str,
) -> Result<ureq::Response, TransportError> {
    let request = agent
        .post(url)
        .set("Accept", "application/json, text/event-stream")
        .set("Content-Type", "application/json");
    let request = apply_headers(request, headers, session_id);
    request
        .send_string(body)
        .map_err(|e| ureq_err("POST JSON-RPC request", e))
}

/// Passive cross-origin `Origin` probe for HTTP/SSE MCP endpoints (DNS
/// rebinding / CSRF mitigation audit). Sends an unauthenticated probe with
/// `Origin: https://untrusted.invalid`; returns `Some(status)` if accepted
/// with 2xx, else `None`. Never fails the audit on network errors.
pub fn probe_untrusted_origin(url: &str) -> Option<u16> {
    let parsed = parse_url(url).ok()?;
    let pinned = resolve_and_pin_http_target(&parsed).ok()?;
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .resolver(pinned)
        .timeout_connect(Duration::from_secs(3))
        .timeout_read(Duration::from_secs(5))
        .timeout(Duration::from_secs(8))
        .build();
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#;
    match agent
        .post(url)
        .set("Accept", "application/json, text/event-stream")
        .set("Content-Type", "application/json")
        .set("Origin", "https://untrusted.invalid")
        .send_string(ping)
    {
        Ok(resp) => {
            let status = resp.status();
            if (200..300).contains(&status) {
                return Some(status);
            }
            None
        }
        Err(ureq::Error::Status(404 | 405, _)) => match agent
            .get(url)
            .set("Accept", "text/event-stream")
            .set("Origin", "https://untrusted.invalid")
            .call()
        {
            Ok(resp) if (200..300).contains(&resp.status()) => Some(resp.status()),
            _ => None,
        },
        _ => None,
    }
}

/// Parse a JSON-RPC response body (direct JSON) into its `result`.
fn parse_direct_response(body: &[u8], expected_id: u64) -> Result<JsonValue, TransportError> {
    let text =
        std::str::from_utf8(body).map_err(|_| protocol("HTTP response body is not valid UTF-8"))?;
    let value = parse_strict(text.trim_end())
        .map_err(|e| protocol(format!("HTTP server sent invalid JSON: {e}")))?;
    if !id_matches(&value, expected_id) {
        return Err(protocol(format!(
            "HTTP response id does not match request id {expected_id}"
        )));
    }
    json_rpc_result(value)
}

/// Background-thread wrapper around [`SseParser`] enabling hard wall-clock
/// deadlines (`recv_timeout`) on both Streamable SSE responses and persistent
/// Legacy SSE streams (W4-HIGH-1 R1 + W3-HIGH-1 R2).
struct SseChannel {
    rx: mpsc::Receiver<Result<Option<SseEvent>, TransportError>>,
}

impl SseChannel {
    fn spawn(reader: Box<dyn Read + Send + Sync>) -> Result<Self, TransportError> {
        let guard = InflightReaderGuard::try_acquire()?;
        let (tx, rx) = mpsc::sync_channel::<Result<Option<SseEvent>, TransportError>>(16);
        std::thread::spawn(move || {
            let _guard = guard;
            let mut parser = SseParser::new(reader);
            loop {
                let item = parser.next_event();
                let stop = matches!(item, Ok(None) | Err(_));
                if tx.send(item).is_err() || stop {
                    break;
                }
            }
        });
        Ok(Self { rx })
    }

    fn next_event_before(
        &mut self,
        deadline: Instant,
        timeout_label: Duration,
        what: &str,
    ) -> Result<Option<SseEvent>, TransportError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io_err(
                "reading SSE stream",
                format!("timed out after {}ms {what}", timeout_label.as_millis()),
            ));
        }
        match self.rx.recv_timeout(remaining) {
            Ok(item) => item,
            Err(RecvTimeoutError::Timeout) => Err(io_err(
                "reading SSE stream",
                format!("timed out after {}ms {what}", timeout_label.as_millis()),
            )),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
        }
    }
}

/// Scan SSE events for the JSON-RPC response with `expected_id`, enforcing
/// BOTH [`MAX_DISCARDED_HEARTBEATS`] and an absolute wall-clock `deadline`
/// (W4-HIGH-1 R1 + W3-HIGH-1 R2).
fn response_from_sse(
    sse: &mut SseChannel,
    expected_id: u64,
    deadline: Instant,
    timeout_label: Duration,
) -> Result<JsonValue, TransportError> {
    let mut discarded = 0usize;
    let what = format!("waiting for SSE response {expected_id}");
    loop {
        let event = sse
            .next_event_before(deadline, timeout_label, &what)?
            .ok_or_else(|| protocol("SSE stream ended while waiting for a JSON-RPC response"))?;
        if event.data.trim().is_empty() {
            discarded += 1;
        } else {
            let value = parse_strict(event.data.trim_end())
                .map_err(|e| protocol(format!("SSE event carried invalid JSON: {e}")))?;
            if id_matches(&value, expected_id) {
                return json_rpc_result(value);
            }
            discarded += 1;
        }
        if discarded > MAX_DISCARDED_HEARTBEATS {
            return Err(protocol(format!(
                "more than {MAX_DISCARDED_HEARTBEATS} consecutive discarded SSE events while waiting for response {expected_id}"
            )));
        }
    }
}

/// HTTP transport: Streamable HTTP first, Legacy HTTP+SSE as a fallback.
///
/// Enforces an absolute per-request wall-clock deadline (`read_timeout`) across
/// connect, slow headers, slow body drips, and SSE heartbeats (W4-HIGH-1 R1 +
/// W3-HIGH-1 R2).
pub struct HttpTransport {
    post_agent: ureq::Agent,
    sse_agent: ureq::Agent,
    pinned: PinnedResolver,
    read_timeout: Duration,
    url: String,
    headers: Vec<RedactedHeader>,
    session_id: Option<String>,
    /// `None` until the first request decides the flavour.
    flavour: Option<HttpFlavour>,
}

enum HttpFlavour {
    Streamable,
    Legacy { endpoint: String, sse: SseChannel },
}

impl HttpTransport {
    #[allow(dead_code)]
    pub fn new(url: String, headers: &[RedactedHeader]) -> Result<Self, TransportError> {
        Self::with_timeout(url, headers, READ_TIMEOUT)
    }

    pub fn with_timeout(
        url: String,
        headers: &[RedactedHeader],
        read_timeout: Duration,
    ) -> Result<Self, TransportError> {
        let parsed = parse_url(&url)?;
        let pinned = resolve_and_pin_http_target(&parsed)?;
        Self::with_pinned_timeout(url, headers, read_timeout, pinned)
    }

    pub(crate) fn with_pinned_timeout(
        url: String,
        headers: &[RedactedHeader],
        read_timeout: Duration,
        pinned: PinnedResolver,
    ) -> Result<Self, TransportError> {
        Ok(Self {
            post_agent: build_post_agent(read_timeout, pinned.clone()),
            sse_agent: build_sse_agent(read_timeout, pinned.clone()),
            pinned,
            read_timeout,
            url,
            headers: headers.to_vec(),
            session_id: None,
            flavour: None,
        })
    }

    fn request_streamable_inner(
        &mut self,
        id: u64,
        request_json: &str,
        deadline: Instant,
        expected_raw_result: Option<&[u8]>,
        capture_raw_result: bool,
    ) -> Result<CachedRpcResult, TransportError> {
        let response = post_raw(
            &self.post_agent,
            &self.url,
            &self.headers,
            self.session_id.as_deref(),
            request_json,
        )?;
        let status = response.status();
        let content_type = response.content_type().to_string();
        if let Some(session) = response.header("mcp-session-id") {
            self.session_id = Some(session.to_string());
        }
        check_status(status)?;
        if content_type.contains("text/event-stream") {
            let mut sse = SseChannel::spawn(response.into_reader())?;
            let result = response_from_sse(&mut sse, id, deadline, self.read_timeout)?;
            Ok(CachedRpcResult::Parsed {
                result,
                raw_result: None,
            })
        } else {
            let body = read_capped_body_bytes_before(response, deadline, self.read_timeout)?;
            if body.is_empty() {
                return Err(protocol(format!(
                    "streamable HTTP server returned status {status} with an empty body for request {id}"
                )));
            }
            let trimmed = {
                let mut end = body.len();
                while end > 0 && body[end - 1].is_ascii_whitespace() {
                    end -= 1;
                }
                let mut start = 0usize;
                while start < end && body[start].is_ascii_whitespace() {
                    start += 1;
                }
                &body[start..end]
            };
            let exact_prefix = if expected_raw_result.is_some() || capture_raw_result {
                Some(format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":"))
            } else {
                None
            };
            if let (Some(expected_bytes), Some(prefix)) =
                (expected_raw_result, exact_prefix.as_deref())
            {
                let pb = prefix.as_bytes();
                if trimmed.len() == pb.len() + expected_bytes.len() + 1
                    && trimmed.starts_with(pb)
                    && trimmed.ends_with(b"}")
                    && &trimmed[pb.len()..trimmed.len() - 1] == expected_bytes
                {
                    return Ok(CachedRpcResult::Unchanged);
                }
            }
            let result = parse_direct_response(trimmed, id)?;
            let raw_result = if capture_raw_result {
                exact_prefix.as_deref().and_then(|prefix| {
                    let pb = prefix.as_bytes();
                    if trimmed.len() > pb.len() + 1
                        && trimmed.starts_with(pb)
                        && trimmed.ends_with(b"}")
                    {
                        Some(trimmed[pb.len()..trimmed.len() - 1].to_vec())
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            Ok(CachedRpcResult::Parsed { result, raw_result })
        }
    }

    fn request_streamable(
        &mut self,
        id: u64,
        request_json: &str,
        deadline: Instant,
    ) -> Result<JsonValue, TransportError> {
        match self.request_streamable_inner(id, request_json, deadline, None, false)? {
            CachedRpcResult::Parsed { result, .. } => Ok(result),
            CachedRpcResult::Unchanged => Err(protocol("unexpected unchanged HTTP cache hit")),
        }
    }

    fn open_legacy(&mut self, deadline: Instant) -> Result<(String, SseChannel), TransportError> {
        let base = parse_url(&self.url)?;
        let request = self
            .sse_agent
            .get(&self.url)
            .set("Accept", "text/event-stream");
        let request = apply_headers(request, &self.headers, None);
        let response = request.call().map_err(|e| ureq_err("GET SSE stream", e))?;
        let status = response.status();
        if status != 200 {
            return Err(TransportError::HttpStatus(
                status,
                "legacy SSE stream did not return 200".to_string(),
            ));
        }
        let mut sse = SseChannel::spawn(response.into_reader())?;
        let mut discarded = 0usize;
        loop {
            let event = sse
                .next_event_before(
                    deadline,
                    self.read_timeout,
                    "waiting for SSE endpoint event",
                )?
                .ok_or_else(|| protocol("SSE stream ended before yielding an endpoint event"))?;
            if event.event == "endpoint" && !event.data.trim().is_empty() {
                let endpoint = resolve_endpoint(&base, event.data.trim())?;
                return Ok((endpoint, sse));
            }
            discarded += 1;
            if discarded > MAX_DISCARDED_HEARTBEATS {
                return Err(protocol(format!(
                    "more than {MAX_DISCARDED_HEARTBEATS} SSE events without an endpoint"
                )));
            }
        }
    }

    fn request_legacy(
        &mut self,
        id: u64,
        request_json: &str,
        deadline: Instant,
    ) -> Result<JsonValue, TransportError> {
        let (endpoint, mut sse) = match self.flavour.take() {
            Some(HttpFlavour::Legacy { endpoint, sse }) => (endpoint, sse),
            _ => {
                return Err(protocol(
                    "legacy transport used before its endpoint was opened",
                ));
            }
        };
        let result = self.request_legacy_inner(id, request_json, &endpoint, &mut sse, deadline);
        self.flavour = Some(HttpFlavour::Legacy { endpoint, sse });
        result
    }

    fn request_legacy_inner(
        &mut self,
        id: u64,
        request_json: &str,
        endpoint: &str,
        sse: &mut SseChannel,
        deadline: Instant,
    ) -> Result<JsonValue, TransportError> {
        let response = post_raw(
            &self.post_agent,
            endpoint,
            &self.headers,
            None,
            request_json,
        )?;
        let status = response.status();
        let content_type = response.content_type().to_string();
        check_status(status)?;
        if content_type.contains("text/event-stream") {
            let mut post_sse = SseChannel::spawn(response.into_reader())?;
            response_from_sse(&mut post_sse, id, deadline, self.read_timeout)
        } else {
            let body = read_capped_body_bytes_before(response, deadline, self.read_timeout)?;
            if body.is_empty() {
                response_from_sse(sse, id, deadline, self.read_timeout)
            } else {
                parse_direct_response(&body, id)
            }
        }
    }
}

impl McpTransport for HttpTransport {
    fn request(&mut self, id: u64, request_json: &str) -> Result<JsonValue, TransportError> {
        let deadline = Instant::now() + self.read_timeout;
        match &self.flavour {
            Some(HttpFlavour::Streamable) => self.request_streamable(id, request_json, deadline),
            Some(HttpFlavour::Legacy { .. }) => self.request_legacy(id, request_json, deadline),
            None => {
                // First request: try Streamable. A 404/405 means "no
                // streamable endpoint here" — fall back to Legacy. Any
                // other failure is reported as-is.
                match self.request_streamable(id, request_json, deadline) {
                    Ok(result) => {
                        self.flavour = Some(HttpFlavour::Streamable);
                        Ok(result)
                    }
                    Err(TransportError::HttpStatus(status, _))
                        if status == 404 || status == 405 =>
                    {
                        let (endpoint, sse) = self.open_legacy(deadline)?;
                        self.flavour = Some(HttpFlavour::Legacy { endpoint, sse });
                        self.request_legacy(id, request_json, deadline)
                    }
                    Err(other) => Err(other),
                }
            }
        }
    }

    fn request_cached_result(
        &mut self,
        id: u64,
        request_json: &str,
        expected_raw_result: Option<&[u8]>,
    ) -> Result<CachedRpcResult, TransportError> {
        let deadline = Instant::now() + self.read_timeout;
        match &self.flavour {
            Some(HttpFlavour::Streamable) => {
                self.request_streamable_inner(id, request_json, deadline, expected_raw_result, true)
            }
            Some(HttpFlavour::Legacy { .. }) => {
                let result = self.request_legacy(id, request_json, deadline)?;
                Ok(CachedRpcResult::Parsed {
                    result,
                    raw_result: None,
                })
            }
            None => {
                let result = self.request(id, request_json)?;
                Ok(CachedRpcResult::Parsed {
                    result,
                    raw_result: None,
                })
            }
        }
    }

    fn notify(&mut self, notification_json: &str) -> Result<(), TransportError> {
        match &self.flavour {
            Some(HttpFlavour::Streamable) => {
                let response = post_raw(
                    &self.post_agent,
                    &self.url,
                    &self.headers,
                    self.session_id.as_deref(),
                    notification_json,
                )?;
                let status = response.status();
                if let Some(session) = response.header("mcp-session-id") {
                    self.session_id = Some(session.to_string());
                }
                check_status(status)?;
                drop(response);
                Ok(())
            }
            Some(HttpFlavour::Legacy { .. }) => {
                let (endpoint, sse) = match self.flavour.take() {
                    Some(HttpFlavour::Legacy { endpoint, sse }) => (endpoint, sse),
                    _ => return Err(protocol("legacy transport lost its endpoint")),
                };
                let response = post_raw(
                    &self.post_agent,
                    &endpoint,
                    &self.headers,
                    None,
                    notification_json,
                );
                self.flavour = Some(HttpFlavour::Legacy { endpoint, sse });
                let response = response?;
                let status = response.status();
                check_status(status)?;
                drop(response);
                Ok(())
            }
            None => {
                // No flavour yet (initialize notification is always sent
                // after a successful initialize request, so this is
                // unreachable in practice); fail closed rather than
                // guessing a transport.
                Err(protocol(
                    "cannot send a notification before the HTTP flavour is decided",
                ))
            }
        }
    }

    fn close(&mut self) {
        // Streamable HTTP: best-effort clean DELETE termination bounded to 2 s
        // so a hostile server stalling on DELETE cannot hang CLI shutdown (V7-REL).
        if let (Some(HttpFlavour::Streamable), Some(session)) =
            (&self.flavour, self.session_id.clone())
        {
            let close_timeout = self.read_timeout.min(Duration::from_secs(2));
            let close_agent = build_post_agent(close_timeout, self.pinned.clone());
            let request = close_agent
                .delete(&self.url)
                .set("Mcp-Session-Id", &session);
            let request = apply_headers(request, &self.headers, None);
            let _ = request.call();
        }
        self.flavour = None;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use std::io::Cursor;

    #[test]
    fn sse_parser_joins_data_lines_and_skips_comments() {
        let text = ": hello\n\nevent: message\ndata: {\"a\": 1}\ndata: {\"b\": 2}\n\n";
        let mut parser = SseParser::new(Cursor::new(text));
        let first = parser.next_event().unwrap().unwrap();
        assert_eq!(first.event, "");
        assert_eq!(first.data, "");
        let second = parser.next_event().unwrap().unwrap();
        assert_eq!(second.event, "message");
        assert_eq!(second.data, "{\"a\": 1}\n{\"b\": 2}");
        assert!(parser.next_event().unwrap().is_none());
    }

    #[test]
    fn sse_parser_enforces_event_cap() {
        let mut text = String::from("data: ");
        text.push_str(&"x".repeat(MAX_PAYLOAD_BYTES));
        text.push_str("\n\n");
        let mut parser = SseParser::new(Cursor::new(text));
        assert!(matches!(
            parser.next_event(),
            Err(TransportError::Oversize { .. })
        ));
    }

    #[test]
    fn url_parsing_rejects_non_http_schemes() {
        assert!(parse_url("ftp://example.com/x").is_err());
        assert!(parse_url("example.com/x").is_err());
        let parsed = parse_url("https://example.com:8443/mcp").unwrap();
        assert_eq!(parsed.scheme, "https");
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.path, "/mcp");
        let parsed = parse_url("http://127.0.0.1/").unwrap();
        assert_eq!(parsed.port, 80);
    }

    #[test]
    fn endpoint_resolution_rejects_cross_origin() {
        let base = parse_url("http://127.0.0.1:8080/sse").unwrap();
        assert!(resolve_endpoint(&base, "http://127.0.0.1:9090/messages").is_err());
        assert!(resolve_endpoint(&base, "http://example.com/messages").is_err());
        assert!(resolve_endpoint(&base, "https://127.0.0.1:8080/messages").is_err());
        assert_eq!(
            resolve_endpoint(&base, "/messages").unwrap(),
            "http://127.0.0.1:8080/messages"
        );
        assert_eq!(
            resolve_endpoint(&base, "http://127.0.0.1:8080/messages").unwrap(),
            "http://127.0.0.1:8080/messages"
        );
    }

    #[test]
    fn v14_pinned_resolver_blocks_dns_rebinding_and_unexpected_targets() {
        use ureq::Resolver as _;
        let literal = parse_url("http://127.0.0.1:8080/mcp").unwrap();
        let pinned = resolve_and_pin_http_target(&literal).unwrap();
        let ok_addrs = pinned.resolve("127.0.0.1:8080").unwrap();
        assert_eq!(ok_addrs.len(), 1);
        assert_eq!(ok_addrs[0].port(), 8080);
        // Any attempt to connect to a different host:port fails closed (PermissionDenied)
        let err = pinned.resolve("169.254.169.254:80").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        let err2 = pinned.resolve("127.0.0.1:9090").unwrap_err();
        assert_eq!(err2.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn dns_check_denies_localhost_but_allows_ip_literals() {
        let literal = parse_url("http://127.0.0.1:8080/mcp").unwrap();
        assert!(check_http_target(&literal).is_ok());
        let local = parse_url("http://localhost:8080/mcp").unwrap();
        assert!(matches!(
            check_http_target(&local),
            Err(TransportError::SsrfBlocked(_))
        ));
    }

    /// The mock stdio server binary, when cargo built it for this test
    /// target. Proves the two framing guarantees in-process: an over-limit
    /// line is drained (the stream stays in sync) and stray-id messages
    /// are discarded while the real response still correlates.
    /// The mock stdio server binary, resolved by walking up from this
    /// test binary's own location to the `target/<profile>/` directory
    /// that holds it. `CARGO_BIN_EXE_*` is not defined for unit tests,
    /// so the path is derived from `current_exe` instead.
    fn mock_server_path() -> std::path::PathBuf {
        let exe = std::env::current_exe().expect("current test executable");
        let mut dir = exe.parent().expect("test binary dir");
        for _ in 0..8 {
            let candidate = dir.join("selektron-mock-server");
            if candidate.exists() {
                return candidate;
            }
            match dir.parent() {
                Some(parent) => dir = parent,
                None => break,
            }
        }
        dir.join("selektron-mock-server")
    }

    #[test]
    fn stdio_oversize_drains_and_resyncs() {
        let mock = mock_server_path();
        assert!(
            mock.exists(),
            "mock server binary missing: {}",
            mock.display()
        );
        let mock = mock.to_str().unwrap();
        let mut transport =
            StdioTransport::new(&[mock.to_string(), "oversize".to_string()]).unwrap();
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let err = transport.request(1, request).unwrap_err();
        assert!(
            matches!(err, TransportError::Oversize { .. }),
            "expected oversize, got {err:?}"
        );
        // The stream is back in sync: the stale response to request 1 is
        // discarded on id mismatch, and the response to request 2
        // correlates.
        let result = transport.request(2, request.replace("\"id\":1", "\"id\":2").as_str());
        assert!(result.is_ok(), "resync failed: {result:?}");
    }

    #[test]
    fn stdio_stray_id_notifications_are_discarded() {
        let mock = mock_server_path();
        assert!(
            mock.exists(),
            "mock server binary missing: {}",
            mock.display()
        );
        let mock = mock.to_str().unwrap();
        let mut transport = StdioTransport::new(&[mock.to_string(), "notify".to_string()]).unwrap();
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let result = transport.request(1, request);
        assert!(result.is_ok(), "stray-id discard failed: {result:?}");
    }

    #[test]
    fn url_parser_blocks_userinfo_query_differential_backslash_and_ipv6_endpoint() {
        let q = parse_url("http://attacker.com?@127.0.0.1:8080/x").unwrap();
        assert_eq!(q.host, "attacker.com");
        assert_eq!(q.port, 80);
        let h = parse_url("http://attacker.com#@127.0.0.1:8080/x").unwrap();
        assert_eq!(h.host, "attacker.com");
        assert_eq!(h.port, 80);
        let base_v4 = parse_url("http://127.0.0.1:8080/sse").unwrap();
        assert!(resolve_endpoint(&base_v4, "http://attacker.com?@127.0.0.1:8080/x").is_err());
        assert!(resolve_endpoint(&base_v4, "http://attacker.com#@127.0.0.1:8080/x").is_err());
        assert!(parse_url("http://user:pass@127.0.0.1:8080/x").is_err());
        assert!(parse_url("http://127.0.0.1\\@example.com/x").is_err());
        assert!(parse_url("http://127.0.0.1:8080/bad\tpath").is_err());
        let base_v6 = parse_url("http://[::1]:8080/sse").unwrap();
        assert_eq!(base_v6.origin(), "http://[::1]:8080");
        assert_eq!(
            resolve_endpoint(&base_v6, "/messages").unwrap(),
            "http://[::1]:8080/messages"
        );
        assert!(resolve_endpoint(&base_v6, "//evil.example/messages").is_err());
        assert!(resolve_endpoint(&base_v6, "HTTP://evil.example/messages").is_err());
        assert!(resolve_endpoint(&base_v6, "http://evil.example?@[::1]:8080/messages").is_err());
    }

    #[test]
    fn sse_parser_rejects_comment_and_interleaved_non_data_floods() {
        let flood = ": keepalive\n".repeat(MAX_DISCARDED_HEARTBEATS + 2);
        let mut parser = SseParser::new(Cursor::new(flood));
        assert!(matches!(
            parser.next_event(),
            Err(TransportError::Protocol(_))
        ));

        // Interleaved id: + comment lines without blank line must also fail closed.
        let mut interleaved = String::new();
        for i in 0..=MAX_DISCARDED_HEARTBEATS {
            interleaved.push_str(&format!("id: {i}\n: keepalive\n"));
        }
        let mut parser = SseParser::new(Cursor::new(interleaved));
        assert!(matches!(
            parser.next_event(),
            Err(TransportError::Protocol(_))
        ));
    }

    #[test]
    fn stderr_utf8_truncation_never_splits_multibyte_char() {
        // N-04: 65,535 ASCII bytes + 4-byte emoji crosses the 64 KiB boundary.
        let mut buf = "a".repeat(STDERR_CAP_BYTES - 1);
        buf.push('😀');
        assert_eq!(buf.len(), STDERR_CAP_BYTES + 3);
        truncate_utf8_cap(&mut buf, STDERR_CAP_BYTES);
        assert_eq!(buf.len(), STDERR_CAP_BYTES - 1);
        assert!(buf.chars().all(|c| c == 'a'));
    }

    #[test]
    fn stdio_hang_times_out() {
        // Item 11 (REL-1) / Test #11: silent stdio server must time out without hanging.
        let mock = mock_server_path();
        assert!(
            mock.exists(),
            "mock server binary missing: {}",
            mock.display()
        );
        let mock = mock.to_str().unwrap();
        let mut transport = StdioTransport::new_with_timeout(
            &[mock.to_string(), "hang".to_string()],
            Duration::from_millis(300),
        )
        .unwrap();
        let start = Instant::now();
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let err = transport.request(1, request).unwrap_err();
        assert!(
            matches!(err, TransportError::Io(ref m) if m.contains("timed out")),
            "expected timeout Io error, got {err:?}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "stdio timeout took too long: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn stdio_slow_list_over_timeout() {
        // Item 11 (REL-1) / Test #11: server answers initialize then stalls on tools/list.
        let mock = mock_server_path();
        assert!(
            mock.exists(),
            "mock server binary missing: {}",
            mock.display()
        );
        let mock = mock.to_str().unwrap();
        let mut transport = StdioTransport::new_with_timeout(
            &[mock.to_string(), "slow_list".to_string()],
            Duration::from_millis(300),
        )
        .unwrap();
        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        assert!(transport.request(1, init_req).is_ok());
        let list_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
        let err = transport.request(2, list_req).unwrap_err();
        assert!(
            matches!(err, TransportError::Io(ref m) if m.contains("timed out")),
            "expected timeout on stalled tools/list, got {err:?}"
        );
    }

    #[test]
    fn w4_high_1_r1_and_w3_high_1_r2_http_slow_drip_and_sse_heartbeat_drip_timeout() {
        use std::io::Write;
        use std::net::TcpListener;

        // 1. W4-HIGH-1 (R1): HTTP slow-body drip (1 byte every 250ms) must fail
        // within total read_timeout (1.0s) instead of resetting SO_RCVTIMEO forever.
        let listener_drip = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_drip = listener_drip.local_addr().unwrap();
        let h1 = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener_drip.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n",
                );
                let _ = stream.flush();
                for _ in 0..16 {
                    std::thread::sleep(Duration::from_millis(250));
                    if stream.write_all(b" ").is_err() || stream.flush().is_err() {
                        break;
                    }
                }
            }
        });
        let mut t1 = HttpTransport::with_timeout(
            format!("http://{addr_drip}/mcp"),
            &[],
            Duration::from_millis(1000),
        )
        .unwrap();
        let start1 = Instant::now();
        let err1 = t1
            .request(
                1,
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            )
            .unwrap_err();
        assert!(
            start1.elapsed() < Duration::from_secs(3),
            "W4-HIGH-1 R1 slow-drip took too long: {:?} ({err1})",
            start1.elapsed()
        );

        // 2. W3-HIGH-1 (R2): Streamable SSE `: ping` heartbeat every 200ms must
        // fail within total read_timeout (1.0s), not wait for 101 heartbeats.
        let listener_sse = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_sse = listener_sse.local_addr().unwrap();
        let h2 = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener_sse.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                );
                let _ = stream.flush();
                for n in 0..25 {
                    let chunk = format!(": ping {n}\n\n");
                    let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                    if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        });
        let mut t2 = HttpTransport::with_timeout(
            format!("http://{addr_sse}/mcp"),
            &[],
            Duration::from_millis(1000),
        )
        .unwrap();
        let start2 = Instant::now();
        let err2 = t2
            .request(
                1,
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            )
            .unwrap_err();
        assert!(
            start2.elapsed() < Duration::from_secs(3),
            "W3-HIGH-1 R2 SSE drip took too long: {:?} ({err2})",
            start2.elapsed()
        );

        // 3. Negative control: normal fast JSON response succeeds under the same timeout.
        let listener_ok = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_ok = listener_ok.local_addr().unwrap();
        let h3 = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener_ok.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let body = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        let mut t3 = HttpTransport::with_timeout(
            format!("http://{addr_ok}/mcp"),
            &[],
            Duration::from_millis(1500),
        )
        .unwrap();
        let ok = t3
            .request(1, r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#)
            .unwrap();
        assert_eq!(ok.get("ok"), Some(&JsonValue::Bool(true)));

        let _ = h3.join();
        drop(h1);
        drop(h2);
    }
}
