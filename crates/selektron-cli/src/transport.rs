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
    let mut buf = String::new();
    let n = reader
        .by_ref()
        .take((limit + 1) as u64)
        .read_line(&mut buf)
        .map_err(|e| io_err("reading line", e))?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > limit && !buf.ends_with('\n') {
        drain_to_next_line(reader)?;
        return Err(TransportError::Oversize { limit });
    }
    Ok(Some(buf))
}

/// Drain the rest of an over-limit line in a fixed buffer, up to the next
/// `\n` or EOF. Never allocates proportionally to the discarded input.
fn drain_to_next_line<R: BufRead>(reader: &mut R) -> Result<(), TransportError> {
    loop {
        let mut chunk = Vec::new();
        let n = reader
            .by_ref()
            .take(DISCARD_BUF_BYTES as u64)
            .read_until(b'\n', &mut chunk)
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
pub trait McpTransport {
    fn request(&mut self, id: u64, request_json: &str) -> Result<JsonValue, TransportError>;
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
            check_http_target(&parsed)?;
            Ok(Box::new(HttpTransport::new(url.clone(), headers)?))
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
pub fn check_http_target(url: &ParsedUrl) -> Result<(), TransportError> {
    if url.host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(()); // explicit IP literal: the operator's choice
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
    Ok(())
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
    let lower = endpoint.to_ascii_lowercase();
    let host_fmt = base.formatted_host();
    let absolute = if lower.starts_with("http://") || lower.starts_with("https://") {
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
            let mut reader = BufReader::new(stdout);
            loop {
                let item = read_line_capped(&mut reader, MAX_PAYLOAD_BYTES);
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
        stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.write_all(b"\n"))
            .and_then(|()| stdin.flush())
            .map_err(|e| io_err("writing to stdio server", e))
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
        self.send_line(request_json)?;
        let expected = JsonValue::Number(id as f64);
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
            let value = parse_strict(line.trim_end())
                .map_err(|e| protocol(format!("stdio server sent invalid JSON: {e}")))?;
            let obj = match &value {
                JsonValue::Object(_) => &value,
                _ => {
                    return Err(protocol("stdio server sent a non-object JSON-RPC message"));
                }
            };
            match obj.get("id") {
                None => {
                    // Notification (has `method`, no `id`): discard.
                    discarded += 1;
                }
                Some(got) if got != &expected => {
                    // Response for another id (async notification with an
                    // id, or a stale response): discard on exact mismatch.
                    discarded += 1;
                }
                Some(_) => {
                    return json_rpc_result(&value);
                }
            }
            if discarded > MAX_DISCARDED_HEARTBEATS {
                return Err(protocol(format!(
                    "more than {MAX_DISCARDED_HEARTBEATS} consecutive unsolicited messages while waiting for response {id}"
                )));
            }
        }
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

/// Extract the `result` of a JSON-RPC response object, or turn its
/// `error` object into [`TransportError::Rpc`].
fn json_rpc_result(value: &JsonValue) -> Result<JsonValue, TransportError> {
    if let Some(err) = value.get("error") {
        let code = err
            .get("code")
            .and_then(JsonValue::as_f64)
            .map(|n| n as i64)
            .unwrap_or(0);
        let message = err
            .get("message")
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown error")
            .to_string();
        return Err(TransportError::Rpc { code, message });
    }
    match value.get("result") {
        Some(result) => Ok(result.clone()),
        None => Err(protocol(
            "JSON-RPC response has neither `result` nor `error`",
        )),
    }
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

fn build_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .redirects(0) // never follow redirects; a 3xx is an error below
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout_read(READ_TIMEOUT)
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

fn read_capped_body_bytes(response: ureq::Response) -> Result<Vec<u8>, TransportError> {
    let mut body = Vec::new();
    response
        .into_reader()
        .take((MAX_PAYLOAD_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|e| io_err("reading HTTP response body", e))?;
    if body.len() > MAX_PAYLOAD_BYTES {
        return Err(TransportError::Oversize {
            limit: MAX_PAYLOAD_BYTES,
        });
    }
    Ok(body)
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
    check_http_target(&parsed).ok()?;
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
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
    json_rpc_result(&value)
}

/// Scan SSE events for the JSON-RPC response with `expected_id`, discarding
/// up to [`MAX_DISCARDED_HEARTBEATS`] other events first.
fn response_from_sse<R: Read>(
    parser: &mut SseParser<R>,
    expected_id: u64,
) -> Result<JsonValue, TransportError> {
    let mut discarded = 0usize;
    loop {
        let event = parser
            .next_event()?
            .ok_or_else(|| protocol("SSE stream ended while waiting for a JSON-RPC response"))?;
        if event.data.trim().is_empty() {
            discarded += 1;
        } else {
            let value = parse_strict(event.data.trim_end())
                .map_err(|e| protocol(format!("SSE event carried invalid JSON: {e}")))?;
            if id_matches(&value, expected_id) {
                return json_rpc_result(&value);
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
/// The two MCP HTTP flavours share one struct because the flavour is only
/// known after the first POST: if the server answers the POST with 404 or
/// 405, there is no streamable endpoint here, so the transport opens the
/// Legacy GET stream and re-sends the same request as a POST to the
/// `endpoint` it yields. A server that answers neither way is a transport
/// error. The flavour, once decided, is fixed for the life of the
/// transport.
pub struct HttpTransport {
    agent: ureq::Agent,
    url: String,
    headers: Vec<RedactedHeader>,
    session_id: Option<String>,
    /// `None` until the first request decides the flavour.
    flavour: Option<HttpFlavour>,
}

enum HttpFlavour {
    Streamable,
    Legacy {
        endpoint: String,
        sse: SseParser<Box<dyn Read + Send + Sync>>,
    },
}

impl HttpTransport {
    pub fn new(url: String, headers: &[RedactedHeader]) -> Result<Self, TransportError> {
        // The URL was already validated + DNS-checked by `connect`.
        Ok(Self {
            agent: build_agent(),
            url,
            headers: headers.to_vec(),
            session_id: None,
            flavour: None,
        })
    }

    fn request_streamable(
        &mut self,
        id: u64,
        request_json: &str,
    ) -> Result<JsonValue, TransportError> {
        let response = post_raw(
            &self.agent,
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
            let mut parser = SseParser::new(response.into_reader());
            response_from_sse(&mut parser, id)
        } else {
            let body = read_capped_body_bytes(response)?;
            if body.is_empty() {
                Err(protocol(format!(
                    "streamable HTTP server returned status {status} with an empty body for request {id}"
                )))
            } else {
                parse_direct_response(&body, id)
            }
        }
    }

    fn open_legacy(
        &mut self,
    ) -> Result<(String, SseParser<Box<dyn Read + Send + Sync>>), TransportError> {
        let base = parse_url(&self.url)?;
        let request = self.agent.get(&self.url).set("Accept", "text/event-stream");
        let request = apply_headers(request, &self.headers, None);
        let response = request.call().map_err(|e| ureq_err("GET SSE stream", e))?;
        let status = response.status();
        if status != 200 {
            return Err(TransportError::HttpStatus(
                status,
                "legacy SSE stream did not return 200".to_string(),
            ));
        }
        let mut parser = SseParser::new(response.into_reader());
        let mut discarded = 0usize;
        loop {
            let event = parser
                .next_event()?
                .ok_or_else(|| protocol("SSE stream ended before yielding an endpoint event"))?;
            if event.event == "endpoint" && !event.data.trim().is_empty() {
                let endpoint = resolve_endpoint(&base, event.data.trim())?;
                return Ok((endpoint, parser));
            }
            discarded += 1;
            if discarded > MAX_DISCARDED_HEARTBEATS {
                return Err(protocol(format!(
                    "more than {MAX_DISCARDED_HEARTBEATS} SSE events without an endpoint"
                )));
            }
        }
    }

    fn request_legacy(&mut self, id: u64, request_json: &str) -> Result<JsonValue, TransportError> {
        let (endpoint, mut sse) = match self.flavour.take() {
            Some(HttpFlavour::Legacy { endpoint, sse }) => (endpoint, sse),
            _ => {
                return Err(protocol(
                    "legacy transport used before its endpoint was opened",
                ));
            }
        };
        let result = self.request_legacy_inner(id, request_json, &endpoint, &mut sse);
        self.flavour = Some(HttpFlavour::Legacy { endpoint, sse });
        result
    }

    fn request_legacy_inner(
        &mut self,
        id: u64,
        request_json: &str,
        endpoint: &str,
        sse: &mut SseParser<Box<dyn Read + Send + Sync>>,
    ) -> Result<JsonValue, TransportError> {
        let response = post_raw(&self.agent, endpoint, &self.headers, None, request_json)?;
        let status = response.status();
        let content_type = response.content_type().to_string();
        check_status(status)?;
        if content_type.contains("text/event-stream") {
            let mut parser = SseParser::new(response.into_reader());
            response_from_sse(&mut parser, id)
        } else {
            let body = read_capped_body_bytes(response)?;
            if body.is_empty() {
                response_from_sse(sse, id)
            } else {
                parse_direct_response(&body, id)
            }
        }
    }
}

impl McpTransport for HttpTransport {
    fn request(&mut self, id: u64, request_json: &str) -> Result<JsonValue, TransportError> {
        match &self.flavour {
            Some(HttpFlavour::Streamable) => self.request_streamable(id, request_json),
            Some(HttpFlavour::Legacy { .. }) => self.request_legacy(id, request_json),
            None => {
                // First request: try Streamable. A 404/405 means "no
                // streamable endpoint here" — fall back to Legacy. Any
                // other failure is reported as-is.
                match self.request_streamable(id, request_json) {
                    Ok(result) => {
                        self.flavour = Some(HttpFlavour::Streamable);
                        Ok(result)
                    }
                    Err(TransportError::HttpStatus(status, _))
                        if status == 404 || status == 405 =>
                    {
                        let (endpoint, sse) = self.open_legacy()?;
                        self.flavour = Some(HttpFlavour::Legacy { endpoint, sse });
                        self.request_legacy(id, request_json)
                    }
                    Err(other) => Err(other),
                }
            }
        }
    }

    fn notify(&mut self, notification_json: &str) -> Result<(), TransportError> {
        match &self.flavour {
            Some(HttpFlavour::Streamable) => {
                let response = post_raw(
                    &self.agent,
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
                    &self.agent,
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
        // Streamable HTTP: best-effort clean DELETE termination of the
        // session. Any failure is ignored — the session simply expires.
        if let (Some(HttpFlavour::Streamable), Some(session)) =
            (&self.flavour, self.session_id.clone())
        {
            let request = self.agent.delete(&self.url).set("Mcp-Session-Id", &session);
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
}
