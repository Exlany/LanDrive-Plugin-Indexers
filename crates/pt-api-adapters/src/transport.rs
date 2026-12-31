//! Sandbox-native `rustls` + `webpki-roots` HTTPS/1.1 transport with `LanDrive` egress proxy
//! tunneling, static domain allowlist enforcement, public-IP SSRF verification, bounded
//! HTTP/1.1 framing, and response smuggling/size guards.

use crate::registry::{TRANSPORT_HEADERS, is_allowed_egress_host, is_allowed_site_egress_host};
use base64::Engine as _;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs as _};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant};
use url::Url;
use zeroize::Zeroizing;

/// Maximum response body size accepted from PT tracker APIs or HTML pages (1 MiB).
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum outbound request body size (64 KiB).
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
/// Maximum wait budget for blocking OS DNS resolution so stalled resolvers cannot pierce deadlines.
pub const MAX_DNS_RESOLVE_WAIT: Duration = Duration::from_secs(5);
/// Hard upper bound on concurrently blocked OS DNS lookup threads.
const MAX_IN_FLIGHT_DNS_WORKERS: usize = 8;
/// Maximum HTTP status/header/chunk line length (8 KiB).
const MAX_HTTP_LINE_BYTES: usize = 8192;
/// Maximum number of HTTP response headers accepted.
const MAX_HTTP_HEADERS: usize = 128;
/// Maximum number of HTTP chunked trailer lines accepted.
const MAX_CHUNK_TRAILERS: usize = 16;
/// Bound cumulative framing overhead, including extensions on tiny chunks.
const MAX_HTTP_METADATA_BYTES: usize = 128 * 1024;

/// Zeroizing HTTP request header map so secret auth/cookie values are scrubbed on drop.
pub type HttpHeaders = BTreeMap<String, Zeroizing<String>>;

static IN_FLIGHT_DNS_WORKERS: AtomicUsize = AtomicUsize::new(0);

/// Transport-layer failures.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("host rejected by egress allowlist: {0}")]
    HostNotAllowed(String),
    #[error("dns resolution rejected non-public or empty peers for {0}")]
    SsrfBlocked(String),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("proxy tunnel rejected: {0}")]
    ProxyRejected(String),
    #[error("invalid http response: {0}")]
    InvalidHttp(String),
    #[error("request body exceeds limit")]
    BodyTooLarge,
}

/// Bounded HTTP response returned by [`HttpTransport`].
#[derive(Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl HttpResponse {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Abstract HTTPS transport implemented by [`RustlsHttpsTransport`] and offline test mocks.
pub trait HttpTransport: Send + Sync + std::fmt::Debug {
    /// Executes one bounded HTTPS/1.1 exchange against an allowlisted public host on port 443.
    ///
    /// # Errors
    /// Rejects non-allowlisted hosts, non-public direct IPs, oversized payloads, TLS errors,
    /// proxy rejections, or malformed/smuggled HTTP responses.
    #[allow(clippy::too_many_arguments)]
    fn request(
        &self,
        method: &str,
        host: &str,
        path_and_query: &str,
        headers: &HttpHeaders,
        body: Option<&[u8]>,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<HttpResponse, TransportError>;
}

/// Reports the active egress transport mode without exposing proxy credentials.
pub fn detect_egress_proxy_mode() -> &'static str {
    #[cfg(target_os = "linux")]
    if std::env::var_os("LANDRIVE_PLUGIN_EGRESS_PROXY_UNIX").is_some()
        && std::env::var_os("LANDRIVE_PLUGIN_EGRESS_PROXY_AUTH").is_some()
    {
        return "unix_socket";
    }
    #[cfg(target_os = "windows")]
    if std::env::var_os("LANDRIVE_PLUGIN_EGRESS_PROXY_PIPE").is_some()
        && std::env::var_os("LANDRIVE_PLUGIN_EGRESS_PROXY_AUTH").is_some()
    {
        return "named_pipe";
    }
    if std::env::var_os("LANDRIVE_PLUGIN_EGRESS_PROXY").is_some() {
        return "http_proxy";
    }
    "direct"
}

/// Validates that `host` matches the immutable compile-time static manifest `egress_allowlist`
/// host declared for `site_id` (preventing both unapproved domains and cross-site credential
/// redirection).
///
/// # Errors
/// Returns [`TransportError::HostNotAllowed`] if `host` is not the static manifest egress host
/// for `site_id`.
pub fn validate_site_egress_host(site_id: &str, host: &str) -> Result<String, TransportError> {
    let normalized = host.to_ascii_lowercase();
    if normalized.is_empty() || normalized.parse::<IpAddr>().is_ok() {
        return Err(TransportError::HostNotAllowed(format!(
            "invalid host '{host}' for site '{site_id}'"
        )));
    }
    if !is_allowed_site_egress_host(site_id, &normalized) {
        return Err(TransportError::HostNotAllowed(format!(
            "host '{normalized}' is not permitted by static manifest egress_allowlist for site '{site_id}'"
        )));
    }
    Ok(normalized)
}

/// Validates a full URL or host against strict HTTPS + port 443 + static egress domain allowlist.
///
/// # Errors
/// Returns [`TransportError::HostNotAllowed`] for non-HTTPS schemes, non-443 ports, userinfo,
/// IP literals, private/darknet suffixes, or hosts absent from the static egress allowlist.
pub fn validate_egress_url(raw_url: &str) -> Result<(String, String), TransportError> {
    if raw_url.chars().any(|c| c.is_control() || c.is_whitespace())
        || raw_url.contains('\\')
        || !raw_url.split_once("://").is_some_and(|(_, rest)| {
            rest.split(['/', '?', '#'])
                .next()
                .is_some_and(|authority| !authority.is_empty() && !authority.contains('@'))
        })
    {
        return Err(TransportError::HostNotAllowed("malformed url".to_owned()));
    }
    let parsed = Url::parse(raw_url)
        .map_err(|_| TransportError::HostNotAllowed("malformed url".to_owned()))?;
    if parsed.scheme() != "https" {
        return Err(TransportError::HostNotAllowed(format!(
            "non-https scheme '{}'",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TransportError::HostNotAllowed(
            "userinfo forbidden in egress url".to_owned(),
        ));
    }
    if parsed.port().is_some_and(|p| p != 443) {
        return Err(TransportError::HostNotAllowed(
            "non-443 port forbidden".to_owned(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| TransportError::HostNotAllowed("missing host".to_owned()))?
        .to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return Err(TransportError::HostNotAllowed(format!(
            "ip literal forbidden: {host}"
        )));
    }
    if !is_allowed_egress_host(&host) {
        return Err(TransportError::HostNotAllowed(host));
    }
    let mut path_and_query = parsed.path().to_owned();
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }
    Ok((host, path_and_query))
}

/// Returns `true` strictly for globally routable public unicast IPv4/IPv6 addresses.
///
/// Blocks loopback, RFC 1918 private, link-local, RFC 6598 CGNAT, multicast, broadcast,
/// unspecified, documentation/benchmark prefixes, IPv4-mapped IPv6, NAT64, Teredo, and 6to4.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 192 && b == 88 && c == 99)
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] & 0xe000 == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x0200)
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && s[0] != 0x2002
                && !(s[0] == 0x3fff && s[1] < 0x1000)
        }
    }
}

/// Sandbox-native HTTPS/1.1 client using `rustls` + embedded `webpki-roots`
/// (zero OS certificate store access, zero automatic redirects, strict domain allowlist).
#[derive(Clone, Debug, Default)]
pub struct RustlsHttpsTransport;

fn shared_tls_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .expect("valid default TLS versions")
                .with_root_certificates(root_store)
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(cfg)
        })
        .clone()
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

fn remaining_io(deadline: Instant, msg: &'static str) -> io::Result<Duration> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        Err(io::Error::new(io::ErrorKind::TimedOut, msg))
    } else {
        Ok(rem)
    }
}

struct DeadlineTcpStream {
    inner: TcpStream,
    deadline: Instant,
}

impl Read for DeadlineTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = remaining_io(self.deadline, "tcp read deadline exceeded")?;
        self.inner.set_read_timeout(Some(rem))?;
        self.inner.read(buf)
    }
}

impl Write for DeadlineTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = remaining_io(self.deadline, "tcp write deadline exceeded")?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let rem = remaining_io(self.deadline, "tcp flush deadline exceeded")?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.flush()
    }
}

#[cfg(target_os = "linux")]
struct DeadlineUnixStream {
    inner: std::os::unix::net::UnixStream,
    deadline: Instant,
}

#[cfg(target_os = "linux")]
impl Read for DeadlineUnixStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = remaining_io(self.deadline, "unix proxy read deadline exceeded")?;
        self.inner.set_read_timeout(Some(rem))?;
        self.inner.read(buf)
    }
}

#[cfg(target_os = "linux")]
impl Write for DeadlineUnixStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = remaining_io(self.deadline, "unix proxy write deadline exceeded")?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let rem = remaining_io(self.deadline, "unix proxy flush deadline exceeded")?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.flush()
    }
}

#[cfg(any(target_os = "windows", test))]
enum StreamCmd {
    Read(usize, mpsc::SyncSender<io::Result<Vec<u8>>>),
    Write(Zeroizing<Vec<u8>>, mpsc::SyncSender<io::Result<usize>>),
    Flush(mpsc::SyncSender<io::Result<()>>),
}

#[cfg(any(target_os = "windows", test))]
struct TimeoutStream {
    tx: mpsc::SyncSender<StreamCmd>,
    deadline: Instant,
}

#[cfg(any(target_os = "windows", test))]
impl TimeoutStream {
    fn new<S: Read + Write + Send + 'static>(mut inner: S, deadline: Instant) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel::<StreamCmd>(1);
        std::thread::Builder::new().spawn(move || {
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    StreamCmd::Read(len, reply) => {
                        let mut buf = vec![0u8; len.min(64 * 1024)];
                        let res = inner.read(&mut buf).map(|n| {
                            buf.truncate(n);
                            buf
                        });
                        if reply.send(res).is_err() {
                            break;
                        }
                    }
                    StreamCmd::Write(data, reply) => {
                        let res = inner.write(data.as_slice());
                        drop(data);
                        if reply.send(res).is_err() {
                            break;
                        }
                    }
                    StreamCmd::Flush(reply) => {
                        let res = inner.flush();
                        if reply.send(res).is_err() {
                            break;
                        }
                    }
                }
            }
        })?;
        Ok(Self { tx, deadline })
    }

    fn remaining(&self) -> io::Result<Duration> {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "stream deadline exceeded",
            ))
        } else {
            Ok(rem)
        }
    }
}

#[cfg(any(target_os = "windows", test))]
impl Read for TimeoutStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = self.remaining()?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StreamCmd::Read(buf.len(), reply_tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "stream worker closed"))?;
        match reply_rx.recv_timeout(rem) {
            Ok(Ok(data)) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            }
            Ok(Err(err)) => Err(err),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "stream read timed out",
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream worker disconnected",
            )),
        }
    }
}

#[cfg(any(target_os = "windows", test))]
impl Write for TimeoutStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = self.remaining()?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StreamCmd::Write(Zeroizing::new(buf.to_vec()), reply_tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "stream worker closed"))?;
        match reply_rx.recv_timeout(rem) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "stream write timed out",
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream worker disconnected",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let rem = self.remaining()?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(StreamCmd::Flush(reply_tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "stream worker closed"))?;
        match reply_rx.recv_timeout(rem) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "stream flush timed out",
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream worker disconnected",
            )),
        }
    }
}

struct DnsWorkerSlot;

impl DnsWorkerSlot {
    fn try_acquire() -> Result<Self, TransportError> {
        let mut cur = IN_FLIGHT_DNS_WORKERS.load(Ordering::Acquire);
        loop {
            if cur >= MAX_IN_FLIGHT_DNS_WORKERS {
                return Err(TransportError::Io(io::Error::other(
                    "dns worker pool saturated",
                )));
            }
            match IN_FLIGHT_DNS_WORKERS.compare_exchange_weak(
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

impl Drop for DnsWorkerSlot {
    fn drop(&mut self) {
        IN_FLIGHT_DNS_WORKERS.fetch_sub(1, Ordering::Release);
    }
}

fn resolve_socket_addrs_bounded(
    host: &str,
    port: u16,
    max_addrs: usize,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, TransportError> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(TransportError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "deadline expired before dns resolution",
        )));
    }
    let wait = rem.min(MAX_DNS_RESOLVE_WAIT);
    let slot = DnsWorkerSlot::try_acquire()?;
    let host_owned = host.to_owned();
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        let _slot = slot;
        let res = (host_owned.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.take(max_addrs).collect::<Vec<_>>());
        let _ = tx.send(res);
    })?;
    match rx.recv_timeout(wait) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(err)) => Err(TransportError::Io(err)),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(TransportError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "dns resolution timed out",
        ))),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(TransportError::Io(io::Error::other(
            "dns resolution worker disconnected",
        ))),
    }
}

/// Validates resolved peers for SSRF: every peer MUST be a globally routable public IP.
///
/// # Errors
/// Returns [`TransportError::SsrfBlocked`] if `addrs` is empty or contains any non-public IP.
pub fn filter_verified_public_peers(
    host: &str,
    addrs: &[SocketAddr],
) -> Result<Vec<SocketAddr>, TransportError> {
    if addrs.is_empty() || addrs.iter().any(|addr| !is_public_ip(addr.ip())) {
        return Err(TransportError::SsrfBlocked(host.to_owned()));
    }
    Ok(addrs.to_vec())
}

/// Resolves the `Proxy-Authorization` header value from `LANDRIVE_PLUGIN_EGRESS_PROXY_AUTH`
/// (which the `LanDrive` host already formats as `"Basic <base64(landrive:<token>)>"` on
/// Linux/Windows) or from `LANDRIVE_PLUGIN_EGRESS_PROXY` URL credentials (macOS loopback proxy).
///
/// # Errors
/// Returns [`TransportError::ProxyRejected`] if control characters or malformed Basic credentials
/// are encountered.
pub fn build_proxy_authorization_header(
    auth_env: Option<&str>,
    proxy_url: Option<&Url>,
) -> Result<Option<Zeroizing<String>>, TransportError> {
    if let Some(raw_auth) = auth_env {
        if raw_auth.chars().any(char::is_control) {
            return Err(TransportError::ProxyRejected(
                "invalid control character in proxy auth".to_owned(),
            ));
        }
        let trimmed = raw_auth.trim();
        if !trimmed.is_empty() {
            if trimmed
                .as_bytes()
                .get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"basic "))
            {
                let cred_part = trimmed[6..].trim();
                if cred_part.is_empty() || cred_part.chars().any(char::is_whitespace) {
                    return Err(TransportError::ProxyRejected(
                        "malformed Basic proxy auth header".to_owned(),
                    ));
                }
                return Ok(Some(Zeroizing::new(format!("Basic {cred_part}"))));
            }
            let raw_pair = Zeroizing::new(format!("landrive:{trimmed}"));
            let encoded = Zeroizing::new(
                base64::engine::general_purpose::STANDARD.encode(raw_pair.as_bytes()),
            );
            return Ok(Some(Zeroizing::new(format!("Basic {}", encoded.as_str()))));
        }
    }

    if let Some(url) = proxy_url
        && (!url.username().is_empty() || url.password().is_some())
    {
        let user = Zeroizing::new(
            percent_encoding::percent_decode_str(url.username())
                .decode_utf8()
                .map_err(|_| TransportError::ProxyRejected("non-utf8 proxy username".to_owned()))?
                .into_owned(),
        );
        let pass = Zeroizing::new(
            percent_encoding::percent_decode_str(url.password().unwrap_or(""))
                .decode_utf8()
                .map_err(|_| TransportError::ProxyRejected("non-utf8 proxy password".to_owned()))?
                .into_owned(),
        );
        if user.chars().any(char::is_control) || pass.chars().any(char::is_control) {
            return Err(TransportError::ProxyRejected(
                "invalid control character in proxy url credentials".to_owned(),
            ));
        }
        let raw_pair = Zeroizing::new(format!("{}:{}", user.as_str(), pass.as_str()));
        let encoded =
            Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(raw_pair.as_bytes()));
        return Ok(Some(Zeroizing::new(format!("Basic {}", encoded.as_str()))));
    }

    Ok(None)
}

fn open_tunnel_stream(host: &str, deadline: Instant) -> Result<Box<dyn ReadWrite>, TransportError> {
    #[cfg(target_os = "linux")]
    if let (Ok(sock_path), Ok(auth)) = (
        std::env::var("LANDRIVE_PLUGIN_EGRESS_PROXY_UNIX"),
        std::env::var("LANDRIVE_PLUGIN_EGRESS_PROXY_AUTH").map(Zeroizing::new),
    ) {
        use std::os::unix::net::UnixStream;
        let _ = remaining_io(deadline, "deadline expired before proxy connect")?;
        let raw_stream = UnixStream::connect(sock_path)?;
        let mut stream = DeadlineUnixStream {
            inner: raw_stream,
            deadline,
        };
        let auth_header = build_proxy_authorization_header(Some(auth.as_str()), None)?;
        perform_connect_handshake(
            &mut stream,
            host,
            auth_header.as_deref().map(String::as_str),
            Some(deadline),
        )?;
        return Ok(Box::new(stream));
    }

    #[cfg(target_os = "windows")]
    if let (Ok(pipe_path), Ok(auth)) = (
        std::env::var("LANDRIVE_PLUGIN_EGRESS_PROXY_PIPE"),
        std::env::var("LANDRIVE_PLUGIN_EGRESS_PROXY_AUTH").map(Zeroizing::new),
    ) {
        let _ = remaining_io(deadline, "deadline expired before proxy connect")?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(pipe_path)?;
        let mut stream = TimeoutStream::new(file, deadline)?;
        let auth_header = build_proxy_authorization_header(Some(auth.as_str()), None)?;
        perform_connect_handshake(
            &mut stream,
            host,
            auth_header.as_deref().map(String::as_str),
            Some(deadline),
        )?;
        return Ok(Box::new(stream));
    }

    if let Ok(proxy_raw) = std::env::var("LANDRIVE_PLUGIN_EGRESS_PROXY").map(Zeroizing::new) {
        let proxy_url = Url::parse(proxy_raw.as_str())
            .map_err(|_| TransportError::ProxyRejected("invalid proxy url".to_owned()))?;
        let proxy_host = proxy_url
            .host_str()
            .ok_or_else(|| TransportError::ProxyRejected("proxy missing host".to_owned()))?;
        let proxy_port = proxy_url.port_or_known_default().unwrap_or(8080);
        let auth_env = std::env::var("LANDRIVE_PLUGIN_EGRESS_PROXY_AUTH")
            .ok()
            .map(Zeroizing::new);
        let auth_header = build_proxy_authorization_header(
            auth_env.as_deref().map(String::as_str),
            Some(&proxy_url),
        )?;
        let addrs = resolve_socket_addrs_bounded(proxy_host, proxy_port, 4, deadline)?;
        let mut last_err = None;
        for addr in addrs {
            let rem = remaining_io(deadline, "proxy connect timed out")?;
            match TcpStream::connect_timeout(&addr, rem) {
                Ok(tcp) => {
                    let _ = tcp.set_nodelay(true);
                    let mut stream = DeadlineTcpStream {
                        inner: tcp,
                        deadline,
                    };
                    perform_connect_handshake(
                        &mut stream,
                        host,
                        auth_header.as_deref().map(String::as_str),
                        Some(deadline),
                    )?;
                    return Ok(Box::new(stream));
                }
                Err(err) => last_err = Some(err),
            }
        }
        return Err(TransportError::Io(last_err.unwrap_or_else(|| {
            io::Error::other("unable to connect to egress proxy")
        })));
    }

    open_direct_tcp_stream(host, deadline)
}

fn open_direct_tcp_stream(
    host: &str,
    deadline: Instant,
) -> Result<Box<dyn ReadWrite>, TransportError> {
    let resolved = resolve_socket_addrs_bounded(host, 443, 8, deadline)?;
    let peers = filter_verified_public_peers(host, &resolved)?;
    let mut last_err = None;
    for addr in peers {
        let rem = remaining_io(deadline, "direct connect timed out")?;
        match TcpStream::connect_timeout(&addr, rem) {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                let _ = remaining_io(deadline, "direct connect timed out")?;
                return Ok(Box::new(DeadlineTcpStream {
                    inner: tcp,
                    deadline,
                }));
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(TransportError::Io(last_err.unwrap_or_else(|| {
        io::Error::other("failed to establish direct tcp connection")
    })))
}

fn perform_connect_handshake<S: Read + Write>(
    stream: &mut S,
    host: &str,
    proxy_auth_header: Option<&str>,
    deadline: Option<Instant>,
) -> Result<(), TransportError> {
    if let Some(dl) = deadline {
        let _ = remaining_io(dl, "CONNECT deadline exceeded")?;
    }
    let mut req = Zeroizing::new(format!(
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Connection: Keep-Alive\r\n"
    ));
    if let Some(auth_val) = proxy_auth_header
        && !auth_val.trim().is_empty()
    {
        if auth_val.chars().any(char::is_control) {
            return Err(TransportError::ProxyRejected(
                "invalid control character in proxy auth".to_owned(),
            ));
        }
        let _ = write!(req, "Proxy-Authorization: {}\r\n", auth_val.trim());
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    drop(req);

    let mut reader = BufReader::new(stream);
    let status_line = read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES, deadline)?;
    let status_code = parse_http_status_line(&status_line)?;
    if status_code != 200 {
        return Err(TransportError::ProxyRejected(format!(
            "CONNECT returned status {status_code}"
        )));
    }
    for _ in 0..MAX_HTTP_HEADERS {
        let line = read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES, deadline)?;
        if line.is_empty() {
            return Ok(());
        }
    }
    Err(TransportError::ProxyRejected(
        "CONNECT response headers exceeded limit".to_owned(),
    ))
}

fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn validate_request(
    method: &str,
    target: &str,
    headers: &HttpHeaders,
) -> Result<(), TransportError> {
    if !matches!(method, "GET" | "POST")
        || !target.starts_with('/')
        || target.starts_with("//")
        || target.len() > MAX_HTTP_LINE_BYTES
        || target.contains(['\\', '#'])
        || !target.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(TransportError::InvalidHttp(
            "invalid request line".to_owned(),
        ));
    }
    if headers.len() > MAX_HTTP_HEADERS {
        return Err(TransportError::InvalidHttp(
            "too many request headers".to_owned(),
        ));
    }
    let mut seen = BTreeSet::new();
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if name.len().saturating_add(value.len()) > MAX_HTTP_LINE_BYTES - 4
            || !is_header_name(name)
            || value.chars().any(char::is_control)
            || TRANSPORT_HEADERS.contains(&lower.as_str())
            || !seen.insert(lower)
        {
            return Err(TransportError::InvalidHttp(
                "unsafe request header".to_owned(),
            ));
        }
    }
    Ok(())
}

impl HttpTransport for RustlsHttpsTransport {
    fn request(
        &self,
        method: &str,
        host: &str,
        path_and_query: &str,
        headers: &HttpHeaders,
        body: Option<&[u8]>,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<HttpResponse, TransportError> {
        let normalized_host = host.to_ascii_lowercase();
        if !is_allowed_egress_host(&normalized_host) {
            return Err(TransportError::HostNotAllowed(normalized_host));
        }
        validate_request(method, path_and_query, headers)?;
        let body_bytes = body.unwrap_or(&[]);
        if body_bytes.len() > MAX_REQUEST_BODY_BYTES {
            return Err(TransportError::BodyTooLarge);
        }
        if timeout.is_zero() {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "request timeout budget exhausted",
            )));
        }

        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid request timeout")
        })?;
        let raw_stream = open_tunnel_stream(&normalized_host, deadline)?;
        let server_name = ServerName::try_from(normalized_host.clone())
            .map_err(|_| TransportError::Tls(format!("invalid tls SNI '{normalized_host}'")))?;
        let conn = ClientConnection::new(shared_tls_config(), server_name)
            .map_err(|e| TransportError::Tls(e.to_string()))?;
        let mut tls_stream = StreamOwned::new(conn, raw_stream);

        let mut req_buf = Zeroizing::new(Vec::<u8>::with_capacity(512 + body_bytes.len()));
        let _ = write!(
            req_buf,
            "{method} {path_and_query} HTTP/1.1\r\nHost: {normalized_host}\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
        );
        if !body_bytes.is_empty() || method == "POST" {
            let _ = write!(req_buf, "Content-Length: {}\r\n", body_bytes.len());
        }
        for (name, value) in headers {
            let _ = write!(req_buf, "{name}: {}\r\n", value.as_str());
        }
        req_buf.extend_from_slice(b"\r\n");
        req_buf.extend_from_slice(body_bytes);

        tls_stream.write_all(&req_buf)?;
        tls_stream.flush()?;
        drop(req_buf);

        let mut reader = BufReader::new(tls_stream);
        parse_http_response_with_deadline(
            &mut reader,
            max_response_bytes.min(MAX_RESPONSE_BYTES),
            Some(deadline),
        )
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_len: usize,
    deadline: Option<Instant>,
) -> Result<String, TransportError> {
    let mut raw = Vec::new();
    loop {
        if let Some(dl) = deadline {
            let _ = remaining_io(dl, "http line read deadline exceeded")?;
        }
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Err(TransportError::InvalidHttp(
                "unexpected EOF reading http line".to_owned(),
            ));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if raw.len().saturating_add(take) > max_len {
                return Err(TransportError::InvalidHttp(
                    "http line exceeds limit".to_owned(),
                ));
            }
            raw.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let take = available.len();
        if raw.len().saturating_add(take) > max_len {
            return Err(TransportError::InvalidHttp(
                "http line exceeds limit".to_owned(),
            ));
        }
        raw.extend_from_slice(available);
        reader.consume(take);
    }
    if !raw.ends_with(b"\r\n") {
        return Err(TransportError::InvalidHttp(
            "missing HTTP line terminator".to_owned(),
        ));
    }
    raw.truncate(raw.len() - 2);
    if raw.iter().any(|&b| b != b'\t' && b.is_ascii_control()) {
        return Err(TransportError::InvalidHttp(
            "invalid HTTP control byte".to_owned(),
        ));
    }
    String::from_utf8(raw)
        .map_err(|_| TransportError::InvalidHttp("non-utf8 http header line".to_owned()))
}

fn parse_http_status_line(line: &str) -> Result<u16, TransportError> {
    let mut parts = line.split(' ');
    if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(TransportError::InvalidHttp(
            "unsupported HTTP version".to_owned(),
        ));
    }
    parts
        .next()
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(|| TransportError::InvalidHttp("invalid HTTP status".to_owned()))
}

fn parse_header(line: &str) -> Result<(String, &str), TransportError> {
    let (name, value) = line
        .split_once(':')
        .filter(|(name, _)| is_header_name(name))
        .ok_or_else(|| TransportError::InvalidHttp("malformed header line".to_owned()))?;
    Ok((name.to_ascii_lowercase(), value.trim_matches([' ', '\t'])))
}

/// Parses one bounded HTTP/1.1 response with anti-smuggling guards.
///
/// # Errors
/// Rejects malformed status lines, excess headers, conflicting `Content-Length` +
/// `Transfer-Encoding`, compound `Transfer-Encoding`, oversized bodies, or truncated chunks.
pub fn parse_http_response<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
) -> Result<HttpResponse, TransportError> {
    parse_http_response_with_deadline(reader, max_body_bytes, None)
}

/// Parses one bounded HTTP/1.1 response with anti-smuggling guards and an overall read deadline.
///
/// # Errors
/// Rejects malformed status lines, excess headers, conflicting `Content-Length` +
/// `Transfer-Encoding`, compound `Transfer-Encoding`, oversized bodies, truncated chunks,
/// or deadline expiration.
pub fn parse_http_response_with_deadline<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
    deadline: Option<Instant>,
) -> Result<HttpResponse, TransportError> {
    let max_body_bytes = max_body_bytes.min(MAX_RESPONSE_BYTES);
    let status_line = read_bounded_line(reader, MAX_HTTP_LINE_BYTES, deadline)?;
    let status = parse_http_status_line(&status_line)?;

    let mut headers = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut header_end = false;
    let mut remaining = MAX_HTTP_METADATA_BYTES;

    for _ in 0..=MAX_HTTP_HEADERS {
        let line = read_bounded_line(reader, MAX_HTTP_LINE_BYTES.min(remaining), deadline)?;
        remaining -= line.len() + 2;
        if line.is_empty() {
            header_end = true;
            break;
        }
        if headers.len() >= MAX_HTTP_HEADERS {
            return Err(TransportError::InvalidHttp(
                "response headers exceeded limit".to_owned(),
            ));
        }
        let (key, trimmed_val) = parse_header(&line)?;
        if matches!(
            key.as_str(),
            "content-length" | "transfer-encoding" | "location" | "retry-after"
        ) && headers.contains_key(&key)
        {
            return Err(TransportError::InvalidHttp(
                "ambiguous duplicate header".to_owned(),
            ));
        }
        if key == "content-length" {
            if !trimmed_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(TransportError::InvalidHttp(
                    "invalid content-length".to_owned(),
                ));
            }
            let parsed_len = trimmed_val.parse::<usize>().map_err(|_| {
                TransportError::InvalidHttp("invalid content-length header".to_owned())
            })?;
            content_length = Some(parsed_len);
        } else if key == "transfer-encoding" {
            if trimmed_val.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else {
                return Err(TransportError::InvalidHttp(
                    "unsupported transfer-encoding".to_owned(),
                ));
            }
        }
        headers.insert(key, trimmed_val.to_owned());
    }

    if !header_end {
        return Err(TransportError::InvalidHttp(
            "response headers exceeded limit".to_owned(),
        ));
    }

    if chunked && content_length.is_some() {
        return Err(TransportError::InvalidHttp(
            "ambiguous transfer-encoding and content-length".to_owned(),
        ));
    }

    let body = if matches!(status, 204 | 304) {
        Vec::new()
    } else if chunked {
        read_chunked_body(reader, max_body_bytes, remaining, deadline)?
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(TransportError::InvalidHttp(format!(
                "response body {len} exceeds limit {max_body_bytes}"
            )));
        }
        read_exact_with_deadline(reader, len, deadline)?
    } else {
        read_until_eof_bounded(reader, max_body_bytes, deadline)?
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn read_exact_with_deadline<R: Read>(
    reader: &mut R,
    len: usize,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, TransportError> {
    let mut buf = vec![0u8; len];
    let mut read_so_far = 0usize;
    while read_so_far < len {
        if let Some(dl) = deadline {
            let _ = remaining_io(dl, "http body read deadline exceeded")?;
        }
        let n = reader.read(&mut buf[read_so_far..])?;
        if n == 0 {
            return Err(TransportError::InvalidHttp(
                "truncated HTTP response body".to_owned(),
            ));
        }
        read_so_far += n;
    }
    Ok(buf)
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
    mut remaining: usize,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    loop {
        let size_line = read_bounded_line(reader, MAX_HTTP_LINE_BYTES.min(remaining), deadline)?;
        remaining -= size_line.len() + 2;
        let hex_part = size_line.split(';').next().unwrap_or("");
        if !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TransportError::InvalidHttp("invalid chunk size".to_owned()));
        }
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| TransportError::InvalidHttp("invalid chunk size".to_owned()))?;
        if chunk_size == 0 {
            for _ in 0..=MAX_CHUNK_TRAILERS {
                let trailer =
                    read_bounded_line(reader, MAX_HTTP_LINE_BYTES.min(remaining), deadline)?;
                remaining -= trailer.len() + 2;
                if trailer.is_empty() {
                    return Ok(out);
                }
                let (key, _) = parse_header(&trailer)?;
                if TRANSPORT_HEADERS.contains(&key.as_str())
                    || matches!(key.as_str(), "location" | "retry-after")
                {
                    return Err(TransportError::InvalidHttp(
                        "forbidden trailer field".to_owned(),
                    ));
                }
            }
            return Err(TransportError::InvalidHttp(
                "chunked trailers exceeded limit".to_owned(),
            ));
        }
        if out.len().saturating_add(chunk_size) > max_body_bytes {
            return Err(TransportError::InvalidHttp(
                "chunked body exceeds limit".to_owned(),
            ));
        }
        let chunk = read_exact_with_deadline(reader, chunk_size, deadline)?;
        out.extend_from_slice(&chunk);
        read_bounded_line(reader, 2.min(remaining), deadline)?;
        remaining -= 2;
    }
}

fn read_until_eof_bounded<R: Read>(
    reader: &mut R,
    max_body_bytes: usize,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if let Some(dl) = deadline {
            let _ = remaining_io(dl, "http response read deadline exceeded")?;
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_body_bytes {
            return Err(TransportError::InvalidHttp(
                "unbounded response body exceeds limit".to_owned(),
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ssrf_guard_blocks_all_non_public_ipv4_and_ipv6_ranges() {
        let blocked_v4 = [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(240, 0, 0, 1),
        ];
        for ip in blocked_v4 {
            assert!(!is_public_ip(IpAddr::V4(ip)), "must block {ip}");
        }
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

        let blocked_v6 = [
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2002, 0x0808, 0x0808, 0, 0, 0, 0, 1),
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped(),
        ];
        for ip in blocked_v6 {
            assert!(!is_public_ip(IpAddr::V6(ip)), "must block {ip}");
        }
        assert!(is_public_ip(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111
        ))));
    }

    #[test]
    fn egress_allowlist_and_https_guard_reject_unsafe_targets() {
        assert!(validate_egress_url("https://api.m-team.cc/api/torrent/search").is_ok());
        assert!(validate_egress_url("https://milkie.cc/api/v1/torrents?query=test").is_ok());
        // Non-HTTPS
        assert!(validate_egress_url("http://api.m-team.cc/api/torrent/search").is_err());
        // Non-443 port
        assert!(validate_egress_url("https://api.m-team.cc:8443/api/torrent/search").is_err());
        // Userinfo
        assert!(validate_egress_url("https://user:pass@api.m-team.cc/api/torrent/search").is_err());
        // Unallowlisted host
        assert!(validate_egress_url("https://evil.example.org/steal").is_err());
        // Alternate / web-only domains absent from static manifest egress_allowlist are rejected.
        assert!(validate_egress_url("https://api.m-team.io/api/torrent/search").is_err());
        assert!(validate_egress_url("https://kp.m-team.cc/detail/1").is_err());
        // Per-site static egress check rejects cross-site redirection and unapproved domains.
        assert_eq!(
            validate_site_egress_host("mteam", "api.m-team.cc").unwrap(),
            "api.m-team.cc"
        );
        assert!(validate_site_egress_host("mteam", "zhuque.in").is_err());
        assert!(validate_site_egress_host("mteam", "api.m-team.io").is_err());
        assert!(validate_site_egress_host("mteam", "attacker.example.com").is_err());
        // Private / darknet suffixes
        assert!(validate_egress_url("https://tracker.local/api").is_err());
        assert!(validate_egress_url("https://tracker.onion/api").is_err());
        // IP literal
        assert!(validate_egress_url("https://1.1.1.1/api").is_err());

        // Direct RustlsHttpsTransport rejects unallowlisted host before any network I/O.
        let transport = RustlsHttpsTransport;
        let res = transport.request(
            "GET",
            "evil.example.org",
            "/test",
            &HttpHeaders::new(),
            None,
            Duration::from_secs(2),
            1024,
        );
        assert!(matches!(res, Err(TransportError::HostNotAllowed(_))));

        // Zero timeout fails immediately with TimedOut (never inflates to 1s).
        let zero_res = transport.request(
            "GET",
            "api.m-team.cc",
            "/api/torrent/search",
            &HttpHeaders::new(),
            None,
            Duration::ZERO,
            1024,
        );
        assert!(matches!(
            zero_res,
            Err(TransportError::Io(ref err)) if err.kind() == io::ErrorKind::TimedOut
        ));
    }

    #[test]
    fn rejects_unsafe_request_fields_before_any_io() {
        for target in [
            "//other.invalid/path",
            "/path\r\n",
            "/a\\b",
            "/path#fragment",
            "/a b",
        ] {
            assert!(validate_request("GET", target, &HttpHeaders::new()).is_err());
        }
        for (name, value) in [
            ("Bad:Name", "ok"),
            ("Proxy-Authorization", "ok"),
            ("Transfer-Encoding", "chunked"),
            ("X-Test", "abc\r\n"),
            ("X-Test", "abc\0"),
            ("X(Invalid)", "ok"),
        ] {
            let headers = HttpHeaders::from([(name.to_owned(), Zeroizing::new(value.to_owned()))]);
            assert!(validate_request("GET", "/search", &headers).is_err());
        }
        let mut headers = HttpHeaders::new();
        for name in ["X-Test", "x-Test"] {
            headers.insert(name.to_owned(), Zeroizing::new("ok".to_owned()));
        }
        assert!(validate_request("GET", "/search", &headers).is_err());
        assert!(validate_site_egress_host("mteam", "api.m-team.cc\r").is_err());
        for url in [
            "https://@api.m-team.cc/",
            "https://api.m-team.cc\r\n",
            "https:\\\\api.m-team.cc/",
        ] {
            assert!(validate_egress_url(url).is_err());
        }
    }

    #[test]
    fn rejects_malformed_or_ambiguous_framing_even_on_fragmented_reads() {
        for raw in [
            "HTTP/1.1 200 OK\n\n",
            "HTTP/1.a 200 OK\r\n\r\n",
            "HTTP/1.1 +200 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\nx",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
            "HTTP/1.1 200 OK\r\n Content-Length: 1\r\n\r\nx",
            "HTTP/1.1 200 OK\r\nLocation: /one\r\nlocation: /two\r\n\r\n",
            "HTTP/1.1 429 Busy\r\nRetry-After: 5\r\nRetry-After: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX-A: x\ry\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX-A: x\r\n\r",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n+1\r\nx\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n1\r\nx\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n0\r\nContent-Length: 1\r\n\r\n",
        ] {
            let mut source = BufReader::with_capacity(1, raw.as_bytes());
            assert!(parse_http_response(&mut source, 1024).is_err(), "{raw:?}");
        }
        let valid = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;ok\r\nx\r\n0\r\nX-End: true\r\n\r\n";
        let mut source = BufReader::with_capacity(1, valid.as_bytes());
        assert_eq!(parse_http_response(&mut source, 1).unwrap().body, b"x");
    }

    #[test]
    fn caller_cannot_raise_body_cap_or_leave_chunk_metadata_unbounded() {
        let giant = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", usize::MAX);
        assert!(matches!(
            parse_http_response(&mut giant.as_bytes(), usize::MAX),
            Err(TransportError::InvalidHttp(_))
        ));
        let chunk = format!("1;extension={}\r\nx\r\n", "y".repeat(2048));
        let wire = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{}0\r\n\r\n",
            chunk.repeat(80)
        );
        assert!(parse_http_response(&mut wire.as_bytes(), 1024).is_err());
        for wire in [
            "HTTP/1.0 200 OK\r\n\r\nlong",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlong",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nlong\r\n0\r\n\r\n",
        ] {
            assert!(parse_http_response(&mut wire.as_bytes(), 3).is_err());
            assert_eq!(
                parse_http_response(&mut wire.as_bytes(), 4).unwrap().body,
                b"long"
            );
        }
    }

    #[test]
    fn http_parser_handles_chunked_and_blocks_smuggling() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n5\r\n{\"a\":\r\n2\r\n1}\r\n0\r\n\r\n";
        let resp = parse_http_response(&mut Cursor::new(raw), 1024).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, br#"{"a":1}"#);

        let smuggled =
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(matches!(
            parse_http_response(&mut Cursor::new(smuggled), 1024),
            Err(TransportError::InvalidHttp(_))
        ));

        // Compound Transfer-Encoding (gzip, chunked) must be rejected.
        let compound_te = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n";
        assert!(matches!(
            parse_http_response(&mut Cursor::new(compound_te), 1024),
            Err(TransportError::InvalidHttp(_))
        ));

        // Duplicate Transfer-Encoding header must be rejected.
        let dup_te = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(matches!(
            parse_http_response(&mut Cursor::new(dup_te), 1024),
            Err(TransportError::InvalidHttp(_))
        ));

        // More than MAX_HTTP_HEADERS without terminating blank line must fail (never truncate into body).
        let mut many_headers = String::from("HTTP/1.1 200 OK\r\n");
        for i in 0..=MAX_HTTP_HEADERS {
            let _ = write!(many_headers, "X-H-{i}: v{i}\r\n");
        }
        many_headers.push_str("\r\nbody");
        assert!(matches!(
            parse_http_response(&mut Cursor::new(many_headers.as_bytes()), 1024),
            Err(TransportError::InvalidHttp(_))
        ));

        // Expired deadline must abort response parsing with TimedOut.
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let err = parse_http_response_with_deadline(&mut Cursor::new(raw), 1024, Some(expired))
            .unwrap_err();
        assert!(matches!(
            err,
            TransportError::Io(ref io_err) if io_err.kind() == io::ErrorKind::TimedOut
        ));
    }

    struct DuplexMock {
        read_buf: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl Read for DuplexMock {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.read_buf.read(buf)
        }
    }

    impl Write for DuplexMock {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn connect_proxy_auth_matches_landrive_host_contract_on_all_platforms() {
        let token = "demo-proxy-token-42";
        let expected_b64 =
            base64::engine::general_purpose::STANDARD.encode(format!("landrive:{token}"));
        let host_auth_header = format!("Basic {expected_b64}");

        // 1. Linux Unix socket & Windows Named Pipe: LANDRIVE_PLUGIN_EGRESS_PROXY_AUTH is already
        //    "Basic <base64(landrive:<token>)>" and MUST NOT be double-encoded.
        let resolved_linux_win = build_proxy_authorization_header(Some(&host_auth_header), None)
            .unwrap()
            .unwrap();
        assert_eq!(resolved_linux_win.as_str(), host_auth_header);

        let mut stream = DuplexMock {
            read_buf: Cursor::new(b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec()),
            written: Vec::new(),
        };
        perform_connect_handshake(
            &mut stream,
            "api.m-team.cc",
            Some(resolved_linux_win.as_str()),
            Some(Instant::now() + Duration::from_secs(5)),
        )
        .unwrap();
        let sent = String::from_utf8(stream.written).unwrap();
        assert!(
            sent.contains(&format!("Proxy-Authorization: {host_auth_header}\r\n")),
            "expected verbatim Basic header, got: {sent}"
        );

        // 2. macOS / Loopback TCP: LANDRIVE_PLUGIN_EGRESS_PROXY embeds credentials in URL.
        let macos_url = Url::parse(&format!("http://landrive:{token}@127.0.0.1:41234")).unwrap();
        let resolved_macos = build_proxy_authorization_header(None, Some(&macos_url))
            .unwrap()
            .unwrap();
        assert_eq!(resolved_macos.as_str(), host_auth_header);

        // Percent-encoded characters in proxy URL password are decoded before base64 encoding.
        let encoded_url = Url::parse("http://landrive:abc%2Bdef%3D@127.0.0.1:41234").unwrap();
        let resolved_encoded = build_proxy_authorization_header(None, Some(&encoded_url))
            .unwrap()
            .unwrap();
        let expected_encoded = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("landrive:abc+def=")
        );
        assert_eq!(resolved_encoded.as_str(), expected_encoded);

        // 3. Control-character injection in proxy auth is rejected fail-closed.
        assert!(build_proxy_authorization_header(Some("Basic abc\r\nX-Evil: 1"), None).is_err());

        // 4. Multi-byte UTF-8 token whose byte index 6 falls mid-codepoint does not panic.
        let utf8_token = "ab\u{4e2d}\u{4e2d}";
        let resolved_utf8 = build_proxy_authorization_header(Some(utf8_token), None)
            .unwrap()
            .unwrap();
        let expected_utf8 = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("landrive:{utf8_token}"))
        );
        assert_eq!(resolved_utf8.as_str(), expected_utf8);
    }

    #[test]
    fn filter_verified_public_peers_fails_closed_if_any_peer_is_private() {
        let mixed = [
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
        ];
        assert!(matches!(
            filter_verified_public_peers("api.m-team.cc", &mixed),
            Err(TransportError::SsrfBlocked(_))
        ));
        let clean = [SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443))];
        assert_eq!(
            filter_verified_public_peers("api.m-team.cc", &clean)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn timeout_stream_roundtrips_and_enforces_deadline() {
        let backing = Cursor::new(vec![0u8; 16]);
        let mut live =
            TimeoutStream::new(backing, Instant::now() + Duration::from_secs(5)).unwrap();
        assert_eq!(live.write(b"ping").unwrap(), 4);
        live.flush().unwrap();

        let mut expired =
            TimeoutStream::new(Cursor::new(b"data".to_vec()), Instant::now()).unwrap();
        let mut buf = [0u8; 4];
        let err = expired.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
