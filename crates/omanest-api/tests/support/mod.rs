use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use time::OffsetDateTime;

pub fn invite() -> String {
    "i".repeat(43)
}
fn device() -> String {
    "d".repeat(43)
}
fn token() -> String {
    "t".repeat(43)
}

pub struct Certificate {
    pub der: Vec<u8>,
    key: Vec<u8>,
    config: Arc<ServerConfig>,
}

impl Certificate {
    pub fn valid() -> Self {
        Self::with_validity("127.0.0.1", -1, 1)
    }

    pub fn with_validity(san: &str, start_hours: i64, end_hours: i64) -> Self {
        let mut params = CertificateParams::new(vec![san.to_owned()]).unwrap();
        let now = OffsetDateTime::now_utc();
        params.not_before = now + time::Duration::hours(start_hours);
        params.not_after = now + time::Duration::hours(end_hours);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        Self::from_parts(cert.der().to_vec(), key.serialize_der())
    }

    fn from_parts(der: Vec<u8>, key: Vec<u8>) -> Self {
        let config = server_config(&der, &key, rustls::DEFAULT_VERSIONS, false);
        Self { der, key, config }
    }

    pub fn root_signed() -> (Vec<u8>, Self) {
        let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let now = OffsetDateTime::now_utc();
        root_params.not_before = now - time::Duration::hours(1);
        root_params.not_after = now + time::Duration::hours(1);
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_key = KeyPair::generate().unwrap();
        let root = root_params.self_signed(&root_key).unwrap();
        let issuer = Issuer::new(root_params, root_key);
        let mut params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        params.not_before = now - time::Duration::hours(1);
        params.not_after = now + time::Duration::hours(1);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        (
            root.der().to_vec(),
            Self::from_parts(cert.der().to_vec(), key.serialize_der()),
        )
    }

    pub fn protocol(
        &mut self,
        version: &'static SupportedProtocolVersion,
        wrong_signing_key: bool,
    ) {
        self.config = server_config(&self.der, &self.key, &[version], wrong_signing_key);
    }

    pub fn pin(&self) -> [u8; 32] {
        Sha256::digest(&self.der).into()
    }
}

fn server_config(
    der: &[u8],
    key: &[u8],
    versions: &[&'static SupportedProtocolVersion],
    wrong_signing_key: bool,
) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth();
    let certs = vec![CertificateDer::from(der.to_vec())];
    if wrong_signing_key {
        // A real handshake signed by a different synthetic key must be rejected.
        // Verification is never mocked or replaced in the client under test.
        let other = PrivatePkcs8KeyDer::from(KeyPair::generate().unwrap().serialize_der()).into();
        let signer = provider.key_provider.load_private_key(other).unwrap();
        let certified = rustls::sign::CertifiedKey::new(certs, signer);
        Arc::new(builder.with_cert_resolver(Arc::new(FixedCertificate(Arc::new(certified)))))
    } else {
        Arc::new(
            builder
                .with_single_cert(certs, PrivatePkcs8KeyDer::from(key.to_vec()).into())
                .unwrap(),
        )
    }
}

#[derive(Debug)]
struct FixedCertificate(Arc<rustls::sign::CertifiedKey>);
impl rustls::server::ResolvesServerCert for FixedCertificate {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[derive(Clone)]
pub enum Reply {
    Normal,
    Redirect(u16, String),
    Fixed(u16, String),
    Disconnect,
}

pub struct Observation {
    pub http_bytes: usize,
}

// One absolute connection deadline also bounds repeated rustls reads/writes.
// Per-call socket timeouts alone would allow an indefinitely slow TLS peer.
struct DeadlineSocket {
    socket: TcpStream,
    deadline: Instant,
}

impl DeadlineSocket {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "fixture connection deadline"))
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(buffer)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

pub struct Fixture {
    pub port: u16,
    config: Arc<Mutex<Arc<ServerConfig>>>,
    reply: Arc<Mutex<Reply>>,
    redeemed: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    observations: mpsc::Receiver<Observation>,
    worker: Option<JoinHandle<()>>,
}

impl Fixture {
    pub fn new(cert: &Certificate) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = Arc::new(Mutex::new(cert.config.clone()));
        let reply = Arc::new(Mutex::new(Reply::Normal));
        let reply2 = reply.clone();
        let redeemed = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, observations) = mpsc::channel();
        let (config2, redeemed2, connections2, stop2) = (
            config.clone(),
            redeemed.clone(),
            connections.clone(),
            stop.clone(),
        );
        let worker = thread::spawn(move || {
            // A broken test cannot leave an accept loop or a slow reader behind.
            let deadline = Instant::now() + Duration::from_secs(30);
            while !stop2.load(Ordering::SeqCst) && Instant::now() < deadline {
                let (socket, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(_) => break,
                };
                connections2.fetch_add(1, Ordering::SeqCst);
                socket.set_nonblocking(false).unwrap();
                let connection = ServerConnection::new(config2.lock().unwrap().clone()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(2);
                let mut stream = StreamOwned::new(connection, DeadlineSocket { socket, deadline });
                let mut bytes = Vec::new();
                while bytes.len() < 8192 && Instant::now() < deadline {
                    let mut buffer = [0; 1024];
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => bytes.extend_from_slice(&buffer[..n]),
                    }
                    if let Some((head, body)) = request_parts(&bytes) {
                        let (status, response) = match &*reply2.lock().unwrap() {
                            Reply::Normal => {
                                let (status, body) = handle(head, body, &redeemed2);
                                (status.to_owned(), body)
                            }
                            Reply::Redirect(code, location) => (
                                format!("{code} Redirect\r\nLocation: {location}"),
                                "{}".to_owned(),
                            ),
                            Reply::Fixed(code, body) => (format!("{code} Fixture"), body.clone()),
                            Reply::Disconnect => break,
                        };
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                            response.len()
                        );
                        let _ = stream.flush();
                        stream.conn.send_close_notify();
                        let _ = stream.flush();
                        break;
                    }
                }
                let _ = tx.send(Observation {
                    http_bytes: bytes.len(),
                });
            }
        });
        Self {
            port,
            config,
            reply,
            redeemed,
            connections,
            stop,
            observations,
            worker: Some(worker),
        }
    }

    pub fn next(&self) -> Observation {
        self.observations
            .recv_timeout(Duration::from_secs(4))
            .expect("bounded TLS fixture must observe a connection")
    }

    pub fn redeemed(&self) -> bool {
        self.redeemed.load(Ordering::SeqCst)
    }

    pub fn assert_connections(&self, expected: usize) {
        assert_eq!(self.connections.load(Ordering::SeqCst), expected);
    }

    pub fn assert_no_connection(&self) {
        assert!(matches!(
            self.observations.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        self.assert_connections(0);
    }

    pub fn replace_certificate(&self, cert: &Certificate) {
        *self.config.lock().unwrap() = cert.config.clone();
    }

    pub fn reply(&self, reply: Reply) {
        *self.reply.lock().unwrap() = reply;
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !thread::panicking() {
                result.expect("fixture worker must finish");
            }
        }
    }
}

fn request_parts(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let boundary = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&bytes[..boundary]).ok()?;
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let body = bytes.get(boundary + 4..boundary + 4 + length)?;
    Some((head, body))
}

fn handle(head: &str, body: &[u8], redeemed: &AtomicBool) -> (&'static str, String) {
    if head.starts_with("POST /api/enroll HTTP/1.1\r\n") {
        let valid = serde_json::from_slice::<serde_json::Value>(body)
            .is_ok_and(|value| value == serde_json::json!({"invite": invite()}));
        if valid && !redeemed.swap(true, Ordering::SeqCst) {
            return (
                "200 OK",
                serde_json::json!({"deviceId": device(), "token": token()}).to_string(),
            );
        }
    } else if head.starts_with("GET /api/policy HTTP/1.1\r\n") {
        let authorized = head.lines().any(|line| {
            line.split_once(':').is_some_and(|(name, value)| {
                name.eq_ignore_ascii_case("authorization")
                    && value.trim() == format!("Bearer {}", token())
            })
        });
        if authorized && redeemed.load(Ordering::SeqCst) {
            return ("200 OK", serde_json::json!({
                "schemaVersion": 1, "deviceId": device(), "revision": 1,
                "profiles": [{"id":"fictional-a", "revision":1, "name":"Synthetic A", "layout":"guided", "dailyMinutes":60, "paused":false, "allowedApps":["drawing"], "allowedHosts":["school.example"]}]
            }).to_string());
        }
    }
    ("401 Unauthorized", "{}".to_owned())
}
