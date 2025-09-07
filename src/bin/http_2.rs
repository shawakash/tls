use std::io::{self, Read, Write};
use std::net::ToSocketAddrs;
use std::process;
use std::sync::Arc;

use clap::Parser;
use mio::net::TcpStream;
use rustls::RootCertStore;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs as provider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

const CLIENT: mio::Token = mio::Token(0);

// HTTP/2 frame types
const FRAME_TYPE_DATA: u8 = 0x0;
const FRAME_TYPE_HEADERS: u8 = 0x1;
const FRAME_TYPE_SETTINGS: u8 = 0x4;
const FRAME_TYPE_WINDOW_UPDATE: u8 = 0x8;

// HTTP/2 frame flags
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_ACK: u8 = 0x1;

// HTTP/2 settings
const SETTING_HEADER_TABLE_SIZE: u16 = 0x1;
const SETTING_ENABLE_PUSH: u16 = 0x2;
const _SETTING_MAX_CONCURRENT_STREAMS: u16 = 0x3;
const _SETTING_INITIAL_WINDOW_SIZE: u16 = 0x4;
const _SETTING_MAX_FRAME_SIZE: u16 = 0x5;
const _SETTING_MAX_HEADER_LIST_SIZE: u16 = 0x6;

struct Http2Frame {
    length: u32,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

impl Http2Frame {
    fn new(frame_type: u8, flags: u8, stream_id: u32, payload: Vec<u8>) -> Self {
        Http2Frame {
            length: payload.len() as u32,
            frame_type,
            flags,
            stream_id,
            payload,
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut frame = Vec::new();

        // Length (24 bits)
        frame.extend_from_slice(&self.length.to_be_bytes()[1..]);

        // Type (8 bits)
        frame.push(self.frame_type);

        // Flags (8 bits)
        frame.push(self.flags);

        // Stream ID (31 bits, R bit is 0)
        frame.extend_from_slice(&(self.stream_id & 0x7FFFFFFF).to_be_bytes());

        // Payload
        frame.extend_from_slice(&self.payload);

        frame
    }

    fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < 9 {
            return None;
        }

        let length = u32::from_be_bytes([0, data[0], data[1], data[2]]);
        let frame_type = data[3];
        let flags = data[4];
        let stream_id = u32::from_be_bytes([data[5], data[6], data[7], data[8]]) & 0x7FFFFFFF;

        if data.len() < 9 + length as usize {
            return None;
        }

        let payload = data[9..9 + length as usize].to_vec();

        Some(Http2Frame {
            length,
            frame_type,
            flags,
            stream_id,
            payload,
        })
    }
}

struct TlsClient {
    socket: TcpStream,
    closing: bool,
    clean_closure: bool,
    tls_conn: rustls::ClientConnection,
    http2_enabled: bool,
    http2_connection_preface_sent: bool,
    http2_settings_sent: bool,
    pending_frames: Vec<u8>,
    stream_id_counter: u32,
}

impl TlsClient {
    fn new(
        sock: TcpStream,
        server_name: ServerName<'static>,
        cfg: Arc<rustls::ClientConfig>,
    ) -> Self {
        Self {
            socket: sock,
            closing: false,
            clean_closure: false,
            tls_conn: rustls::ClientConnection::new(cfg, server_name).unwrap(),
            http2_enabled: false,
            http2_connection_preface_sent: false,
            http2_settings_sent: false,
            pending_frames: Vec::new(),
            stream_id_counter: 1,
        }
    }

    fn ready(&mut self, ev: &mio::event::Event) {
        assert_eq!(ev.token(), CLIENT);

        if ev.is_readable() {
            self.do_read();
        }

        if ev.is_writable() {
            self.do_write();
        }

        if self.is_closed() {
            println!("Connection closed");
            process::exit(if self.clean_closure { 0 } else { 1 });
        }
    }

    fn read_source_to_end(&mut self, rd: &mut dyn io::Read) -> io::Result<usize> {
        let mut buf = Vec::new();
        let len = rd.read_to_end(&mut buf)?;
        self.tls_conn.writer().write_all(&buf).unwrap();
        Ok(len)
    }

    fn send_http2_request(&mut self, hostname: &str) {
        // Check if HTTP/2 was negotiated
        if let Some(protocol) = self.tls_conn.alpn_protocol() {
            if protocol == b"h2" {
                self.http2_enabled = true;
                println!("HTTP/2 negotiated, sending HTTP/2 request");

                // Send connection preface
                self.send_connection_preface();

                // Send SETTINGS frame
                self.send_settings_frame();

                // Send HEADERS frame with request
                self.send_headers_frame(hostname);
            } else {
                println!(
                    "HTTP/1.1 negotiated, protocol: {:?}",
                    std::str::from_utf8(protocol)
                );
                self.send_http1_request(hostname);
            }
        } else {
            println!("No ALPN protocol negotiated, using HTTP/1.1");
            self.send_http1_request(hostname);
        }
    }

    fn send_connection_preface(&mut self) {
        if !self.http2_connection_preface_sent {
            let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            self.tls_conn.writer().write_all(preface).unwrap();
            self.http2_connection_preface_sent = true;
        }
    }

    fn send_settings_frame(&mut self) {
        if !self.http2_settings_sent {
            // Create a SETTINGS frame with some basic settings
            let mut settings_payload = Vec::new();

            // SETTINGS_HEADER_TABLE_SIZE = 4096
            settings_payload.extend_from_slice(&SETTING_HEADER_TABLE_SIZE.to_be_bytes());
            settings_payload.extend_from_slice(&4096u32.to_be_bytes());

            // SETTINGS_ENABLE_PUSH = 0 (disable server push)
            settings_payload.extend_from_slice(&SETTING_ENABLE_PUSH.to_be_bytes());
            settings_payload.extend_from_slice(&0u32.to_be_bytes());

            let settings_frame = Http2Frame::new(FRAME_TYPE_SETTINGS, 0, 0, settings_payload);
            let frame_bytes = settings_frame.to_bytes();
            self.tls_conn.writer().write_all(&frame_bytes).unwrap();
            self.http2_settings_sent = true;
        }
    }

    fn send_headers_frame(&mut self, hostname: &str) {
        // Create a simple HEADERS frame with pseudo-headers
        // This is a minimal implementation - real HTTP/2 would use HPACK compression
        let stream_id = self.stream_id_counter;
        self.stream_id_counter += 2; // Client streams are odd

        // For simplicity, we'll create uncompressed headers (not HPACK compressed)
        // This is just for demonstration - real HTTP/2 implementations use HPACK
        let mut headers_payload = Vec::new();

        // Add pseudo-headers (simplified, not proper HPACK encoding)
        let headers = format!(
            ":method: GET\r\n:path: /\r\n:scheme: https\r\n:authority: {}\r\nuser-agent: rust-http2-client\r\n\r\n",
            hostname
        );
        headers_payload.extend_from_slice(headers.as_bytes());

        let headers_frame = Http2Frame::new(
            FRAME_TYPE_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            stream_id,
            headers_payload,
        );

        let frame_bytes = headers_frame.to_bytes();
        self.tls_conn.writer().write_all(&frame_bytes).unwrap();

        println!("Sent HTTP/2 HEADERS frame for stream {}", stream_id);
    }

    fn send_http1_request(&mut self, hostname: &str) {
        let httpreq = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\nUser-Agent: rust-tls-client\r\n\r\n",
            hostname
        );
        self.tls_conn
            .writer()
            .write_all(httpreq.as_bytes())
            .unwrap();
        println!("Sent HTTP/1.1 request");
    }

    fn do_read(&mut self) {
        match self.tls_conn.read_tls(&mut self.socket) {
            Err(error) => {
                if error.kind() == io::ErrorKind::WouldBlock {
                    return;
                }
                println!("TLS read error: {error:?}");
                self.closing = true;
                return;
            }

            Ok(0) => {
                println!("EOF");
                self.closing = true;
                self.clean_closure = true;
                return;
            }

            Ok(_) => {}
        };

        let io_state = match self.tls_conn.process_new_packets() {
            Ok(state) => state,
            Err(err) => {
                println!("TLS error while processing packets: {err}");
                self.closing = true;
                return;
            }
        };

        if io_state.plaintext_bytes_to_read() > 0 {
            let mut plain_text = vec![0u8; io_state.plaintext_bytes_to_read()];
            self.tls_conn.reader().read_exact(&mut plain_text).unwrap();

            if self.http2_enabled {
                self.handle_http2_data(plain_text);
            } else {
                // HTTP/1.1 response - just print it
                io::stdout().write_all(&plain_text).unwrap();
            }
        }

        if io_state.peer_has_closed() {
            self.closing = true;
            self.clean_closure = true;
        }
    }

    fn handle_http2_data(&mut self, mut data: Vec<u8>) {
        self.pending_frames.append(&mut data);

        while self.pending_frames.len() >= 9 {
            let frame_length = u32::from_be_bytes([
                0,
                self.pending_frames[0],
                self.pending_frames[1],
                self.pending_frames[2],
            ]) as usize;

            if self.pending_frames.len() < 9 + frame_length {
                // Wait for complete frame
                break;
            }

            let frame_data = self
                .pending_frames
                .drain(0..9 + frame_length)
                .collect::<Vec<u8>>();

            if let Some(frame) = Http2Frame::from_bytes(&frame_data) {
                self.process_http2_frame(frame);
            }
        }
    }

    fn process_http2_frame(&mut self, frame: Http2Frame) {
        match frame.frame_type {
            FRAME_TYPE_SETTINGS => {
                println!("Received SETTINGS frame");
                if (frame.flags & FLAG_ACK) == 0 {
                    // Send SETTINGS ACK
                    let ack_frame = Http2Frame::new(FRAME_TYPE_SETTINGS, FLAG_ACK, 0, Vec::new());
                    let frame_bytes = ack_frame.to_bytes();
                    self.tls_conn.writer().write_all(&frame_bytes).unwrap();
                    println!("Sent SETTINGS ACK");
                }
            }
            FRAME_TYPE_WINDOW_UPDATE => {
                println!(
                    "Received WINDOW_UPDATE frame for stream {}",
                    frame.stream_id
                );
            }
            FRAME_TYPE_HEADERS => {
                println!("Received HEADERS frame for stream {}", frame.stream_id);
                // In a real implementation, you'd parse HPACK compressed headers
                println!(
                    "Headers (raw): {:?}",
                    String::from_utf8_lossy(&frame.payload)
                );
            }
            FRAME_TYPE_DATA => {
                println!("Received DATA frame for stream {}", frame.stream_id);
                // This is the response body
                io::stdout().write_all(&frame.payload).unwrap();

                if (frame.flags & FLAG_END_STREAM) != 0 {
                    println!("\nEnd of stream {}", frame.stream_id);
                }
            }
            _ => {
                println!(
                    "Received frame type: {}, stream: {}",
                    frame.frame_type, frame.stream_id
                );
            }
        }
    }

    fn do_write(&mut self) {
        self.tls_conn.write_tls(&mut self.socket).unwrap();
    }

    fn register(&mut self, registry: &mio::Registry) {
        let interests = self.event_set();
        registry
            .register(&mut self.socket, CLIENT, interests)
            .unwrap();
    }

    fn reregister(&mut self, registry: &mio::Registry) {
        let interests = self.event_set();
        registry
            .reregister(&mut self.socket, CLIENT, interests)
            .unwrap();
    }

    fn event_set(&self) -> mio::Interest {
        let rd = self.tls_conn.wants_read();
        let wr = self.tls_conn.wants_write();

        if rd && wr {
            mio::Interest::READABLE | mio::Interest::WRITABLE
        } else if rd {
            mio::Interest::READABLE
        } else {
            mio::Interest::WRITABLE
        }
    }

    fn is_closed(&self) -> bool {
        self.closing
    }
}

impl io::Write for TlsClient {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tls_conn.writer().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tls_conn.writer().flush()
    }
}

impl io::Read for TlsClient {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tls_conn.reader().read(buf)
    }
}

#[derive(Debug, clap::Parser)]
struct Args {
    #[clap(long, default_value = "443")]
    port: u16,

    #[clap(long)]
    http: bool,

    #[clap(long)]
    verbose: bool,

    #[clap(long)]
    protover: Vec<String>,

    #[clap(long)]
    suites: Vec<String>,

    #[clap(long)]
    key_exchange: Vec<String>,

    #[clap(long)]
    proto: Vec<String>,

    #[clap(long)]
    max_frag_size: Option<usize>,

    #[clap(long)]
    cafile: Option<String>,

    #[clap(long)]
    no_tickets: bool,

    #[clap(long)]
    no_sni: bool,

    #[clap(long)]
    insecure: bool,

    #[clap(long)]
    auth_key: Option<String>,

    #[clap(long)]
    auth_certs: Option<String>,

    hostname: String,
}

impl Args {
    fn provider(&self) -> CryptoProvider {
        let kx_groups = match self.key_exchange.as_slice() {
            [] => provider::DEFAULT_KX_GROUPS.to_vec(),
            items => items
                .iter()
                .map(|kx| find_key_exchange(kx))
                .collect::<Vec<&'static dyn SupportedKxGroup>>(),
        };

        let mut provider = CryptoProvider {
            kx_groups,
            ..provider::default_provider()
        };

        if !self.suites.is_empty() {
            provider = filter_suites(provider, &self.suites);
        }

        provider
    }
}

fn find_key_exchange(name: &str) -> &'static dyn SupportedKxGroup {
    for kx_group in provider::ALL_KX_GROUPS {
        let kx_name = format!("{:?}", kx_group.name()).to_lowercase();

        if kx_name == name.to_string().to_lowercase() {
            return *kx_group;
        }
    }

    panic!("cannot find key exchange with name '{name}'");
}

fn filter_suites(mut provider: CryptoProvider, suites: &[String]) -> CryptoProvider {
    let known_suites = provider
        .cipher_suites
        .iter()
        .map(|cs| cs.suite())
        .map(|cs| format!("{:?}", cs).to_lowercase())
        .collect::<Vec<String>>();

    for s in suites {
        if !known_suites.contains(&s.to_lowercase()) {
            panic!(
                "unsupported ciphersuite '{s}'; should be one of {known_suites}",
                known_suites = known_suites.join(", ")
            );
        }
    }

    provider.cipher_suites.retain(|cs| {
        let name = format!("{:?}", cs.suite()).to_lowercase();
        suites.iter().any(|s| s.to_lowercase() == name)
    });

    provider
}

fn lookup_versions(versions: &[String]) -> Vec<&'static rustls::SupportedProtocolVersion> {
    let mut out = Vec::new();

    for vname in versions {
        let version = match vname.as_ref() {
            "1.2" => &rustls::version::TLS12,
            "1.3" => &rustls::version::TLS13,
            _ => panic!("cannot look up version '{vname}', valid are '1.2' and '1.3'"),
        };
        if !out.contains(&version) {
            out.push(version);
        }
    }

    out
}

fn load_certs(filename: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(filename)
        .expect("cannot open certificate file")
        .map(|result| result.unwrap())
        .collect()
}

fn load_private_key(filename: &str) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_file(filename).expect("cannot read private key file")
}

mod danger {
    use rustls::DigitallySignedStruct;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified};
    use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

    #[derive(Debug)]
    pub struct NoCertificateVerification(CryptoProvider);

    impl NoCertificateVerification {
        pub fn new(provider: CryptoProvider) -> Self {
            Self(provider)
        }
    }

    impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
}

fn make_config(args: &Args) -> Arc<rustls::ClientConfig> {
    let mut root_store = RootCertStore::empty();

    if let Some(cafile) = args.cafile.as_ref() {
        root_store.add_parsable_certificates(
            CertificateDer::pem_file_iter(cafile)
                .expect("Cannot open CA file")
                .map(|result| result.unwrap()),
        );
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let provider = args.provider();
    let config_builder = rustls::ClientConfig::builder_with_provider(provider.into());

    let versions = lookup_versions(&args.protover);
    let config_builder = if !versions.is_empty() {
        config_builder.with_protocol_versions(&versions).unwrap()
    } else {
        config_builder
            .with_safe_default_protocol_versions()
            .unwrap()
    };

    let config_builder = config_builder.with_root_certificates(root_store);

    let mut config = match (&args.auth_key, &args.auth_certs) {
        (Some(key_file), Some(certs_file)) => {
            let certs = load_certs(certs_file);
            let key = load_private_key(key_file);
            config_builder
                .with_client_auth_cert(certs, key)
                .expect("invalid client auth certs/key")
        }
        (None, None) => config_builder.with_no_client_auth(),
        (_, _) => {
            panic!("must provide --auth-certs and --auth-key together");
        }
    };

    config.key_log = Arc::new(rustls::KeyLogFile::new());

    if args.no_tickets {
        config.resumption = config
            .resumption
            .tls12_resumption(rustls::client::Tls12Resumption::SessionIdOnly);
    }

    if args.no_sni {
        config.enable_sni = false;
    }

    config.alpn_protocols = args
        .proto
        .iter()
        .map(|proto| proto.as_bytes().to_vec())
        .collect();
    config.max_fragment_size = args.max_frag_size;

    if args.insecure {
        config.dangerous().set_certificate_verifier(Arc::new(
            danger::NoCertificateVerification::new(provider::default_provider()),
        ));
    }

    Arc::new(config)
}

fn main() {
    let args = Args::parse();

    if args.verbose {
        env_logger::Builder::new().parse_filters("trace").init();
    }

    let config = make_config(&args);

    let sock_addr = (args.hostname.as_str(), args.port)
        .to_socket_addrs()
        .unwrap()
        .next()
        .unwrap();
    let sock = TcpStream::connect(sock_addr).unwrap();
    let server_name = ServerName::try_from(args.hostname.as_str())
        .expect("invalid DNS name")
        .to_owned();
    let mut tlsclient = TlsClient::new(sock, server_name, config);

    if args.http {
        // Wait for TLS handshake to complete before sending HTTP request
        // We'll send the HTTP request after the first successful read/write cycle
    } else {
        let mut stdin = io::stdin();
        tlsclient.read_source_to_end(&mut stdin).unwrap();
    }

    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(32);
    tlsclient.register(poll.registry());

    let mut http_request_sent = false;

    loop {
        match poll.poll(&mut events, None) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                panic!("poll failed: {e:?}")
            }
        }

        for ev in events.iter() {
            tlsclient.ready(ev);

            // Send HTTP request after TLS handshake completes
            if args.http && !http_request_sent && tlsclient.tls_conn.is_handshaking() == false {
                tlsclient.send_http2_request(&args.hostname);
                http_request_sent = true;
            }

            tlsclient.reregister(poll.registry());
        }
    }
}
