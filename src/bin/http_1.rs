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

struct TlsClient {
    socket: TcpStream,
    closing: bool,
    clean_closure: bool,
    tls_conn: rustls::ClientConnection,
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
            io::stdout().write_all(&plain_text).unwrap();
        }

        if io_state.peer_has_closed() {
            self.closing = true;
            self.clean_closure = true;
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

        // Note: Protocol version filtering is now handled in ClientConfig builder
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
    // first, check `suites` all name known suites, and will have some effect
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

/// Build a `ClientConfig` from our arguments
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

    // Handle protocol versions - must be set before root certificates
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
        let httpreq = format!(
            "GET / HTTP/1.0\r\nHost: {}\r\nConnection: \
                               close\r\nAccept-Encoding: identity\r\n\r\n",
            args.hostname
        );
        tlsclient.write_all(httpreq.as_bytes()).unwrap();
    } else {
        let mut stdin = io::stdin();
        tlsclient.read_source_to_end(&mut stdin).unwrap();
    }

    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(32);
    tlsclient.register(poll.registry());

    loop {
        match poll.poll(&mut events, None) {
            Ok(_) => {}
            // Polling can be interrupted (e.g. by a debugger) - retry if so.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                panic!("poll failed: {e:?}")
            }
        }

        for ev in events.iter() {
            tlsclient.ready(ev);
            tlsclient.reregister(poll.registry());
        }
    }
}
