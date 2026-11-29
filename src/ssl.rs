//! TLS fingerprinting and certificate reporting (port of nikto_ssl.plugin).
//!
//! Nikto gets the cipher/certificate fields from Net::SSLeay and prints them in
//! its "SSL Info" block; the `ssl` plugin proper only turns a wildcard
//! certificate (999992) and a hostname mismatch (999993) into findings. This
//! module performs the handshake with rustls and reports the same fields plus
//! the certificate details rustls makes available (protocol, validity, key).
//!
//! IDs used here:
//!   000137 - SSL/TLS information row. Nikto's SQL reporters use this ID for
//!            `report_ssl_info` (nikto_report_sqlg.plugin::sqlg_ssl_info), the
//!            same data Nikto prints in the "SSL Info" block.
//!   999992 - wildcard certificate, exact wording from nikto_ssl.plugin.
//!   999993 - hostname does not match certificate names, exact wording.
//!   999956 - certificate outside its validity window (expired / not yet
//!            valid). Upstream Nikto has no expiry test, so this ID is
//!            allocated alongside the plugin's 9999xx range for this port.
//!   999957 - certificate expires within 30 days (same note as 999956).
//!   999950 - TLS 1.0 accepted by the raw legacy probe (POODLE when the
//!            negotiated suite is CBC).
//!   999951 - TLS 1.1 accepted by the raw legacy probe.
//!   999952 - SSLv3 accepted by the raw legacy probe.
//!
//! ID allocation: 999950-999952 are free. Every `9999xx` literal in this
//! port's `src/` and in the bundled Nikto tree was checked; Nikto's
//! `program/databases/db_tests` only uses 999900, and
//! `program/plugins/*.plugin` uses 999900-999903, 999945-999949,
//! 999958-999959, 999961-999962, 999965-999967, 999971-999973, 999977,
//! 999979 and 999983-999997 plus 999999. The three IDs are consecutive so
//! the legacy-protocol family is obvious, and they sit below this module's
//! certificate IDs (999956/999957/999992/999993).
//!
//! Legacy probing rationale: rustls refuses anything below TLS 1.2, so a
//! TLS 1.0-only endpoint fails the handshake and would look like a dead
//! socket. `probe_legacy` speaks the record layer by hand and sends at most
//! three ClientHellos (TLS 1.0, TLS 1.1, SSLv3) after the rustls connection.

use crate::model::Item;
use crate::scan::Target;
use rand::RngCore;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{DigitallySignedStruct, SignatureScheme};
use tokio_rustls::TlsConnector;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::oid_registry::OID_X509_COMMON_NAME;
use x509_parser::public_key::PublicKey;
use x509_parser::x509::{AttributeTypeAndValue, SubjectPublicKeyInfo, X509Name};

const SSL_INFO_ID: &str = "000137";
const WILDCARD_ID: &str = "999992";
const HOSTNAME_MISMATCH_ID: &str = "999993";
const CERT_INVALID_ID: &str = "999956";
const CERT_EXPIRING_ID: &str = "999957";
const TLS10_ID: &str = "999950";
const TLS11_ID: &str = "999951";
const SSLV3_ID: &str = "999952";
const EXPIRY_WARNING_DAYS: i64 = 30;
/// Net::SSLeay / Nikto keep certificate text to a sane length; mirror the
/// plugin's nikto_ssl_safe_str() limit so hostile certificates cannot bloat
/// the report.
const MAX_CERT_TEXT: usize = 256;

/// A scanner accepts every certificate: the point is to inspect it, not to
/// trust it. This mirrors `danger_accept_invalid_certs` in the HTTP client.
#[derive(Debug)]
struct AcceptAnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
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
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Certificate fields extracted from the leaf certificate. All strings are
/// already sanitized for report output.
#[derive(Debug)]
struct CertificateInfo {
    subject: String,
    issuer: String,
    common_names: Vec<String>,
    san_names: Vec<String>,
    not_before: i64,
    not_after: i64,
    signature_algorithm: String,
    key: String,
    self_signed: bool,
}

#[derive(Debug)]
struct Observation {
    protocol: String,
    cipher: String,
    certificate: Option<Vec<u8>>,
}

/// Probe the target's TLS endpoint and return the certificate / protocol
/// findings Nikto reports in its server-info block, plus any legacy protocol
/// the endpoint still accepts.
///
/// A non-TLS listener produces no findings: rustls fails the handshake and the
/// raw legacy probe stops after the first non-TLS record. A TLS 1.0-only
/// listener also produces no certificate row (rustls cannot negotiate it) but
/// still reports the accepted protocol.
pub async fn scan(target: &Target, timeout: Duration) -> Vec<Item> {
    let mut items = match observe(target, timeout).await {
        Some(observation) => {
            let certificate = observation
                .certificate
                .as_deref()
                .and_then(parse_certificate);
            certificate_items(
                target,
                &observation.protocol,
                &observation.cipher,
                certificate,
                unix_now(),
            )
        }
        None => Vec::new(),
    };
    // rustls cannot offer TLS 1.0/1.1/SSLv3, so ask with raw ClientHellos
    // after the normal handshake has had its say.
    items.extend(probe_legacy(target, timeout).await);
    dedupe_and_sort(items)
}

/// Connect, complete the handshake and copy out the negotiated parameters and
/// the leaf certificate. The whole operation is bounded by `timeout`.
async fn observe(target: &Target, timeout: Duration) -> Option<Observation> {
    let server_name = server_name_for(target)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    // Both the ring and aws-lc-rs providers are compiled in (reqwest pulls in
    // ring, tokio-rustls pulls in aws-lc-rs), so an explicit provider is
    // required; ClientConfig::builder() would be ambiguous.
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let connect = async {
        let addr = if target.ip.is_empty() {
            target.host.as_str()
        } else {
            target.ip.as_str()
        };
        let tcp = TcpStream::connect((addr, target.port)).await.ok()?;
        let tls = connector.connect(server_name, tcp).await.ok()?;

        let (_, connection) = tls.get_ref();
        let protocol = connection
            .protocol_version()
            .map(protocol_name)
            .unwrap_or_else(|| "unknown".to_string());
        // rustls reports IANA-style names (TLS13_AES_256_GCM_SHA384), while
        // Net::SSLeay shows OpenSSL names. The IANA name is unambiguous and is
        // what the rest of the rustls stack uses.
        let cipher = connection
            .negotiated_cipher_suite()
            .map(|suite| format!("{:?}", suite.suite()))
            .unwrap_or_else(|| "unknown".to_string());
        let certificate = connection
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| cert.to_vec());

        Some(Observation {
            protocol,
            cipher,
            certificate,
        })
    };

    tokio::time::timeout(timeout, connect).await.ok().flatten()
}

/// SNI uses the requested hostname, except when it is a literal IP address:
/// rustls renders an address as `ServerName::IpAddress` and never puts it on
/// the wire, as required by RFC 6066.
fn server_name_for(target: &Target) -> Option<ServerName<'static>> {
    let host = target.host.trim().trim_end_matches('.');
    ServerName::try_from(host.to_string())
        .ok()
        .or_else(|| ServerName::try_from(target.ip.clone()).ok())
}

fn protocol_name(version: rustls::ProtocolVersion) -> String {
    match version {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
        rustls::ProtocolVersion::TLSv1_1 => "TLSv1.1",
        rustls::ProtocolVersion::TLSv1_0 => "TLSv1.0",
        rustls::ProtocolVersion::SSLv3 => "SSLv3",
        rustls::ProtocolVersion::SSLv2 => "SSLv2",
        rustls::ProtocolVersion::DTLSv1_0 => "DTLSv1.0",
        rustls::ProtocolVersion::DTLSv1_2 => "DTLSv1.2",
        rustls::ProtocolVersion::DTLSv1_3 => "DTLSv1.3",
        _ => return format!("{version:?}"),
    }
    .to_string()
}

// ---------------------------------------------------------------------------
// Legacy protocol probing
// ---------------------------------------------------------------------------

/// Largest TLS record buffered from the peer. A ServerHello is far smaller;
/// the cap keeps a hostile endpoint from forcing a large allocation.
const MAX_TLS_RECORD: usize = 18_432;
/// Largest handshake message accumulated across records.
const MAX_HANDSHAKE: usize = 64 * 1024;

/// Cipher suites offered for TLS 1.0 and TLS 1.1. The first three are the CBC
/// suites the POODLE check cares about; the ECDHE/DHE entries keep the probe
/// working on servers that have disabled static RSA key exchange but still
/// allow the legacy protocol.
const LEGACY_CIPHER_SUITES: &[u16] = &[
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
    0x000a, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
    0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
    0x0033, // TLS_DHE_RSA_WITH_AES_128_CBC_SHA
    0x0039, // TLS_DHE_RSA_WITH_AES_256_CBC_SHA
    0x0005, // TLS_RSA_WITH_RC4_128_SHA
    0x0004, // TLS_RSA_WITH_RC4_128_MD5
];

/// SSLv3 has no extension block, so SNI cannot be sent and the list stays
/// within suites SSLv3 implementations recognise. AES suites are included
/// because OpenSSL accepts them in an SSLv3 handshake.
const SSLV3_CIPHER_SUITES: &[u16] = &[
    0x000a, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
    0x0009, // TLS_RSA_WITH_DES_CBC_SHA
    0x0005, // TLS_RSA_WITH_RC4_128_SHA
    0x0004, // TLS_RSA_WITH_RC4_128_MD5
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
];

/// The parts of a ServerHello this probe needs.
#[derive(Debug, PartialEq, Eq)]
struct ServerHello {
    /// The legacy version field of the ServerHello.
    version: u16,
    cipher_suite: u16,
    /// RFC 8446 `supported_versions` selection, when present.
    supported_version: Option<u16>,
}

impl ServerHello {
    /// TLS 1.3 pins the legacy field to 0x0303 and hides the real version in
    /// `supported_versions`; prefer the extension when the server sent it.
    fn effective_version(&self) -> u16 {
        self.supported_version.unwrap_or(self.version)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ProbeOutcome {
    ServerHello(ServerHello),
    Alert {
        level: u8,
        description: u8,
    },
    /// The peer answered with something that is not a TLS record (an HTTP
    /// error page, for example).
    NotTls,
    /// Clean EOF at a record boundary.
    Closed,
    /// Partial record header or body.
    Truncated,
    Malformed,
    Timeout,
    ConnectFailed,
}

#[derive(Debug, PartialEq, Eq)]
enum Record<'a> {
    Alert { level: u8, description: u8 },
    Handshake(&'a [u8]),
    ChangeCipherSpec,
    ApplicationData,
}

#[derive(Debug, PartialEq, Eq)]
enum RecordError {
    Truncated,
    Malformed,
    NotTls,
}

enum HandshakeParse {
    Complete(ServerHello),
    Incomplete,
}

/// Probe TLS 1.0, TLS 1.1 and SSLv3 with hand-written ClientHellos.
///
/// At most three TCP connections are made, one per version. The probe stops
/// at the first TCP failure, the first timeout, or the first non-TLS answer,
/// so a plain HTTP listener costs a single connect and an unreachable host
/// costs one failed connect.
pub async fn probe_legacy(target: &Target, timeout: Duration) -> Vec<Item> {
    let sni = sni_host(target);
    let mut negotiated: Vec<(u16, u16)> = Vec::new();

    for version in [0x0301u16, 0x0302, 0x0300] {
        match probe_version(target, version, sni, timeout).await {
            ProbeOutcome::ServerHello(hello) => {
                let selected = hello.effective_version();
                // Report the version the server picked, not the one we asked
                // for; 1.2 and 1.3 are not findings.
                if matches!(selected, 0x0300..=0x0302)
                    && !negotiated.iter().any(|(seen, _)| *seen == selected)
                {
                    negotiated.push((selected, hello.cipher_suite));
                }
            }
            ProbeOutcome::ConnectFailed | ProbeOutcome::NotTls | ProbeOutcome::Timeout => break,
            ProbeOutcome::Alert { .. }
            | ProbeOutcome::Closed
            | ProbeOutcome::Truncated
            | ProbeOutcome::Malformed => {}
        }
    }

    let items = negotiated
        .into_iter()
        .filter_map(|(version, cipher)| legacy_protocol_item(version, cipher))
        .collect();
    dedupe_and_sort(items)
}

/// Send one ClientHello and interpret the reply. The connect, write and read
/// all share a single `timeout` so a black-holed port cannot stall the scan.
async fn probe_version(
    target: &Target,
    version: u16,
    sni: Option<&str>,
    timeout: Duration,
) -> ProbeOutcome {
    let addr = if target.ip.is_empty() {
        target.host.as_str()
    } else {
        target.ip.as_str()
    };
    let hello = client_hello(version, sni);

    let attempt = async {
        let mut stream = match TcpStream::connect((addr, target.port)).await {
            Ok(stream) => stream,
            Err(_) => return ProbeOutcome::ConnectFailed,
        };
        let _ = stream.set_nodelay(true);
        if stream.write_all(&hello).await.is_err() || stream.flush().await.is_err() {
            return ProbeOutcome::Closed;
        }
        read_server_hello(&mut stream).await
    };

    tokio::time::timeout(timeout, attempt)
        .await
        .unwrap_or(ProbeOutcome::Timeout)
}

/// SNI is only legal for a DNS name; IP literals (including bracketed IPv6)
/// must be sent without it, exactly as RFC 6066 requires.
fn sni_host(target: &Target) -> Option<&str> {
    let host = target.host.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > 253 || host.bytes().any(|b| b == 0) {
        return None;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    if bare.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(host)
}

fn client_hello(version: u16, sni: Option<&str>) -> Vec<u8> {
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    build_client_hello(version, sni, &random)
}

/// Build a complete ClientHello record for `version`. The record layer uses
/// the same version as the handshake, which is what a native client of that
/// era would send.
fn build_client_hello(version: u16, sni: Option<&str>, random: &[u8; 32]) -> Vec<u8> {
    let suites = if version == 0x0300 {
        SSLV3_CIPHER_SUITES
    } else {
        LEGACY_CIPHER_SUITES
    };

    let mut body = Vec::with_capacity(160);
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(random);
    body.push(0); // empty session id
    body.extend_from_slice(&u16::try_from(suites.len() * 2).unwrap_or(0).to_be_bytes());
    for suite in suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // one compression method: null

    // SSLv3 predates the extension block; appending one would confuse old
    // servers, and SNI is unavailable for that probe as a result.
    if version > 0x0300 {
        let extensions = build_extensions(sni);
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap_or(0).to_be_bytes());
        body.extend_from_slice(&extensions);
    }

    let mut handshake = Vec::with_capacity(body.len() + 4);
    handshake.push(0x01);
    handshake.extend_from_slice(&u24(body.len()));
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(handshake.len() + 5);
    record.push(0x16);
    record.extend_from_slice(&version.to_be_bytes());
    record.extend_from_slice(&u16::try_from(handshake.len()).unwrap_or(0).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn build_extensions(sni: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();

    if let Some(host) = sni {
        let name_len = u16::try_from(host.len()).unwrap_or(0);
        let mut data = Vec::with_capacity(host.len() + 5);
        data.extend_from_slice(&u16::try_from(host.len() + 3).unwrap_or(0).to_be_bytes()); // server_name_list
        data.push(0); // host_name
        data.extend_from_slice(&name_len.to_be_bytes());
        data.extend_from_slice(host.as_bytes());
        push_extension(&mut out, 0x0000, &data);
    }

    // supported_groups: x25519, secp256r1, secp384r1, secp521r1.
    push_extension(
        &mut out,
        0x000a,
        &[0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19],
    );
    // ec_point_formats: uncompressed only.
    push_extension(&mut out, 0x000b, &[0x01, 0x00]);
    // signature_algorithms: RSA/ECDSA with SHA-2 and SHA-1.
    push_extension(
        &mut out,
        0x000d,
        &[
            0x00, 0x10, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x01, 0x04, 0x03, 0x05, 0x03,
            0x06, 0x03, 0x02, 0x03,
        ],
    );
    // renegotiation_info: empty, i.e. secure renegotiation support.
    push_extension(&mut out, 0xff01, &[0x00]);

    out
}

fn push_extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&u16::try_from(data.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(data);
}

fn u24(value: usize) -> [u8; 3] {
    let bytes = u32::try_from(value).unwrap_or(0).to_be_bytes();
    [bytes[1], bytes[2], bytes[3]]
}

/// Read TLS records until a complete ServerHello or an alert arrives.
async fn read_server_hello<S>(stream: &mut S) -> ProbeOutcome
where
    S: AsyncRead + Unpin,
{
    let mut handshake = Vec::new();
    let mut record = Vec::new();

    loop {
        let mut header = [0u8; 5];
        match read_full(stream, &mut header).await {
            Ok(0) => return ProbeOutcome::Closed,
            Ok(n) if n < header.len() => return ProbeOutcome::Truncated,
            Ok(_) => {}
            Err(_) => return ProbeOutcome::Closed,
        }

        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if length == 0 || length > MAX_TLS_RECORD {
            return ProbeOutcome::Malformed;
        }
        record.clear();
        record.extend_from_slice(&header);
        record.resize(header.len() + length, 0);
        match read_full(stream, &mut record[header.len()..]).await {
            Ok(n) if n == length => {}
            _ => return ProbeOutcome::Truncated,
        }

        match parse_record(&record) {
            Ok(Record::Alert { level, description }) => {
                return ProbeOutcome::Alert { level, description }
            }
            Ok(Record::Handshake(payload)) => {
                if handshake.len() + payload.len() > MAX_HANDSHAKE {
                    return ProbeOutcome::Malformed;
                }
                handshake.extend_from_slice(payload);
                match parse_handshake(&handshake) {
                    Ok(HandshakeParse::Complete(hello)) => return ProbeOutcome::ServerHello(hello),
                    Ok(HandshakeParse::Incomplete) => {}
                    Err(_) => return ProbeOutcome::Malformed,
                }
            }
            Ok(Record::ChangeCipherSpec) => {}
            Ok(Record::ApplicationData) => return ProbeOutcome::Malformed,
            Err(RecordError::NotTls) => return ProbeOutcome::NotTls,
            Err(RecordError::Truncated) => return ProbeOutcome::Truncated,
            Err(RecordError::Malformed) => return ProbeOutcome::Malformed,
        }
    }
}

/// Read until `buf` is full or the peer closes. Returns how many bytes were
/// read; the caller distinguishes clean EOF from a partial record.
async fn read_full<S>(stream: &mut S, buf: &mut [u8]) -> std::io::Result<usize>
where
    S: AsyncRead + Unpin,
{
    let mut filled = 0;
    while filled < buf.len() {
        let n = stream.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Parse one complete TLS record (5-byte header included).
fn parse_record(record: &[u8]) -> Result<Record<'_>, RecordError> {
    if record.len() < 5 {
        return Err(RecordError::Truncated);
    }
    if record[1] != 0x03 {
        return Err(RecordError::NotTls);
    }
    let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
    if length > MAX_TLS_RECORD {
        return Err(RecordError::Malformed);
    }
    if record.len() < 5 + length {
        return Err(RecordError::Truncated);
    }
    let payload = &record[5..5 + length];

    match record[0] {
        0x14 => Ok(Record::ChangeCipherSpec),
        0x15 => {
            if payload.len() < 2 {
                return Err(RecordError::Malformed);
            }
            Ok(Record::Alert {
                level: payload[0],
                description: payload[1],
            })
        }
        0x16 => Ok(Record::Handshake(payload)),
        0x17 => Ok(Record::ApplicationData),
        _ => Err(RecordError::NotTls),
    }
}

fn parse_handshake(buf: &[u8]) -> Result<HandshakeParse, RecordError> {
    if buf.len() < 4 {
        return Ok(HandshakeParse::Incomplete);
    }
    // ServerHello is the only handshake message expected in this flight.
    if buf[0] != 0x02 {
        return Err(RecordError::Malformed);
    }
    let length = (usize::from(buf[1]) << 16) | (usize::from(buf[2]) << 8) | usize::from(buf[3]);
    if length > MAX_HANDSHAKE {
        return Err(RecordError::Malformed);
    }
    if buf.len() < 4 + length {
        return Ok(HandshakeParse::Incomplete);
    }
    parse_server_hello_body(&buf[4..4 + length]).map(HandshakeParse::Complete)
}

fn parse_server_hello_body(body: &[u8]) -> Result<ServerHello, RecordError> {
    // version(2) + random(32) + session_id_len(1)
    if body.len() < 35 {
        return Err(RecordError::Truncated);
    }
    let version = u16::from_be_bytes([body[0], body[1]]);
    let session_len = usize::from(body[34]);
    let mut offset = 35;
    if body.len() < offset + session_len + 3 {
        return Err(RecordError::Truncated);
    }
    offset += session_len;
    let cipher_suite = u16::from_be_bytes([body[offset], body[offset + 1]]);
    offset += 3; // cipher suite + compression method

    let mut supported_version = None;
    if body.len() > offset {
        if body.len() < offset + 2 {
            return Err(RecordError::Truncated);
        }
        let total = usize::from(u16::from_be_bytes([body[offset], body[offset + 1]]));
        offset += 2;
        if body.len() < offset + total {
            return Err(RecordError::Truncated);
        }
        supported_version = parse_server_extensions(&body[offset..offset + total])?;
    }

    Ok(ServerHello {
        version,
        cipher_suite,
        supported_version,
    })
}

fn parse_server_extensions(buf: &[u8]) -> Result<Option<u16>, RecordError> {
    let mut supported = None;
    let mut offset = 0;
    while offset < buf.len() {
        if buf.len() < offset + 4 {
            return Err(RecordError::Truncated);
        }
        let kind = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let length = usize::from(u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]));
        offset += 4;
        if buf.len() < offset + length {
            return Err(RecordError::Truncated);
        }
        if kind == 0x002b && length >= 2 {
            supported = Some(u16::from_be_bytes([buf[offset], buf[offset + 1]]));
        }
        offset += length;
    }
    Ok(supported)
}

fn legacy_version_name(version: u16) -> String {
    let name = match version {
        0x0300 => "SSLv3",
        0x0301 => "TLSv1.0",
        0x0302 => "TLSv1.1",
        0x0303 => "TLSv1.2",
        0x0304 => "TLSv1.3",
        other => return format!("0x{other:04X}"),
    };
    name.to_string()
}

fn cipher_suite_name(suite: u16) -> String {
    let name = match suite {
        0x0004 => "TLS_RSA_WITH_RC4_128_MD5",
        0x0005 => "TLS_RSA_WITH_RC4_128_SHA",
        0x0009 => "TLS_RSA_WITH_DES_CBC_SHA",
        0x000a => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0033 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x0039 => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        0x003c => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003d => "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0x0041 => "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
        0x0067 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        0x006b => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        0x0084 => "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0xc009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        0xc00a => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xc014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xc019 => "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
        0xc023 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        0xc024 => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        0xc027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xc028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        other => return format!("0x{other:04X}"),
    };
    name.to_string()
}

/// CBC suites are the ones POODLE-style padding oracles apply to. The list
/// covers every suite this module offers plus the common CBC suites a server
/// might select instead.
fn cipher_suite_is_cbc(suite: u16) -> bool {
    matches!(
        suite,
        0x0009
            | 0x000a
            | 0x002f
            | 0x0033
            | 0x0035
            | 0x0039
            | 0x003c
            | 0x003d
            | 0x0041
            | 0x0067
            | 0x006b
            | 0x0084
            | 0xc009
            | 0xc00a
            | 0xc013
            | 0xc014
            | 0xc019
            | 0xc023
            | 0xc024
            | 0xc027
            | 0xc028
    )
}

fn legacy_protocol_item(version: u16, cipher_suite: u16) -> Option<Item> {
    let version_name = legacy_version_name(version);
    let cipher_name = cipher_suite_name(cipher_suite);
    let cbc = cipher_suite_is_cbc(cipher_suite);

    let (id, message, reference) = match version {
        0x0300 => {
            let message = if cbc {
                format!(
                    "/: SSLv3 is enabled; the server negotiated {version_name} with {cipher_name}. \
                     SSLv3 CBC padding is exploitable by POODLE (CVE-2014-3566)."
                )
            } else {
                format!(
                    "/: SSLv3 is enabled; the server negotiated {version_name} with {cipher_name}. \
                     SSLv3 is prohibited by RFC 7568 and should be disabled."
                )
            };
            let reference = if cbc {
                "CVE-2014-3566"
            } else {
                "https://www.rfc-editor.org/rfc/rfc7568"
            };
            (SSLV3_ID, message, reference)
        }
        0x0301 => {
            let message = if cbc {
                format!(
                    "/: TLSv1.0 is enabled; the server negotiated {version_name} with {cipher_name}. \
                     TLSv1.0 CBC suites are exposed to POODLE (CVE-2014-3566) plaintext recovery."
                )
            } else {
                format!(
                    "/: TLSv1.0 is enabled; the server negotiated {version_name} with {cipher_name}. \
                     The protocol is deprecated by RFC 8996 and uses weak PRF and MAC constructions."
                )
            };
            let reference = if cbc {
                "CVE-2014-3566"
            } else {
                "https://www.rfc-editor.org/rfc/rfc8996"
            };
            (TLS10_ID, message, reference)
        }
        0x0302 => {
            let message = if cbc {
                format!(
                    "/: TLSv1.1 is enabled; the server negotiated {version_name} with {cipher_name}. \
                     The protocol is deprecated by RFC 8996; CBC suites remain open to padding-oracle attacks."
                )
            } else {
                format!(
                    "/: TLSv1.1 is enabled; the server negotiated {version_name} with {cipher_name}. \
                     The protocol is deprecated by RFC 8996."
                )
            };
            let reference = if cbc {
                "CVE-2014-3566"
            } else {
                "https://www.rfc-editor.org/rfc/rfc8996"
            };
            (TLS11_ID, message, reference)
        }
        _ => return None,
    };

    Some(Item::new(id, "GET", "/", message, reference))
}

/// Turn one observation into deterministic, de-duplicated findings.
fn certificate_items(
    target: &Target,
    protocol: &str,
    cipher: &str,
    certificate: Option<CertificateInfo>,
    now: i64,
) -> Vec<Item> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(cert) = &certificate {
        if !cert.subject.is_empty() {
            parts.push(format!("Subject: {}", cert.subject));
        }
        if !cert.common_names.is_empty() {
            parts.push(format!("CN: {}", cert.common_names.join(", ")));
        }
        if !cert.san_names.is_empty() {
            parts.push(format!("SAN: {}", cert.san_names.join(", ")));
        }
    }
    parts.push(format!("Ciphers: {cipher}"));
    if let Some(cert) = &certificate {
        if !cert.issuer.is_empty() {
            parts.push(format!("Issuer: {}", cert.issuer));
        }
        parts.push(format!("Version: {protocol}"));
        parts.push(format!(
            "Valid: {} to {}",
            format_timestamp(cert.not_before),
            format_timestamp(cert.not_after)
        ));
        parts.push(format!("Signature Algorithm: {}", cert.signature_algorithm));
        parts.push(format!("Key: {}", cert.key));
        parts.push(format!(
            "Self-signed: {}",
            if cert.self_signed { "yes" } else { "no" }
        ));
    } else {
        parts.push(format!("Version: {protocol}"));
    }

    let mut items = vec![Item::new(
        SSL_INFO_ID,
        "GET",
        "/",
        format!("SSL/TLS Information - {}", parts.join("; ")),
        "",
    )];

    let Some(cert) = certificate else {
        return dedupe_and_sort(items);
    };

    let check = check_names(&target.host, &cert.common_names, &cert.san_names);
    if let Some(wildcard) = &check.wildcard {
        items.push(Item::new(
            WILDCARD_ID,
            "GET",
            "/",
            format!(
                "/: Server is using a wildcard certificate: {}",
                sanitize_cert_str(wildcard)
            ),
            "https://en.wikipedia.org/wiki/Wildcard_certificate",
        ));
    }

    if !check.matched && !(cert.common_names.is_empty() && cert.san_names.is_empty()) {
        items.push(Item::new(
            HOSTNAME_MISMATCH_ID,
            "GET",
            "/",
            format!(
                "/: Hostname '{}' does not match certificate names (CN: {}, SAN: {})",
                sanitize_cert_str(&target.host),
                list_or_none(&cert.common_names),
                list_or_none(&cert.san_names)
            ),
            "https://cwe.mitre.org/data/definitions/297.html",
        ));
    }

    if now < cert.not_before {
        items.push(Item::new(
            CERT_INVALID_ID,
            "GET",
            "/",
            format!(
                "/: SSL certificate is not yet valid (valid from {}).",
                format_timestamp(cert.not_before)
            ),
            "https://cwe.mitre.org/data/definitions/298.html",
        ));
    } else if now >= cert.not_after {
        items.push(Item::new(
            CERT_INVALID_ID,
            "GET",
            "/",
            format!(
                "/: SSL certificate has expired on {}.",
                format_timestamp(cert.not_after)
            ),
            "https://cwe.mitre.org/data/definitions/298.html",
        ));
    } else {
        let days = days_until(cert.not_after, now);
        if days <= EXPIRY_WARNING_DAYS {
            let message = if days == 0 {
                format!(
                    "/: SSL certificate expires today ({}).",
                    format_timestamp(cert.not_after)
                )
            } else {
                format!(
                    "/: SSL certificate expires in {} days ({}).",
                    days,
                    format_timestamp(cert.not_after)
                )
            };
            items.push(Item::new(
                CERT_EXPIRING_ID,
                "GET",
                "/",
                message,
                "https://cwe.mitre.org/data/definitions/298.html",
            ));
        }
    }

    dedupe_and_sort(items)
}

/// Keep findings stable across repeated scans of the same endpoint.
fn dedupe_and_sort(mut items: Vec<Item>) -> Vec<Item> {
    let mut seen = HashSet::new();
    items.retain(|item| seen.insert((item.id.clone(), item.message.clone())));
    items.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then_with(|| a.uri.cmp(&b.uri))
            .then_with(|| a.message.cmp(&b.message))
    });
    items
}

fn parse_certificate(der: &[u8]) -> Option<CertificateInfo> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let subject = render_dn(cert.subject());
    let issuer = render_dn(cert.issuer());
    let self_signed = is_self_signed(&subject, &issuer);
    let common_names = certificate_common_names(cert.subject());
    let san_names = certificate_san_names(&cert);
    let validity = cert.validity();

    Some(CertificateInfo {
        subject,
        issuer,
        common_names,
        san_names,
        not_before: validity.not_before.timestamp(),
        not_after: validity.not_after.timestamp(),
        signature_algorithm: signature_algorithm_name(
            &cert.signature_algorithm.algorithm.to_id_string(),
        ),
        key: public_key_description(cert.public_key()),
        self_signed,
    })
}

/// OpenSSL / Net::SSLeay render a DN as "/C=US/O=Acme/CN=example.com".
fn render_dn(name: &X509Name<'_>) -> String {
    let pairs: Vec<(String, String)> = name
        .iter_attributes()
        .filter_map(|attr| {
            let label = dn_label(&attr.attr_type().to_id_string());
            attribute_string(attr).map(|value| (label, value))
        })
        .collect();
    render_dn_pairs(&pairs)
}

fn render_dn_pairs(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (label, value) in pairs {
        out.push('/');
        out.push_str(label);
        out.push('=');
        out.push_str(value);
    }
    out
}

/// Short attribute names used by OpenSSL's oneline DN format.
fn dn_label(oid: &str) -> String {
    let label = match oid {
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "street",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "title",
        "2.5.4.17" => "postalCode",
        "2.5.4.42" => "GN",
        "2.5.4.46" => "dnQualifier",
        "0.9.2342.19200300.100.1.25" => "DC",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "1.3.6.1.4.1.311.60.2.1.3" => "jurisdictionC",
        _ => return oid.to_string(),
    };
    label.to_string()
}

/// Attribute values may be PrintableString, UTF8String, BMPString, ...; fall
/// back to a lossy conversion so malformed certificates never abort parsing.
fn attribute_string(attr: &AttributeTypeAndValue<'_>) -> Option<String> {
    let raw = match attr.as_str() {
        Ok(value) => value.to_string(),
        Err(_) => String::from_utf8_lossy(attr.as_slice()).into_owned(),
    };
    let clean = sanitize_cert_str(&raw);
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn certificate_common_names(name: &X509Name<'_>) -> Vec<String> {
    name.iter_attributes()
        .filter(|attr| attr.attr_type() == &OID_X509_COMMON_NAME)
        .filter_map(attribute_string)
        .collect()
}

/// Nikto collects the dNSName SANs (and, in this port, IP SANs so that
/// scanning a literal address can still match an IP certificate).
fn certificate_san_names(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut names = Vec::new();
    let Ok(Some(extension)) = cert.subject_alternative_name() else {
        return names;
    };
    for name in &extension.value.general_names {
        match name {
            GeneralName::DNSName(dns) => {
                let clean = sanitize_cert_str(dns.trim());
                // Nikto's core drops numeric-only names from the SAN list.
                if !clean.is_empty() && !clean.chars().all(|c| c.is_ascii_digit()) {
                    names.push(clean);
                }
            }
            GeneralName::IPAddress(bytes) => {
                if let Some(ip) = ip_san_string(bytes) {
                    names.push(ip);
                }
            }
            _ => {}
        }
    }
    dedupe_names(&mut names);
    names
}

fn ip_san_string(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Some(Ipv6Addr::from(octets).to_string())
        }
        _ => None,
    }
}

fn dedupe_names(names: &mut Vec<String>) {
    let mut seen = HashSet::new();
    names.retain(|name| seen.insert(name.to_ascii_lowercase()));
}

fn public_key_description(spki: &SubjectPublicKeyInfo<'_>) -> String {
    let oid = spki.algorithm.algorithm.to_id_string();
    match spki.parsed() {
        Ok(PublicKey::RSA(key)) => format_key("RSA", key.key_size()),
        Ok(PublicKey::EC(key)) => format_key("EC", key.key_size()),
        Ok(PublicKey::DSA(_)) => "DSA".to_string(),
        Ok(PublicKey::GostR3410(_)) => "GOST R 34.10-94".to_string(),
        Ok(PublicKey::GostR3410_2012(_)) => "GOST R 34.10-2012".to_string(),
        Ok(PublicKey::Unknown(_)) | Err(_) => key_from_oid(&oid),
    }
}

fn key_from_oid(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA".to_string(),
        "1.2.840.10045.2.1" => "EC".to_string(),
        "1.2.840.10040.4.1" => "DSA".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "1.3.101.113" => "Ed448".to_string(),
        other => other.to_string(),
    }
}

fn format_key(algorithm: &str, bits: usize) -> String {
    if bits == 0 {
        algorithm.to_string()
    } else {
        format!("{algorithm} {bits} bits")
    }
}

fn signature_algorithm_name(oid: &str) -> String {
    let name = match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "rsassaPss",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.14" => "sha224WithRSAEncryption",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.1" => "ecdsa-with-SHA224",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.2.840.10040.4.3" => "dsa-with-SHA1",
        "2.16.840.1.101.3.4.3.2" => "dsa-with-SHA256",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        _ => return oid.to_string(),
    };
    name.to_string()
}

/// A certificate is treated as self-signed when subject and issuer are the
/// same DN. Signature verification is not available in x509-parser's default
/// feature set, but identical subject/issuer is the standard heuristic.
fn is_self_signed(subject: &str, issuer: &str) -> bool {
    let subject = normalize_dn(subject);
    let issuer = normalize_dn(issuer);
    !subject.is_empty() && subject == issuer
}

fn normalize_dn(dn: &str) -> String {
    dn.chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

#[derive(Debug)]
struct NameCheck {
    matched: bool,
    wildcard: Option<String>,
}

/// RFC 6125: dNSName SANs replace the CN as the matching set when present.
/// Wildcards cover exactly one label and never the apex, matching the current
/// nikto_ssl.plugin.
fn check_names(host: &str, common_names: &[String], san_names: &[String]) -> NameCheck {
    let candidates: Vec<&String> = if san_names.is_empty() {
        common_names.iter().collect()
    } else {
        san_names.iter().collect()
    };
    let host_cmp = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut result = NameCheck {
        matched: false,
        wildcard: None,
    };
    let mut seen = HashSet::new();

    for name in candidates {
        let clean = name.trim();
        if clean.is_empty() {
            continue;
        }
        let cert_cmp = clean.trim_end_matches('.').to_ascii_lowercase();
        if !seen.insert(cert_cmp.clone()) {
            continue;
        }

        if host_cmp == cert_cmp {
            result.matched = true;
            break;
        }

        if let Some(rest) = cert_cmp.strip_prefix("*.") {
            if result.wildcard.is_none() {
                result.wildcard = Some(clean.to_string());
            }
            if rest.is_empty() {
                continue;
            }
            let suffix = format!(".{rest}");
            if let Some(prefix) = host_cmp.strip_suffix(&suffix) {
                if !prefix.is_empty() && !prefix.contains('.') {
                    result.matched = true;
                    break;
                }
            }
        } else if cert_cmp.starts_with('*') && result.wildcard.is_none() {
            result.wildcard = Some(clean.to_string());
        }
    }

    result
}

fn list_or_none(names: &[String]) -> String {
    if names.is_empty() {
        "none".to_string()
    } else {
        names
            .iter()
            .map(|name| sanitize_cert_str(name))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Port of nikto_ssl_safe_str(): strip control characters and cap the length
/// so certificate data cannot break console or report output.
fn sanitize_cert_str(value: &str) -> String {
    let out: String = value
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_CERT_TEXT)
        .collect();
    out.trim().to_string()
}

fn days_until(not_after: i64, now: i64) -> i64 {
    (not_after - now).div_euclid(86_400)
}

fn unix_now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(delta) => i64::try_from(delta.as_secs()).unwrap_or(i64::MAX),
        Err(err) => -i64::try_from(err.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

/// Format a UNIX timestamp as "YYYY-MM-DD HH:MM:SS UTC" without pulling the
/// `time` formatting feature into the build.
fn format_timestamp(timestamp: i64) -> String {
    let days = timestamp.div_euclid(86_400);
    let seconds = timestamp.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds / 3_600;
    let minute = (seconds % 3_600) / 60;
    let second = seconds % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Howard Hinnant's civil_from_days algorithm, valid for the whole i64 range.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_epoch_timestamp() {
        assert_eq!(format_timestamp(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_timestamp(1_767_225_600), "2026-01-01 00:00:00 UTC");
    }

    #[test]
    fn formats_leap_day_and_negative_timestamp() {
        assert_eq!(format_timestamp(1_709_164_800), "2024-02-29 00:00:00 UTC");
        assert_eq!(format_timestamp(-1), "1969-12-31 23:59:59 UTC");
        assert_eq!(format_timestamp(253_402_300_799), "9999-12-31 23:59:59 UTC");
    }

    #[test]
    fn renders_dn_like_openssl() {
        let pairs = vec![
            ("C".to_string(), "US".to_string()),
            ("O".to_string(), "Acme, Inc.".to_string()),
            ("CN".to_string(), "example.com".to_string()),
        ];
        assert_eq!(render_dn_pairs(&pairs), "/C=US/O=Acme, Inc./CN=example.com");
        assert_eq!(render_dn_pairs(&[]), "");
    }

    #[test]
    fn dn_labels_cover_common_oids() {
        assert_eq!(dn_label("2.5.4.3"), "CN");
        assert_eq!(dn_label("2.5.4.6"), "C");
        assert_eq!(dn_label("2.5.4.8"), "ST");
        assert_eq!(dn_label("2.5.4.10"), "O");
        assert_eq!(dn_label("2.5.4.11"), "OU");
        assert_eq!(dn_label("1.2.3.4.5"), "1.2.3.4.5");
    }

    #[test]
    fn self_signed_detection_ignores_case_and_spacing() {
        assert!(is_self_signed(
            "/C=US/CN=example.com",
            "/c=us/cn=Example.com"
        ));
        assert!(is_self_signed("/CN=example.com", "/CN=example.com"));
        assert!(!is_self_signed("/CN=example.com", "/CN=example.org"));
        assert!(!is_self_signed("", ""));
    }

    #[test]
    fn key_size_formatting() {
        assert_eq!(format_key("RSA", 2048), "RSA 2048 bits");
        assert_eq!(format_key("EC", 256), "EC 256 bits");
        assert_eq!(format_key("RSA", 0), "RSA");
        assert_eq!(key_from_oid("1.3.101.112"), "Ed25519");
    }

    #[test]
    fn wildcard_matches_exactly_one_label() {
        let san = vec!["*.example.com".to_string()];
        let check = check_names("www.example.com", &[], &san);
        assert!(check.matched);
        assert_eq!(check.wildcard.as_deref(), Some("*.example.com"));

        let deep = check_names("a.b.example.com", &[], &san);
        assert!(!deep.matched);
        assert_eq!(deep.wildcard.as_deref(), Some("*.example.com"));
    }

    #[test]
    fn wildcard_does_not_match_apex() {
        let san = vec!["*.example.com".to_string()];
        let check = check_names("example.com", &[], &san);
        assert!(!check.matched);
        assert!(check.wildcard.is_some());
    }

    #[test]
    fn san_takes_precedence_over_cn() {
        let cn = vec!["old.example.com".to_string()];
        let san = vec!["new.example.com".to_string()];
        assert!(check_names("new.example.com", &cn, &san).matched);
        assert!(!check_names("old.example.com", &cn, &san).matched);
        // With no SANs, the CN is used as the matching set.
        assert!(check_names("old.example.com", &cn, &[]).matched);
    }

    #[test]
    fn exact_match_is_case_insensitive_and_ignores_trailing_dot() {
        let cn = vec!["Example.COM.".to_string()];
        assert!(check_names("example.com", &cn, &[]).matched);
        assert!(check_names("example.com", &[], &cn).matched);
    }

    #[test]
    fn expiry_day_math() {
        let now = 1_700_000_000;
        assert_eq!(days_until(now + 86_400, now), 1);
        assert_eq!(days_until(now, now), 0);
        assert_eq!(days_until(now - 1, now), -1);
        assert_eq!(days_until(now + 30 * 86_400 + 5, now), 30);
    }

    #[test]
    fn signature_algorithm_oid_names() {
        assert_eq!(
            signature_algorithm_name("1.2.840.113549.1.1.11"),
            "sha256WithRSAEncryption"
        );
        assert_eq!(
            signature_algorithm_name("1.2.840.10045.4.3.2"),
            "ecdsa-with-SHA256"
        );
        assert_eq!(signature_algorithm_name("1.2.3.4"), "1.2.3.4");
    }

    #[test]
    fn sanitizes_control_characters_and_length() {
        assert_eq!(sanitize_cert_str("  a\x00b\nc  "), "abc");
        let long = "x".repeat(MAX_CERT_TEXT + 20);
        assert_eq!(sanitize_cert_str(&long).len(), MAX_CERT_TEXT);
    }

    #[test]
    fn formats_protocol_versions() {
        assert_eq!(protocol_name(rustls::ProtocolVersion::TLSv1_3), "TLSv1.3");
        assert_eq!(protocol_name(rustls::ProtocolVersion::TLSv1_2), "TLSv1.2");
        assert_eq!(protocol_name(rustls::ProtocolVersion::TLSv1_0), "TLSv1.0");
    }

    #[test]
    fn decodes_ip_sans() {
        assert_eq!(ip_san_string(&[192, 0, 2, 7]).as_deref(), Some("192.0.2.7"));
        assert_eq!(ip_san_string(&[0, 1, 2]).as_deref(), None);
    }

    #[test]
    fn name_check_without_names_does_not_match() {
        let check = check_names("example.com", &[], &[]);
        assert!(!check.matched);
        assert!(check.wildcard.is_none());
    }

    fn sample_target() -> Target {
        Target {
            host: "www.example.com".to_string(),
            ip: "192.0.2.10".to_string(),
            port: 443,
            scheme: "https".to_string(),
        }
    }

    fn sample_certificate(now: i64) -> CertificateInfo {
        CertificateInfo {
            subject: "/CN=www.example.com".to_string(),
            issuer: "/CN=Example CA".to_string(),
            common_names: vec!["www.example.com".to_string()],
            san_names: vec!["www.example.com".to_string()],
            not_before: now - 86_400,
            not_after: now + 90 * 86_400,
            signature_algorithm: "sha256WithRSAEncryption".to_string(),
            key: "RSA 2048 bits".to_string(),
            self_signed: false,
        }
    }

    #[test]
    fn reports_certificate_details_in_info_row() {
        let now = 1_700_000_000;
        let items = certificate_items(
            &sample_target(),
            "TLSv1.3",
            "TLS13_AES_256_GCM_SHA384",
            Some(sample_certificate(now)),
            now,
        );
        let info = items
            .iter()
            .find(|item| item.id == SSL_INFO_ID)
            .expect("info row should always be present");
        assert!(info.message.contains("Subject: /CN=www.example.com"));
        assert!(info.message.contains("Issuer: /CN=Example CA"));
        assert!(info.message.contains("Version: TLSv1.3"));
        assert!(info
            .message
            .contains("Signature Algorithm: sha256WithRSAEncryption"));
        assert!(info.message.contains("Key: RSA 2048 bits"));
        assert!(info.message.contains("Self-signed: no"));
        assert!(!items.iter().any(|item| item.id == HOSTNAME_MISMATCH_ID));
        assert!(!items.iter().any(|item| item.id == CERT_EXPIRING_ID));
    }

    #[test]
    fn reports_expired_certificate() {
        let now = 1_700_000_000;
        let mut cert = sample_certificate(now);
        cert.not_before = now - 10 * 86_400;
        cert.not_after = now - 86_400;
        let items = certificate_items(&sample_target(), "TLSv1.2", "cipher", Some(cert), now);
        assert!(items
            .iter()
            .any(|item| item.id == CERT_INVALID_ID && item.message.contains("has expired")));
        assert!(!items.iter().any(|item| item.id == CERT_EXPIRING_ID));
    }

    #[test]
    fn reports_not_yet_valid_certificate() {
        let now = 1_700_000_000;
        let mut cert = sample_certificate(now);
        cert.not_before = now + 86_400;
        let items = certificate_items(&sample_target(), "TLSv1.2", "cipher", Some(cert), now);
        assert!(items
            .iter()
            .any(|item| item.id == CERT_INVALID_ID && item.message.contains("not yet valid")));
    }

    #[test]
    fn reports_certificate_expiring_soon() {
        let now = 1_700_000_000;
        let mut cert = sample_certificate(now);
        cert.not_after = now + 5 * 86_400 + 100;
        let items = certificate_items(&sample_target(), "TLSv1.2", "cipher", Some(cert), now);
        assert!(items.iter().any(|item| {
            item.id == CERT_EXPIRING_ID && item.message.contains("expires in 5 days")
        }));
        assert!(!items.iter().any(|item| item.id == CERT_INVALID_ID));
    }

    #[test]
    fn valid_certificate_has_no_expiry_finding() {
        let now = 1_700_000_000;
        let items = certificate_items(
            &sample_target(),
            "TLSv1.3",
            "cipher",
            Some(sample_certificate(now)),
            now,
        );
        assert!(!items.iter().any(|item| item.id == CERT_INVALID_ID));
        assert!(!items.iter().any(|item| item.id == CERT_EXPIRING_ID));
    }

    #[test]
    fn wildcard_and_mismatch_follow_plugin_wording() {
        let now = 1_700_000_000;
        let mut cert = sample_certificate(now);
        cert.subject = "/CN=*.example.org".to_string();
        cert.common_names = vec!["*.example.org".to_string()];
        cert.san_names = vec!["*.example.org".to_string()];
        let items = certificate_items(&sample_target(), "TLSv1.3", "cipher", Some(cert), now);

        let wildcard = items
            .iter()
            .find(|item| item.id == WILDCARD_ID)
            .expect("wildcard finding");
        assert_eq!(
            wildcard.message,
            "/: Server is using a wildcard certificate: *.example.org"
        );

        let mismatch = items
            .iter()
            .find(|item| item.id == HOSTNAME_MISMATCH_ID)
            .expect("hostname mismatch finding");
        assert_eq!(
            mismatch.message,
            "/: Hostname 'www.example.com' does not match certificate names \
             (CN: *.example.org, SAN: *.example.org)"
        );
    }

    /// Opt-in end-to-end check: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "performs a live TLS handshake to example.com"]
    async fn live_handshake_reports_ssl_info() {
        let target =
            Target::resolve("example.com", Some(443), true).expect("example.com should resolve");
        let items = scan(&target, Duration::from_secs(10)).await;
        assert!(
            items.iter().any(|item| item.id == SSL_INFO_ID),
            "expected an SSL info item, got {items:?}"
        );
    }

    // ---- legacy protocol probing --------------------------------------

    /// Build a complete ServerHello record. `extensions` is the raw extension
    /// block (without its two-byte length).
    fn server_hello_record(version: u16, cipher: u16, extensions: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&version.to_be_bytes());
        body.extend_from_slice(&[0x5a; 32]); // random
        body.push(0); // empty session id
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0); // null compression
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(extensions);

        let mut handshake = vec![0x02];
        handshake.extend_from_slice(&u24(body.len()));
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&u16::try_from(handshake.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn parse_hello(record: &[u8]) -> ServerHello {
        let payload = match parse_record(record).expect("record parses") {
            Record::Handshake(payload) => payload,
            other => panic!("expected a handshake record, got {other:?}"),
        };
        match parse_handshake(payload).expect("handshake parses") {
            HandshakeParse::Complete(hello) => hello,
            HandshakeParse::Incomplete => panic!("handshake should be complete"),
        }
    }

    fn hello_cipher_suites(hello: &[u8]) -> Vec<u16> {
        // record(5) + handshake(4) + version(2) + random(32) + session_len(1)
        let mut pos = 5 + 4 + 2 + 32;
        let session = usize::from(hello[pos]);
        pos += 1 + session;
        let length = usize::from(u16::from_be_bytes([hello[pos], hello[pos + 1]]));
        pos += 2;
        hello[pos..pos + length]
            .chunks(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect()
    }

    fn hello_extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut pos = 5 + 4 + 2 + 32;
        let session = usize::from(hello[pos]);
        pos += 1 + session;
        let suites = usize::from(u16::from_be_bytes([hello[pos], hello[pos + 1]]));
        pos += 2 + suites;
        let compression = usize::from(hello[pos]);
        pos += 1 + compression;
        let total = usize::from(u16::from_be_bytes([hello[pos], hello[pos + 1]]));
        pos += 2;

        let mut extensions = Vec::new();
        let end = pos + total;
        while pos + 4 <= end {
            let kind = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
            let length = usize::from(u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]));
            pos += 4;
            extensions.push((kind, hello[pos..pos + length].to_vec()));
            pos += length;
        }
        extensions
    }

    #[test]
    fn parses_server_hello_versions() {
        for (version, cipher) in [(0x0301u16, 0x002fu16), (0x0302, 0xc013), (0x0303, 0xc02f)] {
            let hello = parse_hello(&server_hello_record(version, cipher, &[]));
            assert_eq!(hello.version, version);
            assert_eq!(hello.effective_version(), version);
            assert_eq!(hello.cipher_suite, cipher);
        }
    }

    #[test]
    fn reads_tls13_supported_version_extension() {
        // legacy_version is pinned to 0x0303; supported_versions carries 1.3.
        let extensions = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        let hello = parse_hello(&server_hello_record(0x0303, 0x1301, &extensions));
        assert_eq!(hello.effective_version(), 0x0304);
    }

    #[test]
    fn parses_alert_record() {
        // fatal protocol_version
        let record = [0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46];
        assert_eq!(
            parse_record(&record),
            Ok(Record::Alert {
                level: 2,
                description: 70
            })
        );
    }

    #[test]
    fn rejects_truncated_records() {
        // Header claims 32 payload bytes, only three are present.
        assert_eq!(
            parse_record(&[0x16, 0x03, 0x01, 0x00, 0x20, 0x02, 0x00, 0x00]),
            Err(RecordError::Truncated)
        );
        // Short header.
        assert_eq!(parse_record(&[0x16, 0x03]), Err(RecordError::Truncated));
        // Truncated inside the session id / cipher suite fields.
        let mut record = server_hello_record(0x0301, 0x002f, &[]);
        record.truncate(20);
        assert_eq!(parse_record(&record), Err(RecordError::Truncated));
    }

    #[test]
    fn http_response_is_not_a_tls_record() {
        assert_eq!(
            parse_record(b"HTTP/1.1 400 Bad Request\r\n\r\n"),
            Err(RecordError::NotTls)
        );
    }

    #[tokio::test]
    async fn reads_server_hello_from_stream() {
        use tokio::io::AsyncWriteExt;

        let record = server_hello_record(0x0301, 0x002f, &[]);
        let (mut client, mut server) = tokio::io::duplex(256);
        server.write_all(&record).await.expect("write hello");
        drop(server);

        assert_eq!(
            read_server_hello(&mut client).await,
            ProbeOutcome::ServerHello(ServerHello {
                version: 0x0301,
                cipher_suite: 0x002f,
                supported_version: None,
            })
        );
    }

    #[tokio::test]
    async fn reports_alert_from_stream() {
        use tokio::io::AsyncWriteExt;

        let record = [0x15, 0x03, 0x02, 0x00, 0x02, 0x01, 0x28]; // warning handshake_failure
        let (mut client, mut server) = tokio::io::duplex(64);
        server.write_all(&record).await.expect("write alert");
        drop(server);

        assert_eq!(
            read_server_hello(&mut client).await,
            ProbeOutcome::Alert {
                level: 1,
                description: 40
            }
        );
    }

    #[tokio::test]
    async fn truncated_stream_ends_without_hanging() {
        use tokio::io::AsyncWriteExt;

        let mut record = server_hello_record(0x0301, 0x002f, &[]);
        record.truncate(10);
        let (mut client, mut server) = tokio::io::duplex(64);
        server
            .write_all(&record)
            .await
            .expect("write truncated hello");
        drop(server);

        assert_eq!(
            read_server_hello(&mut client).await,
            ProbeOutcome::Truncated
        );
    }

    #[tokio::test]
    async fn empty_stream_is_closed() {
        let (mut client, server) = tokio::io::duplex(8);
        drop(server);
        assert_eq!(read_server_hello(&mut client).await, ProbeOutcome::Closed);
    }

    #[test]
    fn formats_legacy_version_names() {
        assert_eq!(legacy_version_name(0x0300), "SSLv3");
        assert_eq!(legacy_version_name(0x0301), "TLSv1.0");
        assert_eq!(legacy_version_name(0x0302), "TLSv1.1");
        assert_eq!(legacy_version_name(0x0303), "TLSv1.2");
        assert_eq!(legacy_version_name(0x0304), "TLSv1.3");
        assert_eq!(legacy_version_name(0x0200), "0x0200");
    }

    #[test]
    fn formats_cipher_suite_names_and_cbc_flag() {
        assert_eq!(cipher_suite_name(0x002f), "TLS_RSA_WITH_AES_128_CBC_SHA");
        assert_eq!(cipher_suite_name(0x000a), "TLS_RSA_WITH_3DES_EDE_CBC_SHA");
        assert_eq!(
            cipher_suite_name(0xc013),
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
        );
        assert_eq!(cipher_suite_name(0xffff), "0xFFFF");
        assert!(cipher_suite_is_cbc(0x002f));
        assert!(cipher_suite_is_cbc(0x000a));
        assert!(!cipher_suite_is_cbc(0x0005));
        assert!(!cipher_suite_is_cbc(0xc02f));
    }

    #[test]
    fn client_hello_offers_legacy_cbc_suites_and_sni() {
        let host = "www.example.com";
        let hello = build_client_hello(0x0301, Some(host), &[0x5a; 32]);

        assert_eq!(hello[0], 0x16);
        assert_eq!(&hello[1..3], &[0x03, 0x01]);
        assert_eq!(
            usize::from(u16::from_be_bytes([hello[3], hello[4]])) + 5,
            hello.len()
        );
        assert_eq!(hello[5], 0x01); // ClientHello
        assert_eq!(&hello[9..11], &[0x03, 0x01]);

        let suites = hello_cipher_suites(&hello);
        assert!(suites.contains(&0x002f));
        assert!(suites.contains(&0x000a));

        let extensions = hello_extensions(&hello);
        let sni = extensions
            .iter()
            .find(|(kind, _)| *kind == 0x0000)
            .expect("SNI extension");
        assert!(sni.1.ends_with(host.as_bytes()));
    }

    #[test]
    fn sslv3_hello_has_no_extensions() {
        let host = "www.example.com";
        let hello = build_client_hello(0x0300, Some(host), &[0; 32]);
        assert_eq!(&hello[1..3], &[0x03, 0x00]);
        assert!(!hello
            .windows(host.len())
            .any(|window| window == host.as_bytes()));
        assert!(hello_cipher_suites(&hello).contains(&0x000a));
    }

    #[test]
    fn sni_is_only_used_for_dns_names() {
        let mut target = sample_target();
        assert_eq!(sni_host(&target), Some("www.example.com"));

        target.host = "192.0.2.10".to_string();
        assert_eq!(sni_host(&target), None);

        target.host = "2001:db8::1".to_string();
        assert_eq!(sni_host(&target), None);

        target.host = "[2001:db8::1]".to_string();
        assert_eq!(sni_host(&target), None);

        target.host = "  WWW.Example.COM.  ".to_string();
        assert_eq!(sni_host(&target), Some("WWW.Example.COM"));
    }

    #[test]
    fn legacy_findings_name_negotiated_version_and_cipher() {
        let tls10 = legacy_protocol_item(0x0301, 0x002f).expect("TLS 1.0 finding");
        assert_eq!(tls10.id, TLS10_ID);
        assert!(tls10.message.contains("TLSv1.0"));
        assert!(tls10.message.contains("TLS_RSA_WITH_AES_128_CBC_SHA"));
        assert!(tls10.message.contains("POODLE"));
        assert_eq!(tls10.references, "CVE-2014-3566");

        let tls11 = legacy_protocol_item(0x0302, 0xc013).expect("TLS 1.1 finding");
        assert_eq!(tls11.id, TLS11_ID);
        assert!(tls11.message.contains("TLSv1.1"));
        assert!(tls11.message.contains("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"));

        let ssl3 = legacy_protocol_item(0x0300, 0x000a).expect("SSLv3 finding");
        assert_eq!(ssl3.id, SSLV3_ID);
        assert!(ssl3.message.contains("SSLv3"));
        assert!(ssl3.message.contains("POODLE"));

        // TLS 1.2 and 1.3 are not legacy findings.
        assert!(legacy_protocol_item(0x0303, 0x002f).is_none());
        assert!(legacy_protocol_item(0x0304, 0x1301).is_none());
    }

    #[test]
    fn non_cbc_legacy_findings_omit_poodle() {
        let item = legacy_protocol_item(0x0301, 0x0005).expect("RC4 finding");
        assert!(!item.message.contains("POODLE"));
        assert!(item.message.contains("TLS_RSA_WITH_RC4_128_SHA"));
        assert_eq!(item.references, "https://www.rfc-editor.org/rfc/rfc8996");
    }
}
