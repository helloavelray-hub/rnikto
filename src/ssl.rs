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

use crate::model::Item;
use crate::scan::Target;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
/// findings Nikto reports in its server-info block.
///
/// Connection and handshake failures deliberately produce no findings: a
/// non-TLS listener must look exactly like an unreachable one to the caller.
pub async fn scan(target: &Target, timeout: Duration) -> Vec<Item> {
    let Some(observation) = observe(target, timeout).await else {
        return Vec::new();
    };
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
}
