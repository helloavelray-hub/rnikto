//! HTTP authentication checks (port of nikto_auth.plugin): credential guessing
//! against the realms advertised in a `WWW-Authenticate` header.
//!
//! Nikto only runs the auth plugin with operator-supplied credentials (`-id`,
//! here `Options::auth`), so without `-id` this module returns nothing. The CLI
//! credentials are tried first, then every matching entry from the shipped
//! `db_realms` default-credential database.
//!
//! Basic, Digest (RFC 2617, MD5 / MD5-sess, qop=auth) and NTLMv2 (MS-NLMP)
//! are implemented locally. NTLM uses the connection-oriented
//! Type 1 / Type 2 / Type 3 exchange; NTLMv1 responses are not generated, so a
//! server that refuses NTLMv2 is reported but not guessed at.

use crate::model::Item;
use crate::plugin::Ctx;
use base64::engine::general_purpose::{STANDARD as BASE64, STANDARD_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use md4::Md4;
use md5::{Digest, Md5};
use std::collections::HashSet;
use std::path::Path;
use std::time::SystemTime;

/// Hard cap on credential/realm probes (one HTTP request each).
const MAX_ATTEMPTS: usize = 50;
/// Hard cap on the unauthenticated probes used to discover a 401 realm.
const MAX_REALM_PROBES: usize = 10;
/// Nikto's ID for credentials supplied on the command line. The realm report
/// uses the same family so consumers that key on 7005xx see both.
const CLI_ID: &str = "700500";

/// NTLM message types (MS-NLMP 2.2.1).
const NTLM_MESSAGE_NEGOTIATE: u32 = 1;
const NTLM_MESSAGE_AUTHENTICATE: u32 = 3;

/// Negotiate flags sent in the Type 1 message (MS-NLMP 2.2.1.1). The Type 3
/// message echoes the subset the server accepted.
const NTLM_NEGOTIATE_UNICODE: u32 = 0x0000_0001;
const NTLM_NEGOTIATE_OEM: u32 = 0x0000_0002;
const NTLM_REQUEST_TARGET: u32 = 0x0000_0004;
const NTLM_NEGOTIATE_NTLM: u32 = 0x0000_0200;
const NTLM_NEGOTIATE_ALWAYS_SIGN: u32 = 0x0000_8000;
const NTLM_NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
const NTLM_NEGOTIATE_TARGET_INFO: u32 = 0x0080_0000;
const NTLM_NEGOTIATE_128: u32 = 0x2000_0000;
const NTLM_NEGOTIATE_56: u32 = 0x8000_0000;
const NTLM_TYPE1_FLAGS: u32 = NTLM_NEGOTIATE_UNICODE
    | NTLM_NEGOTIATE_OEM
    | NTLM_REQUEST_TARGET
    | NTLM_NEGOTIATE_NTLM
    | NTLM_NEGOTIATE_ALWAYS_SIGN
    | NTLM_NEGOTIATE_EXTENDED_SESSIONSECURITY
    | NTLM_NEGOTIATE_TARGET_INFO
    | NTLM_NEGOTIATE_128
    | NTLM_NEGOTIATE_56;

/// AV_PAIR id for the server's FILETIME (MS-NLMP 2.2.2.1).
const NTLM_AV_TIMESTAMP: u16 = 7;
/// Workstation advertised in the Type 3 message. Servers do not validate it;
/// a neutral value avoids leaking the scanner's host name.
const NTLM_WORKSTATION: &str = "WORKSTATION";
/// Type 3 messages have no version or MIC field here (the security buffers end
/// at offset 64, so the payload starts there).
const NTLM_TYPE3_HEADER_LEN: usize = 64;
/// 100-nanosecond intervals between 1601-01-01 and the Unix epoch.
const FILETIME_UNIX_EPOCH_OFFSET: u64 = 11_644_473_600;

/// One entry of `db_realms`, or the operator's `-id` credential.
#[derive(Debug, Clone)]
struct Credential {
    nikto_id: String,
    /// Realm pattern from the database; `@ANY` matches every realm.
    realm: String,
    id: String,
    password: String,
    message: String,
    /// True for credentials supplied with `-id` (never guessed from db_realms).
    cli: bool,
}

/// Parsed `WWW-Authenticate` challenge.
#[derive(Debug, Clone, Default)]
struct Challenge {
    scheme: String,
    realm: String,
    params: Vec<(String, String)>,
}

impl Challenge {
    fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The `NTLM` offer inside a `WWW-Authenticate` header.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NtlmOffer {
    /// `WWW-Authenticate: NTLM`; a Type 1 message is needed to get a challenge.
    Bare,
    /// `WWW-Authenticate: NTLM <base64 Type 2 challenge>`.
    Token(String),
}

impl NtlmOffer {
    /// The base64 Type 2 token, when the offer carried one.
    fn token(self) -> Option<String> {
        match self {
            NtlmOffer::Bare => None,
            NtlmOffer::Token(token) => Some(token),
        }
    }
}

/// Find the `NTLM` challenge in a header that may advertise several schemes.
/// IIS commonly sends `Negotiate, NTLM`, which the generic parser below reads
/// as one unsupported "negotiate" challenge.
fn ntlm_offer(header: &str) -> Option<NtlmOffer> {
    for segment in split_quoted(header) {
        let segment = segment.trim();
        let Some(scheme) = segment.get(..4) else {
            continue;
        };
        if !scheme.eq_ignore_ascii_case("NTLM") {
            continue;
        }
        let rest = &segment[4..];
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            continue;
        }
        // Type 2 tokens are standard base64; drop folding whitespace so the
        // decoder only ever sees the token itself.
        let token: String = rest.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        return Some(if token.is_empty() {
            NtlmOffer::Bare
        } else {
            NtlmOffer::Token(token)
        });
    }
    None
}

/// Decode a base64 Type 2 token. Some servers omit the padding.
fn decode_base64_token(token: &str) -> Option<Vec<u8>> {
    let compact: String = token.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(compact.trim_end_matches('=')))
        .ok()
}

/// Load the default-credential database. `db::Databases` does not load
/// db_realms, so it is parsed here with the same CSV rules.
fn load_realms(dir: &Path) -> Vec<Credential> {
    let Ok(raw) = std::fs::read_to_string(dir.join("db_realms")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || !line.starts_with('"') {
            continue;
        }
        let fields = crate::db::parse_csv_line(line);
        if fields.len() < 5 || fields[0] == "nikto_id" {
            continue;
        }
        out.push(Credential {
            nikto_id: crate::db::unescape_field(&fields[0]),
            realm: crate::db::unescape_field(&fields[1]),
            id: crate::db::unescape_field(&fields[2]),
            password: crate::db::unescape_field(&fields[3]),
            message: crate::db::unescape_field(&fields[4]),
            cli: false,
        });
    }
    out
}

/// `-id user:pass`, `-id user:pass:realm`, or several such specs joined with
/// `;`. A missing password means the empty password, matching Nikto's
/// Text::ParseWords handling.
fn parse_cli_credentials(raw: &str) -> Vec<Credential> {
    let mut out = Vec::new();
    for spec in raw.split(';') {
        let spec = spec.trim();
        if spec.is_empty() {
            continue;
        }
        let mut parts = spec.splitn(3, ':');
        let id = parts.next().unwrap_or("").to_string();
        let password = parts.next().unwrap_or("").to_string();
        let realm = parts
            .next()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .unwrap_or("@ANY")
            .to_string();
        if id.is_empty() && password.is_empty() {
            continue;
        }
        out.push(Credential {
            nikto_id: CLI_ID.to_string(),
            realm,
            id,
            password,
            message: "Credentials provided via CLI.".to_string(),
            cli: true,
        });
    }
    out
}

/// Nikto treats the database realm as a pattern (its Perl code interpolates it
/// into a regex, which breaks on realms containing `+` or `(`). A plain
/// case-insensitive substring match is both safer and what the plugin means.
fn realm_matches(entry_realm: &str, realm: &str) -> bool {
    entry_realm == "@ANY"
        || realm
            .to_ascii_lowercase()
            .contains(&entry_realm.to_ascii_lowercase())
}

/// Split a `WWW-Authenticate` value into scheme + parameters. Only the first
/// challenge is used, like the Perl plugin.
fn parse_challenge(header: &str) -> Challenge {
    let trimmed = header.trim();
    let (scheme, rest) = match trimmed.find(char::is_whitespace) {
        Some(i) => (&trimmed[..i], &trimmed[i..]),
        None => (trimmed, ""),
    };
    // A header without a scheme ("realm=\"x\"") is treated as Basic.
    let (scheme, rest) = if !scheme.is_empty() && scheme.chars().all(|c| c.is_ascii_alphabetic()) {
        (scheme.to_ascii_lowercase(), rest)
    } else {
        (String::new(), trimmed)
    };
    let params = parse_auth_params(rest);
    let realm = params
        .iter()
        .find(|(k, _)| k == "realm")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    Challenge {
        scheme,
        realm,
        params,
    }
}

/// Comma-separated `key=value` segments, respecting quoted commas.
fn split_quoted(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quotes => {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            ',' if !in_quotes => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    if value.len() < 2 || !value.starts_with('"') || !value.ends_with('"') {
        return value.to_string();
    }
    let inner = &value[1..value.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_auth_params(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for segment in split_quoted(input) {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let Some((key, value)) = segment.split_once('=') else {
            // A bare token starts the next challenge ("Basic ...").
            break;
        };
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        out.push((key, unquote(value)));
    }
    out
}

/// Scheme and realm reported for a `WWW-Authenticate` header. An NTLM offer
/// after an unsupported first scheme is used (`Negotiate, NTLM`), while a
/// leading Basic or Digest challenge still wins, as in nikto_auth.plugin.
fn challenge_scheme_realm(header: &str) -> (String, String) {
    let parsed = parse_challenge(header);
    if ntlm_offer(header).is_some() && parsed.scheme != "basic" && parsed.scheme != "digest" {
        // Nikto uses the scheme name as the NTLM realm, which is also what the
        // dedupe key needs: NTLM challenges carry no realm parameter.
        return ("ntlm".to_string(), "ntlm".to_string());
    }
    if parsed.scheme.is_empty() {
        ("basic".to_string(), parsed.realm)
    } else {
        (parsed.scheme, parsed.realm)
    }
}

fn md5_hex(data: &str) -> String {
    format!("{:x}", Md5::digest(data.as_bytes()))
}

/// Inputs for one RFC 2617 digest calculation.
struct DigestRequest<'a> {
    user: &'a str,
    realm: &'a str,
    password: &'a str,
    method: &'a str,
    uri: &'a str,
    nonce: &'a str,
    /// `Some("auth")` selects the qop form; `None` is the RFC 2069 form.
    qop: Option<&'a str>,
    nc: &'a str,
    cnonce: &'a str,
    md5_sess: bool,
}

fn digest_response(req: &DigestRequest<'_>) -> String {
    let mut ha1 = md5_hex(&format!("{}:{}:{}", req.user, req.realm, req.password));
    if req.md5_sess {
        ha1 = md5_hex(&format!("{ha1}:{}:{}", req.nonce, req.cnonce));
    }
    let ha2 = md5_hex(&format!("{}:{}", req.method, req.uri));
    match req.qop {
        Some(qop) => md5_hex(&format!(
            "{ha1}:{}:{}:{}:{qop}:{ha2}",
            req.nonce, req.nc, req.cnonce
        )),
        None => md5_hex(&format!("{ha1}:{}:{ha2}", req.nonce)),
    }
}

fn quote_header_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn basic_authorization(user: &str, password: &str) -> String {
    format!("Basic {}", BASE64.encode(format!("{user}:{password}")))
}

fn random_hex(len: usize) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| format!("{:x}", rng.gen_range(0..16u8)))
        .collect()
}

fn random_bytes<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut bytes = [0u8; N];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

// ---- NTLMv2 (MS-NLMP) ------------------------------------------------------

type HmacMd5 = Hmac<Md5>;

/// UTF-16LE, the encoding NTLM uses for strings and for the secrets hashed
/// into the NTLM response.
fn utf16le(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// NTOWFv1: MD4 of the UTF-16LE password. NTLMv2 uses it as the HMAC key.
fn ntlm_hash(password: &str) -> [u8; 16] {
    let digest = Md4::digest(utf16le(password));
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&digest);
    hash
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <HmacMd5 as Mac>::new_from_slice(key).expect("HMAC can take key of any size");
    mac.update(data);
    let digest = mac.finalize().into_bytes();
    let mut output = [0u8; 16];
    output.copy_from_slice(&digest);
    output
}

/// NTOWFv2: HMAC-MD5(NTOWFv1, UTF-16LE(Uppercase(user) + domain)).
fn ntlmv2_hash(user: &str, domain: &str, password: &str) -> [u8; 16] {
    let mut identity = utf16le(&user.to_uppercase());
    identity.extend_from_slice(&utf16le(domain));
    hmac_md5(&ntlm_hash(password), &identity)
}

/// Windows FILETIME for "now": 100 ns ticks since 1601-01-01.
fn filetime_now() -> u64 {
    let since_epoch = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    since_epoch
        .as_secs()
        .saturating_add(FILETIME_UNIX_EPOCH_OFFSET)
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(since_epoch.subsec_nanos()) / 100)
}

/// MsvAvTimestamp from the server's AV pairs. Echoing the server's own time
/// sidesteps clock-skew checks on the client timestamp.
fn target_info_timestamp(info: &[u8]) -> Option<u64> {
    let mut rest = info;
    while let Some(header) = rest.get(..4) {
        let id = u16::from_le_bytes([header[0], header[1]]);
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let value = rest.get(4..4 + len)?;
        if id == NTLM_AV_TIMESTAMP && len == 8 {
            return Some(u64::from_le_bytes(value.try_into().ok()?));
        }
        if id == 0 {
            return None;
        }
        rest = rest.get(4 + len..)?;
    }
    None
}

/// The server's AV pairs ending in exactly one MsvAvEOL terminator. A Type 2
/// challenge without target info still needs the four-byte terminator.
fn ntlmv2_target_info(raw: &[u8]) -> Vec<u8> {
    let mut pos = 0usize;
    while let Some(header) = raw.get(pos..pos + 4) {
        let id = u16::from_le_bytes([header[0], header[1]]);
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let Some(end) = pos.checked_add(4 + len) else {
            break;
        };
        if raw.get(pos + 4..end).is_none() {
            break;
        }
        pos = end;
        if id == 0 {
            return raw[..pos].to_vec();
        }
    }
    let mut info = raw[..pos].to_vec();
    info.extend_from_slice(&[0; 4]);
    info
}

/// The NTLMv2 `NTChallengeResponse`: HMAC-MD5 keyed with NTOWFv2 over the
/// server challenge and the blob, followed by the blob itself.
fn ntlmv2_response(
    response_key: &[u8; 16],
    server_challenge: &[u8; 8],
    client_challenge: &[u8; 8],
    timestamp: u64,
    target_info: &[u8],
) -> Vec<u8> {
    let mut blob = Vec::with_capacity(28 + target_info.len() + 4);
    blob.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]); // RespType, HiRespType
    blob.extend_from_slice(&[0; 4]); // reserved
    blob.extend_from_slice(&timestamp.to_le_bytes());
    blob.extend_from_slice(client_challenge);
    blob.extend_from_slice(&[0; 4]); // reserved
    blob.extend_from_slice(target_info);
    blob.extend_from_slice(&[0; 4]); // reserved, after the AV pairs

    let mut proof_input = Vec::with_capacity(8 + blob.len());
    proof_input.extend_from_slice(server_challenge);
    proof_input.extend_from_slice(&blob);
    let proof = hmac_md5(response_key, &proof_input);

    let mut response = Vec::with_capacity(16 + blob.len());
    response.extend_from_slice(&proof);
    response.extend_from_slice(&blob);
    response
}

/// Type 1 (NEGOTIATE_MESSAGE): signature, type, flags and the two supplied
/// name security buffers, both empty.
fn ntlm_type1_message() -> Vec<u8> {
    let mut message = Vec::with_capacity(32);
    message.extend_from_slice(b"NTLMSSP\0");
    message.extend_from_slice(&NTLM_MESSAGE_NEGOTIATE.to_le_bytes());
    message.extend_from_slice(&NTLM_TYPE1_FLAGS.to_le_bytes());
    message.extend_from_slice(&[0; 16]);
    message
}

/// A 2-byte length / 2-byte allocated length / 4-byte offset security buffer.
fn ntlm_secbuf(len: usize, offset: usize) -> Option<[u8; 8]> {
    let len = u16::try_from(len).ok()?;
    let offset = u32::try_from(offset).ok()?;
    let mut buffer = [0u8; 8];
    buffer[..2].copy_from_slice(&len.to_le_bytes());
    buffer[2..4].copy_from_slice(&len.to_le_bytes());
    buffer[4..].copy_from_slice(&offset.to_le_bytes());
    Some(buffer)
}

fn ntlm_string(value: &str, unicode: bool) -> Vec<u8> {
    if unicode {
        utf16le(value)
    } else {
        value.as_bytes().to_vec()
    }
}

/// Type 3 (AUTHENTICATE_MESSAGE): six security buffers, flags, then the
/// payload. No version, MIC or session key is sent: the scanner only needs the
/// response validated, not a session key.
fn ntlm_type3_message(
    user: &str,
    domain: &str,
    workstation: &str,
    lm_response: &[u8],
    nt_response: &[u8],
    flags: u32,
) -> Option<Vec<u8>> {
    let unicode = flags & NTLM_NEGOTIATE_UNICODE != 0;
    let domain_raw = ntlm_string(domain, unicode);
    let user_raw = ntlm_string(user, unicode);
    let workstation_raw = ntlm_string(workstation, unicode);

    let fields: [&[u8]; 5] = [
        lm_response,
        nt_response,
        &domain_raw,
        &user_raw,
        &workstation_raw,
    ];

    let mut message = Vec::with_capacity(
        NTLM_TYPE3_HEADER_LEN + fields.iter().map(|field| field.len()).sum::<usize>(),
    );
    message.extend_from_slice(b"NTLMSSP\0");
    message.extend_from_slice(&NTLM_MESSAGE_AUTHENTICATE.to_le_bytes());
    let mut offset = NTLM_TYPE3_HEADER_LEN;
    for field in fields {
        message.extend_from_slice(&ntlm_secbuf(field.len(), offset)?);
        offset = offset.checked_add(field.len())?;
    }
    message.extend_from_slice(&ntlm_secbuf(0, offset)?); // no session key
    message.extend_from_slice(&flags.to_le_bytes());
    if message.len() != NTLM_TYPE3_HEADER_LEN {
        return None;
    }
    for field in fields {
        message.extend_from_slice(field);
    }
    Some(message)
}

/// BASE64 token for an `Authorization: NTLM ...` header.
fn ntlm_authorization(message: &[u8]) -> String {
    format!("NTLM {}", BASE64.encode(message))
}

/// Split a username for NTLM only: `DOMAIN\user` or `user@domain`. A plain
/// user keeps an empty domain and adopts the server's target name, which is
/// what Windows does for local accounts.
fn ntlm_identity(raw: &str) -> (String, String) {
    if let Some((domain, user)) = raw.split_once('\\') {
        if !domain.is_empty() && !user.is_empty() {
            return (domain.to_string(), user.to_string());
        }
    }
    if let Some((user, domain)) = raw.rsplit_once('@') {
        if !user.is_empty() && !domain.is_empty() {
            return (domain.to_string(), user.to_string());
        }
    }
    (String::new(), raw.to_string())
}

/// Fields of a Type 2 (CHALLENGE_MESSAGE) token that NTLMv2 needs.
#[derive(Debug, Clone)]
struct NtlmChallenge {
    flags: u32,
    server_challenge: [u8; 8],
    target_name: String,
    target_info: Vec<u8>,
}

fn read_u16(buf: &[u8], at: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32(buf: &[u8], at: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Resolve a security buffer to the bytes it points at, rejecting lengths and
/// offsets that fall outside the message.
fn read_secbuf(buf: &[u8], at: usize) -> Option<&[u8]> {
    let len = usize::from(read_u16(buf, at)?);
    let offset = usize::try_from(read_u32(buf, at.checked_add(4)?)?).ok()?;
    buf.get(offset..offset.checked_add(len)?)
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let (pairs, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    String::from_utf16_lossy(&units)
}

/// Parse a Type 2 token. Truncated or mislabelled tokens are rejected rather
/// than guessed at; out-of-range target fields degrade to empty values.
fn parse_ntlm_challenge(token: &[u8]) -> Option<NtlmChallenge> {
    if !token.starts_with(b"NTLMSSP\0") || read_u32(token, 8)? != 2 {
        return None;
    }
    let flags = read_u32(token, 20)?;
    let server_challenge: [u8; 8] = token.get(24..32)?.try_into().ok()?;
    let target_name_bytes = read_secbuf(token, 12).unwrap_or(&[]);
    let target_info = read_secbuf(token, 40).unwrap_or(&[]).to_vec();
    let target_name = if flags & NTLM_NEGOTIATE_UNICODE != 0 {
        decode_utf16le(target_name_bytes)
    } else {
        String::from_utf8_lossy(target_name_bytes).into_owned()
    };
    Some(NtlmChallenge {
        flags,
        server_challenge,
        target_name,
        target_info,
    })
}

/// Build a Digest Authorization header, or `None` when the challenge cannot be
/// answered (missing nonce, or only qop=auth-int which is not implemented).
fn digest_authorization(
    challenge: &Challenge,
    user: &str,
    password: &str,
    method: &str,
    uri: &str,
) -> Option<String> {
    let nonce = challenge.param("nonce")?.to_string();
    let realm = challenge.param("realm").unwrap_or("").to_string();
    let algorithm = challenge.param("algorithm").unwrap_or("MD5").to_string();
    let md5_sess = algorithm.eq_ignore_ascii_case("MD5-sess");
    let qop = match challenge.param("qop") {
        None => None,
        Some(list) => {
            if !list
                .split(',')
                .any(|q| q.trim().eq_ignore_ascii_case("auth"))
            {
                return None;
            }
            Some("auth")
        }
    };
    let cnonce = random_hex(16);
    let nc = "00000001";
    let response = digest_response(&DigestRequest {
        user,
        realm: &realm,
        password,
        method,
        uri,
        nonce: &nonce,
        qop,
        nc,
        cnonce: &cnonce,
        md5_sess,
    });

    let mut header = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\"",
        quote_header_value(user),
        quote_header_value(&realm),
        quote_header_value(&nonce),
        quote_header_value(uri),
        response
    );
    if let Some(qop) = qop {
        header.push_str(&format!(
            ", qop={qop}, nc={nc}, cnonce=\"{}\"",
            quote_header_value(&cnonce)
        ));
    }
    if let Some(opaque) = challenge.param("opaque") {
        header.push_str(&format!(", opaque=\"{}\"", quote_header_value(opaque)));
    }
    if !algorithm.is_empty() {
        header.push_str(&format!(", algorithm={algorithm}"));
    }
    Some(header)
}

/// Candidate URIs that commonly answer 401. Nikto's auth hook is driven by the
/// 401s its test corpus happens to produce; a small fixed probe set keeps this
/// module self-contained without firing hundreds of requests.
fn realm_probe_uris(ctx: &Ctx<'_>) -> Vec<String> {
    let mut uris = vec!["/".to_string()];
    if let Some(admin) = ctx.db.variables.get("@ADMIN") {
        uris.extend(admin.split_whitespace().take(3).map(str::to_string));
    }
    uris.extend(ctx.cgidirs.split_whitespace().take(2).map(str::to_string));
    for path in [
        "/manager/html",
        "/server-status",
        "/secure/",
        "/private/",
        "/.htaccess",
    ] {
        uris.push(path.to_string());
    }
    let mut seen = HashSet::new();
    uris.retain(|uri| seen.insert(uri.to_ascii_lowercase()));
    uris
}

/// `-Plugins ...,-auth` disables this module. Only negation matters here: the
/// module is already opt-in through `-id`.
fn plugin_disabled(list: Option<&str>, name: &str) -> bool {
    let Some(list) = list else { return false };
    list.split([',', ';']).any(|token| {
        let token = token.trim();
        let Some(rest) = token.strip_prefix('-') else {
            return false;
        };
        let plugin = rest.split(['(', ':', '=']).next().unwrap_or("").trim();
        plugin.eq_ignore_ascii_case(name)
    })
}

/// Finding for an accepted credential. Basic, Digest and NTLM all report
/// through this so the row IDs and wording stay identical.
fn success_item(credential: &Credential, realm: &str, uri: &str) -> Item {
    let message = if credential.cli {
        format!("Successfully authenticated to realm '{realm}' with user-supplied credentials.")
    } else if credential.id.is_empty() && credential.password.is_empty() {
        format!(
            "Blank credentials found at {uri}, {}: {}.",
            credential.realm, credential.message
        )
    } else {
        format!(
            "{uri}: Default account found for '{realm}' at (ID '{}', PW '{}'). {}.",
            credential.id, credential.password, credential.message
        )
    };
    let references = if credential.cli { "" } else { "CWE-16" };
    Item::new(&credential.nikto_id, "GET", uri, message, references)
}

/// Send a Type 1 message and return the base64 Type 2 challenge from the 401.
async fn ntlm_negotiate(ctx: &Ctx<'_>, uri: &str, attempts: &mut usize) -> Option<String> {
    if *attempts >= MAX_ATTEMPTS {
        return None;
    }
    *attempts += 1;
    let headers = [(
        "authorization".to_string(),
        ntlm_authorization(&ntlm_type1_message()),
    )];
    let response = ctx.request("GET", uri, &headers, "").await?;
    response
        .header("www-authenticate")
        .and_then(ntlm_offer)
        .and_then(NtlmOffer::token)
}

/// Try one NTLM credential against a Type 2 challenge. `pending` holds the
/// most recent challenge advertised by the server; a failed Type 3 attempt
/// leaves its replacement there so the next credential reuses the connection
/// state instead of renegotiating.
async fn ntlm_attempt(
    ctx: &Ctx<'_>,
    uri: &str,
    realm: &str,
    pending: &mut Option<String>,
    credential: &Credential,
    attempts: &mut usize,
) -> Option<Item> {
    // Use the challenge left by the previous exchange when it still parses;
    // otherwise negotiate a fresh one (bare `NTLM`, stale or malformed token).
    let challenge = pending
        .take()
        .and_then(|token| decode_base64_token(&token))
        .and_then(|raw| parse_ntlm_challenge(&raw));
    let challenge = match challenge {
        Some(challenge) => challenge,
        None => {
            let token = ntlm_negotiate(ctx, uri, attempts).await?;
            let raw = decode_base64_token(&token)?;
            parse_ntlm_challenge(&raw)?
        }
    };

    let (mut domain, user) = ntlm_identity(&credential.id);
    if domain.is_empty() && !challenge.target_name.is_empty() {
        domain = challenge.target_name.clone();
    }

    let client_challenge = random_bytes::<8>();
    let timestamp = target_info_timestamp(&challenge.target_info).unwrap_or_else(filetime_now);
    let target_info = ntlmv2_target_info(&challenge.target_info);
    let nt_response = ntlmv2_response(
        &ntlmv2_hash(&user, &domain, &credential.password),
        &challenge.server_challenge,
        &client_challenge,
        timestamp,
        &target_info,
    );
    // The LM response carries no proof for NTLMv2: servers validate the NT
    // response, so 24 zero bytes are sent rather than an LMv2 HMAC.
    let lm_response = [0u8; 24];
    let flags = challenge.flags & NTLM_TYPE1_FLAGS;
    if flags & NTLM_NEGOTIATE_NTLM == 0 {
        return None;
    }
    let message = ntlm_type3_message(
        &user,
        &domain,
        NTLM_WORKSTATION,
        &lm_response,
        &nt_response,
        flags,
    )?;

    if *attempts >= MAX_ATTEMPTS {
        return None;
    }
    *attempts += 1;
    let headers = [("authorization".to_string(), ntlm_authorization(&message))];
    let response = ctx.request("GET", uri, &headers, "").await?;
    if matches!(response.status, 401 | 403 | 500) {
        *pending = response
            .header("www-authenticate")
            .and_then(ntlm_offer)
            .and_then(NtlmOffer::token);
        return None;
    }
    Some(success_item(credential, realm, uri))
}

/// Scan a target with the operator's `-id` credentials against every realm
/// advertised by a 401 response.
pub async fn scan(ctx: &Ctx<'_>) -> Vec<Item> {
    if plugin_disabled(ctx.opts.plugins.as_deref(), "auth") {
        return Vec::new();
    }
    let Some(raw_credentials) = ctx.opts.auth.as_deref() else {
        return Vec::new();
    };
    let mut credentials = parse_cli_credentials(raw_credentials);
    if credentials.is_empty() {
        return Vec::new();
    }
    credentials.extend(load_realms(ctx.db_dir));

    let mut items = Vec::new();
    let mut seen_realms: HashSet<String> = HashSet::new();
    let mut checked: HashSet<usize> = HashSet::new();
    let mut attempts = 0usize;
    for uri in realm_probe_uris(ctx).into_iter().take(MAX_REALM_PROBES) {
        if attempts >= MAX_ATTEMPTS {
            break;
        }
        let Some(response) = ctx.get(&uri).await else {
            continue;
        };
        if response.status != 401 {
            continue;
        }
        let Some(raw_auth) = response.header("www-authenticate") else {
            continue;
        };
        if raw_auth.trim().is_empty() {
            continue;
        }

        let challenge = parse_challenge(raw_auth);
        let (scheme, realm) = challenge_scheme_realm(raw_auth);
        let realm_key = format!("{scheme}\u{0}{}", realm.to_ascii_lowercase());
        if !seen_realms.insert(realm_key) {
            continue;
        }

        items.push(Item::new(
            CLI_ID,
            "GET",
            &uri,
            format!(
                "{uri} - Requires Authentication for realm '{realm}' ({scheme} authentication)"
            ),
            "",
        ));

        if scheme == "ntlm" {
            // A bare offer needs a Type 1 round trip; a token can go straight
            // into a Type 3 message. Either way the challenge is reused across
            // credentials, as a browser does.
            let mut pending = ntlm_offer(raw_auth).and_then(NtlmOffer::token);
            for (index, credential) in credentials.iter().enumerate() {
                if attempts >= MAX_ATTEMPTS {
                    break;
                }
                if checked.contains(&index) || !realm_matches(&credential.realm, &realm) {
                    continue;
                }
                if let Some(item) =
                    ntlm_attempt(ctx, &uri, &realm, &mut pending, credential, &mut attempts).await
                {
                    checked.insert(index);
                    items.push(item);
                    break;
                }
            }
            continue;
        }

        for (index, credential) in credentials.iter().enumerate() {
            if attempts >= MAX_ATTEMPTS {
                break;
            }
            if checked.contains(&index) || !realm_matches(&credential.realm, &realm) {
                continue;
            }
            // Nikto falls back to Basic for unknown schemes, which is also the
            // only sensible guess for a bare realm.
            let authorization = if scheme == "digest" {
                digest_authorization(
                    &challenge,
                    &credential.id,
                    &credential.password,
                    "GET",
                    &uri,
                )
            } else {
                Some(basic_authorization(&credential.id, &credential.password))
            };
            let Some(value) = authorization else {
                continue;
            };

            attempts += 1;
            let headers = [("authorization".to_string(), value)];
            let Some(result) = ctx.request("GET", &uri, &headers, "").await else {
                continue;
            };
            // Same acceptance test as nikto_auth: any non-401/403/500 answer
            // means the credentials were accepted.
            if matches!(result.status, 401 | 403 | 500) {
                continue;
            }

            checked.insert(index);
            items.push(success_item(credential, &realm, &uri));
            // One accepted credential per realm is enough, like the Perl loop.
            break;
        }
    }

    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_matches_rfc2617_example() {
        // RFC 2617 section 3.5: Mufasa / Circle Of Life, qop=auth.
        let response = digest_response(&DigestRequest {
            user: "Mufasa",
            realm: "testrealm@host.com",
            password: "Circle Of Life",
            method: "GET",
            uri: "/dir/index.html",
            nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            qop: Some("auth"),
            nc: "00000001",
            cnonce: "0a4f113b",
            md5_sess: false,
        });
        assert_eq!(response, "6629fae49393a05397450978507c4ef1");
    }

    #[test]
    fn digest_without_qop_uses_rfc2069_form() {
        // HA1 = md5("u:r:p"), HA2 = md5("GET:/"), response = md5(HA1:nonce:HA2).
        let response = digest_response(&DigestRequest {
            user: "u",
            realm: "r",
            password: "p",
            method: "GET",
            uri: "/",
            nonce: "abc",
            qop: None,
            nc: "00000001",
            cnonce: "deadbeef",
            md5_sess: false,
        });
        let ha1 = md5_hex("u:r:p");
        let ha2 = md5_hex("GET:/");
        assert_eq!(response, md5_hex(&format!("{ha1}:abc:{ha2}")));
    }

    #[test]
    fn basic_challenge_is_parsed() {
        let challenge = parse_challenge(r#"Basic realm="Restricted Area""#);
        assert_eq!(challenge.scheme, "basic");
        assert_eq!(challenge.realm, "Restricted Area");
    }

    #[test]
    fn digest_challenge_keeps_nonce_and_qop() {
        let challenge = parse_challenge(
            r#"Digest realm="x", nonce="n1", qop="auth,auth-int", opaque="abc", algorithm=MD5"#,
        );
        assert_eq!(challenge.scheme, "digest");
        assert_eq!(challenge.realm, "x");
        assert_eq!(challenge.param("nonce"), Some("n1"));
        assert_eq!(challenge.param("opaque"), Some("abc"));
        assert_eq!(challenge.param("algorithm"), Some("MD5"));
    }

    #[test]
    fn header_without_scheme_defaults_to_basic_realm() {
        let challenge = parse_challenge(r#"realm="x""#);
        assert_eq!(challenge.scheme, "");
        assert_eq!(challenge.realm, "x");
    }

    #[test]
    fn cli_credentials_split_on_semicolon() {
        let creds = parse_cli_credentials("admin:secret;root:toor:Tomcat");
        assert_eq!(creds.len(), 2);
        assert_eq!(creds[0].id, "admin");
        assert_eq!(creds[0].password, "secret");
        assert_eq!(creds[0].realm, "@ANY");
        assert_eq!(creds[1].realm, "Tomcat");
        assert!(creds.iter().all(|c| c.cli && c.nikto_id == CLI_ID));
    }

    #[test]
    fn realm_patterns_match_case_insensitively() {
        assert!(realm_matches("@ANY", "anything"));
        assert!(realm_matches("Tomcat", "Apache Tomcat Manager"));
        assert!(!realm_matches("Tomcat", "Apache Manager"));
    }

    #[test]
    fn negative_plugin_entry_disables_auth() {
        assert!(plugin_disabled(Some("springboot,-auth"), "auth"));
        assert!(!plugin_disabled(Some("springboot,+auth"), "auth"));
        assert!(!plugin_disabled(Some("-tests"), "auth"));
        assert!(!plugin_disabled(None, "auth"));
    }

    fn unhex(value: &str) -> Vec<u8> {
        assert!(
            value.len().is_multiple_of(2),
            "hex strings have an even length"
        );
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).expect("hex digit"))
            .collect()
    }

    fn hex_bytes(value: &[u8]) -> String {
        value.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Synthetic Type 2 token with no VERSION field: the payload starts at 48.
    fn type2_token(target_name: &[u8], target_info: &[u8], flags: u32) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(b"NTLMSSP\0");
        message.extend_from_slice(&2u32.to_le_bytes());
        message.extend_from_slice(&ntlm_secbuf(target_name.len(), 48).expect("name buffer"));
        message.extend_from_slice(&flags.to_le_bytes());
        message.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        message.extend_from_slice(&[0u8; 8]);
        let info_offset = 48 + target_name.len();
        message
            .extend_from_slice(&ntlm_secbuf(target_info.len(), info_offset).expect("info buffer"));
        message.extend_from_slice(target_name);
        message.extend_from_slice(target_info);
        message
    }

    #[test]
    fn ntlm_hash_matches_published_vectors() {
        // MS-NLMP 4.2.2.1.2: NTOWFv1 is MD4 over the UTF-16LE password.
        assert_eq!(
            hex_bytes(&ntlm_hash("")),
            "31d6cfe0d16ae931b73c59d7e0c089c0"
        );
        assert_eq!(
            hex_bytes(&ntlm_hash("Password")),
            "a4f49c406510bdcab6824ee7c30fd852"
        );
    }

    #[test]
    fn ntlmv2_hash_matches_ms_nlmp_4_2_4() {
        // MS-NLMP 4.2.4.1.1: NTOWFv2("Password", "User", "Domain").
        assert_eq!(
            hex_bytes(&ntlmv2_hash("User", "Domain", "Password")),
            "0c868a403bfd7a93a3001ef22ef02e3f"
        );
    }

    #[test]
    fn ntlmv2_response_matches_ms_nlmp_4_2_4() {
        // MS-NLMP 4.2.4.1.3 and 4.2.4.2.2: the documented server challenge,
        // client challenge, zero timestamp and Domain/Server AV pairs.
        let target_info = unhex(concat!(
            "02000c0044006f006d00610069006e00",
            "01000c00530065007200760065007200",
            "00000000",
        ));
        let response = ntlmv2_response(
            &ntlmv2_hash("User", "Domain", "Password"),
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            &[0xaa; 8],
            0,
            &target_info,
        );
        let expected = concat!(
            "68cd0ab851e51c96aabc927bebef6a1c",
            "01010000000000000000000000000000",
            "aaaaaaaaaaaaaaaa",
            "00000000",
            "02000c0044006f006d00610069006e00",
            "01000c00530065007200760065007200",
            "00000000",
            "00000000",
        );
        assert_eq!(hex_bytes(&response), expected);
    }

    #[test]
    fn ntlmv2_response_is_deterministic_for_fixed_inputs() {
        let key = ntlmv2_hash("User", "Domain", "Password");
        let first = ntlmv2_response(&key, &[7; 8], &[9; 8], 42, &[0, 0, 0, 0]);
        let second = ntlmv2_response(&key, &[7; 8], &[9; 8], 42, &[0, 0, 0, 0]);
        assert_eq!(first, second);
        assert_ne!(
            first,
            ntlmv2_response(&key, &[8; 8], &[9; 8], 42, &[0, 0, 0, 0])
        );
    }

    #[test]
    fn type1_message_is_a_32_byte_negotiate() {
        let message = ntlm_type1_message();
        assert_eq!(message.len(), 32);
        assert_eq!(&message[..8], b"NTLMSSP\0");
        assert_eq!(read_u32(&message, 8), Some(1));
        assert_eq!(read_u32(&message, 12), Some(NTLM_TYPE1_FLAGS));
        // Both supplied-name security buffers are empty; MS-NLMP leaves the
        // offset of an empty buffer at zero.
        assert_eq!(read_u16(&message, 16), Some(0));
        assert_eq!(read_u32(&message, 20), Some(0));
        assert_eq!(read_u16(&message, 24), Some(0));
        assert_eq!(read_u32(&message, 28), Some(0));
    }

    #[test]
    fn type3_message_places_payload_after_the_64_byte_header() {
        let lm = [0u8; 24];
        let nt = [0x5au8; 48];
        let flags = NTLM_NEGOTIATE_UNICODE | NTLM_NEGOTIATE_NTLM;
        let message = ntlm_type3_message("User", "Domain", "WORKSTATION", &lm, &nt, flags)
            .expect("type 3 message");

        let domain = utf16le("Domain");
        let user = utf16le("User");
        let workstation = utf16le("WORKSTATION");
        let payload_end = 64 + lm.len() + nt.len() + domain.len() + user.len() + workstation.len();
        assert_eq!(&message[..8], b"NTLMSSP\0");
        assert_eq!(read_u32(&message, 8), Some(3));
        assert_eq!(message.len(), payload_end);

        assert_eq!(read_u16(&message, 12), Some(lm.len() as u16));
        assert_eq!(read_u32(&message, 16), Some(64));
        assert_eq!(read_u16(&message, 20), Some(nt.len() as u16));
        assert_eq!(read_u32(&message, 24), Some(88));
        assert_eq!(read_u16(&message, 28), Some(domain.len() as u16));
        assert_eq!(read_u32(&message, 32), Some(136));
        assert_eq!(read_u16(&message, 36), Some(user.len() as u16));
        assert_eq!(read_u32(&message, 40), Some(148));
        assert_eq!(read_u16(&message, 44), Some(workstation.len() as u16));
        assert_eq!(read_u32(&message, 48), Some(156));
        assert_eq!(read_u16(&message, 52), Some(0)); // no session key
        assert_eq!(read_u32(&message, 56), Some(payload_end as u32));
        assert_eq!(read_u32(&message, 60), Some(flags));

        assert_eq!(&message[64..88], &lm);
        assert_eq!(&message[88..136], &nt);
        assert_eq!(&message[136..148], domain.as_slice());
        assert_eq!(&message[148..156], user.as_slice());
        assert_eq!(&message[156..], workstation.as_slice());

        // The Authorization header carries the token base64-encoded.
        let header = ntlm_authorization(&message);
        let token = header.strip_prefix("NTLM ").expect("NTLM scheme");
        assert_eq!(BASE64.decode(token).expect("base64"), message);
    }

    #[test]
    fn oversized_ntlm_fields_are_rejected() {
        assert!(ntlm_secbuf(usize::from(u16::MAX) + 1, 0).is_none());
        let user = "u".repeat(usize::from(u16::MAX) + 1);
        assert!(ntlm_type3_message(&user, "", "", &[], &[], 0).is_none());
    }

    #[test]
    fn type2_challenge_parsing_reads_challenge_target_and_info() {
        let target_name = utf16le("Domain");
        let target_info = unhex(concat!("02000c0044006f006d00610069006e00", "00000000",));
        let token = type2_token(&target_name, &target_info, 0x0000_8205);
        let challenge = parse_ntlm_challenge(&token).expect("challenge");

        assert_eq!(challenge.flags, 0x0000_8205);
        assert_eq!(challenge.server_challenge, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(challenge.target_name, "Domain");
        assert_eq!(challenge.target_info, target_info);
    }

    #[test]
    fn malformed_type2_tokens_are_rejected_without_panicking() {
        assert!(parse_ntlm_challenge(&[]).is_none());
        assert!(parse_ntlm_challenge(b"NTLMSSP\0").is_none());
        assert!(parse_ntlm_challenge(&ntlm_type1_message()).is_none());

        let token = type2_token(b"Domain", b"", 0);
        for len in 0..token.len() {
            let _ = parse_ntlm_challenge(&token[..len]);
        }

        // A security buffer pointing outside the message degrades to an empty
        // value instead of reading out of bounds.
        let mut bad_offsets = type2_token(b"Domain", b"", 0);
        bad_offsets[16..20].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        let challenge = parse_ntlm_challenge(&bad_offsets).expect("tolerant parse");
        assert!(challenge.target_name.is_empty());
    }

    #[test]
    fn ntlm_offers_are_found_in_combined_headers() {
        assert_eq!(ntlm_offer("NTLM"), Some(NtlmOffer::Bare));
        assert_eq!(
            ntlm_offer("NTLM TlRMTVNTUAACAAAA"),
            Some(NtlmOffer::Token("TlRMTVNTUAACAAAA".to_string()))
        );
        assert_eq!(
            ntlm_offer("Negotiate, NTLM TlRMTVNTUAACAAAA"),
            Some(NtlmOffer::Token("TlRMTVNTUAACAAAA".to_string()))
        );
        assert_eq!(ntlm_offer("negotiate"), None);
        assert_eq!(ntlm_offer("NTLMfoo"), None);
        // A quoted realm that happens to spell NTLM is not an NTLM offer.
        assert_eq!(ntlm_offer(r#"Basic realm="NTLM""#), None);
    }

    #[test]
    fn ntlm_token_from_header_decodes() {
        let message = type2_token(b"Domain", b"", 0);
        let header = format!("Negotiate, NTLM {}", BASE64.encode(&message));
        let token = ntlm_offer(&header)
            .and_then(NtlmOffer::token)
            .expect("token");
        assert_eq!(decode_base64_token(&token).expect("base64"), message);

        // Padding is optional on the wire.
        let unpadded = BASE64.encode(&message);
        let unpadded = unpadded.trim_end_matches('=');
        assert_eq!(
            decode_base64_token(unpadded).expect("unpadded base64"),
            message
        );
    }

    #[test]
    fn ntlm_wins_over_unsupported_negotiate_but_not_over_basic() {
        assert_eq!(
            challenge_scheme_realm("Negotiate, NTLM TlRMTVNTUAACAAAA"),
            ("ntlm".to_string(), "ntlm".to_string())
        );
        assert_eq!(
            challenge_scheme_realm("NTLM"),
            ("ntlm".to_string(), "ntlm".to_string())
        );
        assert_eq!(
            challenge_scheme_realm(r#"Basic realm="Tomcat""#),
            ("basic".to_string(), "Tomcat".to_string())
        );
        assert_eq!(
            challenge_scheme_realm(r#"Digest realm="x", nonce="n""#),
            ("digest".to_string(), "x".to_string())
        );
    }

    #[test]
    fn ntlm_identity_splits_domain_prefixes() {
        assert_eq!(
            ntlm_identity(r"DOMAIN\admin"),
            ("DOMAIN".to_string(), "admin".to_string())
        );
        assert_eq!(
            ntlm_identity("admin@example.com"),
            ("example.com".to_string(), "admin".to_string())
        );
        assert_eq!(
            ntlm_identity("administrator"),
            (String::new(), "administrator".to_string())
        );
    }

    #[test]
    fn target_info_is_terminated_and_timestamps_are_found() {
        let pairs = unhex(concat!("02000c0044006f006d00610069006e00", "00000000",));
        // Already terminated: unchanged.
        assert_eq!(ntlmv2_target_info(&pairs), pairs);
        // Missing terminator: exactly one is added.
        let unterminated = unhex("02000c0044006f006d00610069006e00");
        let terminated = ntlmv2_target_info(&unterminated);
        assert_eq!(terminated.len(), unterminated.len() + 4);
        assert!(terminated.ends_with(&[0, 0, 0, 0]));
        // Empty target info still yields the EOL pair.
        assert_eq!(ntlmv2_target_info(&[]), vec![0, 0, 0, 0]);

        // MsvAvTimestamp (id 7) is echoed to avoid clock-skew rejections.
        let with_timestamp = unhex(concat!("07000800123456789abcdef0", "00000000"));
        assert_eq!(
            target_info_timestamp(&with_timestamp),
            Some(0xf0de_bc9a_7856_3412)
        );
        assert_eq!(target_info_timestamp(&pairs), None);
    }

    #[test]
    fn filetime_now_is_a_plausible_windows_timestamp() {
        // 2020-01-01T00:00:00Z in FILETIME ticks.
        assert!(filetime_now() > 132_223_104_000_000_000);
    }
}
