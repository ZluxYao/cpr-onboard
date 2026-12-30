//! RFC 6238 HMAC-SHA1 TOTP generator (6-digit, 30s period) for Team 2FA secrets.

use ring::hmac;
use url::Url;

pub const TOTP_PERIOD_SECS: u64 = 30;

/// Extracts a normalized Base32 secret from either a raw secret string (allowing
/// spaces/hyphens/lowercase) or an `otpauth://totp/...?...secret=XXXX` URI.
pub fn normalize_totp_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth://")
        && let Ok(parsed) = Url::parse(trimmed)
        && let Some((_, val)) = parsed
            .query_pairs()
            .find(|(k, _)| k.eq_ignore_ascii_case("secret"))
    {
        return val
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();
    }
    trimmed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn decode_base32(input: &str) -> Option<Vec<u8>> {
    let clean = input.trim_end_matches('=');
    if clean.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    for b in clean.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a',
            b'2'..=b'7' => (b - b'2') + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Generates `(6-digit code, remaining seconds in current 30s window)`.
pub fn generate_totp(raw_secret: &str, now_secs: u64) -> Option<(String, u64)> {
    let normalized = normalize_totp_secret(raw_secret);
    let key_bytes = decode_base32(&normalized)?;
    let counter = now_secs / TOTP_PERIOD_SECS;
    let remaining = TOTP_PERIOD_SECS - (now_secs % TOTP_PERIOD_SECS);
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key_bytes);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let digest = tag.as_ref();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let code = format!("{:06}", binary % 1_000_000);
    Some((code, remaining))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vector_matches_and_parses_otpauth_uri() {
        // RFC 6238 test secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        // At t = 59s, SHA-1 8-digit value is 94287082 -> 6-digit value is 287082, remaining 1s.
        let secret = "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ";
        let (code, rem) = generate_totp(secret, 59).unwrap();
        assert_eq!(code, "287082");
        assert_eq!(rem, 1);

        let uri = "otpauth://totp/OpenAI:test@example.com?secret=gezd-gnbv-gy3t-qojq-gezd-gnbv-gy3t-qojq&issuer=OpenAI";
        assert_eq!(
            normalize_totp_secret(uri),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        let (code2, _) = generate_totp(uri, 59).unwrap();
        assert_eq!(code2, "287082");
    }
}
