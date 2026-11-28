use anyhow::{bail, Result};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha1::Sha1;
use sha2::{Sha256, Sha512};

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub fn label(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TotpConfig {
    pub digits: u8,
    pub period: u16,
    pub algorithm: TotpAlgorithm,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TotpCode {
    pub value: String,
    pub valid_for_seconds: u64,
    pub counter: u64,
}

pub fn generate_secret() -> String {
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

pub fn generate(secret_base32: &str, unix_seconds: u64, config: TotpConfig) -> Result<TotpCode> {
    validate_config(config)?;
    let secret = base32_decode(secret_base32)?;
    if secret.len() < 10 {
        bail!("TOTP secret must decode to at least 10 bytes");
    }
    let period = u64::from(config.period);
    let counter = unix_seconds / period;
    let mut message = [0u8; 8];
    message.copy_from_slice(&counter.to_be_bytes());
    let digest = match config.algorithm {
        TotpAlgorithm::Sha1 => sign::<Hmac<Sha1>>(&secret, &message)?,
        TotpAlgorithm::Sha256 => sign::<Hmac<Sha256>>(&secret, &message)?,
        TotpAlgorithm::Sha512 => sign::<Hmac<Sha512>>(&secret, &message)?,
    };
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let selected = digest
        .get(offset..offset + 4)
        .ok_or_else(|| anyhow::anyhow!("HMAC result is too short for dynamic truncation"))?;
    let binary =
        u32::from_be_bytes([selected[0], selected[1], selected[2], selected[3]]) & 0x7fff_ffff;
    let modulus = 10u32.pow(u32::from(config.digits));
    let value = format!(
        "{:0width$}",
        binary % modulus,
        width = usize::from(config.digits)
    );
    let valid_for_seconds = period - (unix_seconds % period);
    Ok(TotpCode {
        value,
        valid_for_seconds,
        counter,
    })
}

pub fn verify(
    secret_base32: &str,
    candidate: &str,
    unix_seconds: u64,
    config: TotpConfig,
    allowed_drift_steps: u8,
) -> Result<bool> {
    validate_config(config)?;
    if candidate.len() != usize::from(config.digits)
        || !candidate.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Ok(false);
    }
    let step = u64::from(config.period);
    let current = unix_seconds / step;
    let drift = u64::from(allowed_drift_steps.min(5));
    for counter in current.saturating_sub(drift)..=current.saturating_add(drift) {
        let timestamp = counter.saturating_mul(step);
        let generated = generate(secret_base32, timestamp, config)?;
        if generated.value.as_bytes() == candidate.as_bytes() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn provisioning_uri(
    secret_base32: &str,
    account: &str,
    issuer: &str,
    config: TotpConfig,
) -> Result<String> {
    validate_config(config)?;
    base32_decode(secret_base32)?;
    if account.trim().is_empty() || issuer.trim().is_empty() {
        bail!("account and issuer are required for a provisioning URI");
    }
    let label = format!("{}:{}", issuer.trim(), account.trim());
    Ok(format!(
        "otpauth://totp/{}?secret={}&issuer={}&algorithm={}&digits={}&period={}",
        percent_encode(&label),
        percent_encode(secret_base32.trim()),
        percent_encode(issuer.trim()),
        config.algorithm.label(),
        config.digits,
        config.period
    ))
}

pub fn base32_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut output = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in input {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = ((accumulator >> bits) & 0x1f) as usize;
            output.push(BASE32_ALPHABET[index] as char);
        }
    }
    if bits > 0 {
        let index = ((accumulator << (5 - bits)) & 0x1f) as usize;
        output.push(BASE32_ALPHABET[index] as char);
    }
    output
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len() * 5 / 8);
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    let mut saw_padding = false;
    for byte in input.bytes() {
        if byte.is_ascii_whitespace() || byte == b'-' {
            continue;
        }
        if byte == b'=' {
            saw_padding = true;
            continue;
        }
        if saw_padding {
            bail!("invalid Base32 data appears after padding");
        }
        let upper = byte.to_ascii_uppercase();
        let value = match upper {
            b'A'..=b'Z' => upper - b'A',
            b'2'..=b'7' => upper - b'2' + 26,
            _ => bail!("invalid Base32 character"),
        };
        accumulator = (accumulator << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
        }
    }
    if bits >= 5 {
        bail!("invalid Base32 bit length");
    }
    if bits > 0 && accumulator & ((1u32 << bits) - 1) != 0 {
        bail!("non-zero trailing Base32 padding bits");
    }
    Ok(output)
}

fn validate_config(config: TotpConfig) -> Result<()> {
    if !(6..=8).contains(&config.digits) {
        bail!("TOTP digits must be between 6 and 8");
    }
    if !(15..=120).contains(&config.period) {
        bail!("TOTP period must be between 15 and 120 seconds");
    }
    Ok(())
}

fn sign<M: Mac + hmac::digest::KeyInit>(key: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let mut mac =
        <M as Mac>::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid TOTP key"))?;
    mac.update(message);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push_str(&format!("{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(input: &[u8]) -> String {
        base32_encode(input)
    }

    #[test]
    fn sha1_rfc_vector_matches() {
        let config = TotpConfig {
            digits: 8,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        };
        let actual = generate(&secret(b"12345678901234567890"), 59, config).unwrap();
        assert_eq!(actual.value, "94287082");
    }

    #[test]
    fn sha256_rfc_vector_matches() {
        let config = TotpConfig {
            digits: 8,
            period: 30,
            algorithm: TotpAlgorithm::Sha256,
        };
        let actual = generate(&secret(b"12345678901234567890123456789012"), 59, config).unwrap();
        assert_eq!(actual.value, "46119246");
    }

    #[test]
    fn sha512_rfc_vector_matches() {
        let config = TotpConfig {
            digits: 8,
            period: 30,
            algorithm: TotpAlgorithm::Sha512,
        };
        let actual = generate(
            &secret(b"1234567890123456789012345678901234567890123456789012345678901234"),
            59,
            config,
        )
        .unwrap();
        assert_eq!(actual.value, "90693936");
    }

    #[test]
    fn counter_and_remaining_lifetime_follow_period_boundaries() {
        let secret = secret(b"12345678901234567890");
        let config = TotpConfig::default();
        assert_eq!(generate(&secret, 29, config).unwrap().valid_for_seconds, 1);
        assert_eq!(generate(&secret, 30, config).unwrap().valid_for_seconds, 30);
        assert_eq!(generate(&secret, 30, config).unwrap().counter, 1);
    }

    #[test]
    fn verifier_accepts_current_and_configured_drift_steps() {
        let key = secret(b"12345678901234567890");
        let config = TotpConfig::default();
        let code = generate(&key, 60, config).unwrap().value;
        assert!(verify(&key, &code, 59, config, 1).unwrap());
        assert!(!verify(&key, &code, 59, config, 0).unwrap());
    }

    #[test]
    fn malformed_or_wrong_width_codes_are_rejected() {
        let key = secret(b"12345678901234567890");
        assert!(!verify(&key, "not-code", 100, TotpConfig::default(), 1).unwrap());
        assert!(generate("not!base32", 100, TotpConfig::default()).is_err());
    }

    #[test]
    fn base32_encoding_and_decoding_round_trip() {
        for bytes in [b"a".as_slice(), b"ab", b"abc", b"12345678901234567890"] {
            assert_eq!(base32_decode(&base32_encode(bytes)).unwrap(), bytes);
        }
    }

    #[test]
    fn provisioning_uri_escapes_label_and_query_values() {
        let key = secret(b"01234567890123456789");
        let uri = provisioning_uri(
            &key,
            "user+test@example.com",
            "Centrion & Co",
            TotpConfig::default(),
        )
        .unwrap();
        assert!(uri.starts_with("otpauth://totp/Centrion%20%26%20Co%3Auser%2Btest%40example.com?"));
        assert!(uri.contains("issuer=Centrion%20%26%20Co"));
    }

    #[test]
    fn random_provisioning_secrets_have_twenty_bytes() {
        let secret = generate_secret();
        assert_eq!(base32_decode(&secret).unwrap().len(), 20);
        assert!(secret
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte)));
    }
}
