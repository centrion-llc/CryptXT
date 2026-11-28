use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use age::secrecy::{ExposeSecret, SecretString};
use age::x25519;
use age::{Decryptor, Encryptor, Identity, Recipient};
use anyhow::{bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const LEGACY_SALT_SIZE: usize = 32;
const LEGACY_NONCE_SIZE: usize = 12;
const LEGACY_HMAC_SIZE: usize = 32;
const LEGACY_TAG_SIZE: usize = 16;
const LEGACY_MIN_SIZE: usize =
    LEGACY_SALT_SIZE + LEGACY_NONCE_SIZE + LEGACY_HMAC_SIZE + LEGACY_TAG_SIZE;
pub const MAX_AGE_IDENTITY_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_AGE_IDENTITIES: usize = 64;
pub const MAX_LEGACY_CIPHERTEXT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PASSPHRASE_BYTES: usize = 4096;

pub fn encrypt<R: Read, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    recipient_keys: &[String],
    passphrase: Option<String>,
    armor: bool,
) -> Result<()> {
    encrypt_with_source(output, recipient_keys, passphrase, armor, |writer| {
        io::copy(input, writer).context("failed while encrypting input stream")?;
        Ok(())
    })
}

pub fn encrypt_with_source<W, F>(
    output: &mut W,
    recipient_keys: &[String],
    passphrase: Option<String>,
    armor: bool,
    write_plaintext: F,
) -> Result<()>
where
    W: Write + ?Sized,
    F: FnOnce(&mut dyn Write) -> Result<()>,
{
    let encryptor = make_encryptor(recipient_keys, passphrase)?;
    if armor {
        let armored =
            age::armor::ArmoredWriter::wrap_output(output, age::armor::Format::AsciiArmor)?;
        let mut writer = encryptor.wrap_output(armored)?;
        write_plaintext(&mut writer)?;
        writer.finish()?.finish()?;
    } else {
        let mut writer = encryptor.wrap_output(output)?;
        write_plaintext(&mut writer)?;
        writer.finish()?;
    }
    Ok(())
}

fn make_encryptor(recipient_keys: &[String], passphrase: Option<String>) -> Result<Encryptor> {
    if recipient_keys.is_empty() {
        let passphrase =
            passphrase.context("a passphrase or at least one recipient is required")?;
        validate_passphrase(&passphrase)?;
        return Ok(Encryptor::with_user_passphrase(SecretString::from(
            passphrase,
        )));
    }
    if passphrase.is_some() {
        bail!("choose either age recipients or a passphrase, not both");
    }
    if recipient_keys.len() > MAX_AGE_IDENTITIES {
        bail!("no more than 64 age recipients may be supplied");
    }
    let mut unique_recipients = std::collections::BTreeSet::new();
    if recipient_keys
        .iter()
        .any(|recipient| !unique_recipients.insert(recipient))
    {
        bail!("recipient list contains a duplicate age key");
    }
    let recipients: Vec<x25519::Recipient> = recipient_keys
        .iter()
        .map(|key| x25519::Recipient::from_str(key).map_err(anyhow::Error::msg))
        .collect::<Result<_>>()?;
    let recipient_refs: Vec<&dyn Recipient> = recipients
        .iter()
        .map(|recipient| recipient as &dyn Recipient)
        .collect();
    Encryptor::with_recipients(recipient_refs.into_iter())
        .context("could not initialize age recipients")
}

pub fn decrypt_auto<R: Read, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    identity_paths: &[PathBuf],
) -> Result<()> {
    decrypt_auto_to(input, identity_paths, |reader| {
        io::copy(reader, output).context("failed while decrypting input stream")?;
        Ok(())
    })
}

pub fn decrypt_with_passphrase<R: Read, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    passphrase: String,
) -> Result<()> {
    decrypt_auto_with_passphrase(input, &[], Some(passphrase), |reader| {
        io::copy(reader, output).context("failed while decrypting passphrase-protected data")?;
        Ok(())
    })
}

pub fn decrypt_auto_to<R, F>(
    input: &mut R,
    identity_paths: &[PathBuf],
    consume_plaintext: F,
) -> Result<()>
where
    R: Read,
    F: FnOnce(&mut dyn Read) -> Result<()>,
{
    decrypt_auto_with_passphrase(input, identity_paths, None, consume_plaintext)
}

fn decrypt_auto_with_passphrase<R, F>(
    input: &mut R,
    identity_paths: &[PathBuf],
    passphrase: Option<String>,
    consume_plaintext: F,
) -> Result<()>
where
    R: Read,
    F: FnOnce(&mut dyn Read) -> Result<()>,
{
    let mut buffered = BufReader::new(input);
    let prefix = buffered.fill_buf()?.to_vec();
    if prefix.starts_with(b"age-encryption.org/v1\n")
        || prefix.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    {
        decrypt_age(&mut buffered, identity_paths, passphrase, consume_plaintext)
    } else {
        decrypt_legacy(&mut buffered, identity_paths, passphrase, consume_plaintext)
    }
}

fn decrypt_age<R: Read, F>(
    input: R,
    identity_paths: &[PathBuf],
    passphrase: Option<String>,
    consume_plaintext: F,
) -> Result<()>
where
    F: FnOnce(&mut dyn Read) -> Result<()>,
{
    let decryptor = Decryptor::new(age::armor::ArmoredReader::new(input))
        .context("recognized age input, but its header is invalid or truncated")?;
    let mut identities = load_age_identities(identity_paths)?;
    if !identity_paths.is_empty() && identities.is_empty() {
        bail!("no valid classic age X25519 identity found in the supplied identity files");
    }
    if identities.is_empty() {
        if !decryptor.is_scrypt() {
            bail!("this age file uses public-key encryption; supply its private identity with --identity");
        }
        let passphrase = Zeroizing::new(match passphrase {
            Some(passphrase) => passphrase,
            None => rpassword::prompt_password("Passphrase: ")?,
        });
        if passphrase.is_empty() {
            bail!("passphrase cannot be empty");
        }
        validate_passphrase(&passphrase)?;
        identities.push(Box::new(age::scrypt::Identity::new(SecretString::from(
            passphrase.to_string(),
        ))));
    }
    let identity_refs: Vec<&dyn Identity> = identities
        .iter()
        .map(|identity| identity.as_ref())
        .collect();
    let mut reader = decryptor
        .decrypt(identity_refs.into_iter())
        .context("no supplied identity or passphrase can decrypt this age file")?;
    consume_plaintext(&mut reader)?;
    // Reading to EOF verifies the final authenticated stream chunk even if the consumer stopped
    // after recognizing an archive end marker.
    io::copy(&mut reader, &mut io::sink()).context("failed while verifying age stream")?;
    Ok(())
}

fn decrypt_legacy<R: Read, F>(
    input: &mut R,
    identity_paths: &[PathBuf],
    passphrase: Option<String>,
    consume_plaintext: F,
) -> Result<()>
where
    F: FnOnce(&mut dyn Read) -> Result<()>,
{
    if !identity_paths.is_empty() {
        bail!("legacy CryptXT files use a passphrase, not age identity keys");
    }
    let mut encrypted = Vec::new();
    input
        .take(MAX_LEGACY_CIPHERTEXT_BYTES + 1)
        .read_to_end(&mut encrypted)
        .context("could not read legacy ciphertext")?;
    if encrypted.len() as u64 > MAX_LEGACY_CIPHERTEXT_BYTES {
        bail!("legacy ciphertext exceeds the 256 MiB safety limit");
    }
    // The former text mode Base64-encoded the binary ciphertext. Decode it before trying
    // expensive password KDFs on data that cannot be a raw legacy ciphertext.
    if let Some(decoded) = decode_legacy_base64(&encrypted) {
        encrypted = decoded;
    } else if encrypted.len() < LEGACY_MIN_SIZE {
        bail!("input is neither age data nor a recognized legacy CryptXT ciphertext");
    }
    let passphrase = Zeroizing::new(match passphrase {
        Some(passphrase) => passphrase,
        None => rpassword::prompt_password("Legacy CryptXT passphrase: ")?,
    });
    if passphrase.is_empty() {
        bail!("passphrase cannot be empty");
    }
    validate_passphrase(&passphrase)?;
    let passphrase = SecretString::from(passphrase.to_string());
    let plaintext = decrypt_legacy_v1(&encrypted, passphrase.expose_secret().as_bytes()).context(
        "legacy decryption failed; the password may be wrong or the data may be damaged",
    )?;
    let plaintext = Zeroizing::new(plaintext);
    let mut reader = plaintext.as_slice();
    consume_plaintext(&mut reader)
}

fn load_age_identities(paths: &[PathBuf]) -> Result<Vec<Box<dyn Identity>>> {
    if paths.len() > MAX_AGE_IDENTITIES {
        bail!("no more than 64 identity files may be supplied");
    }
    let mut identities: Vec<Box<dyn Identity>> = Vec::new();
    for path in paths {
        let content = read_identity_file(path)?;
        for line in content.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Ok(identity) = x25519::Identity::from_str(line) {
                identities.push(Box::new(identity));
                if identities.len() > MAX_AGE_IDENTITIES {
                    bail!("identity files contain more than 64 age identities");
                }
            }
        }
    }
    Ok(identities)
}

fn read_identity_file(path: &Path) -> Result<Zeroizing<String>> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("cannot inspect identity file {}", path.display()))?;
    if metadata.file_type().is_symlink() {
        bail!("refusing to read identity from a symbolic link");
    }
    if !metadata.is_file() {
        bail!("identity input must be a regular file");
    }
    if metadata.len() > MAX_AGE_IDENTITY_FILE_BYTES {
        bail!("identity file exceeds the 1 MiB safety limit");
    }
    let file = File::open(path)
        .with_context(|| format!("cannot read identity file {}", path.display()))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    file.take(MAX_AGE_IDENTITY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("cannot read identity file")?;
    if bytes.len() as u64 > MAX_AGE_IDENTITY_FILE_BYTES {
        bail!("identity file exceeds the 1 MiB safety limit");
    }
    let text = std::str::from_utf8(&bytes).context("identity file must use UTF-8 encoding")?;
    Ok(Zeroizing::new(text.to_owned()))
}

pub fn recipient_from_identity_file(path: &Path) -> Result<String> {
    let content = read_identity_file(path)?;
    for line in content.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(identity) = x25519::Identity::from_str(line) {
            return Ok(identity.to_public().to_string());
        }
    }
    bail!("no valid classic age X25519 identity found in the supplied file")
}

fn validate_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.is_empty() {
        bail!("passphrase cannot be empty");
    }
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        bail!("passphrase exceeds the 4096-byte safety limit");
    }
    Ok(())
}

fn decode_legacy_base64(input: &[u8]) -> Option<Vec<u8>> {
    let compact: Vec<u8> = input
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if compact.is_empty()
        || compact
            .iter()
            .any(|byte| !byte.is_ascii_alphanumeric() && !matches!(byte, b'+' | b'/' | b'='))
    {
        return None;
    }
    STANDARD
        .decode(compact)
        .ok()
        .filter(|decoded| decoded.len() >= LEGACY_MIN_SIZE)
}

fn decrypt_legacy_v1(encrypted: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    let header_size = LEGACY_SALT_SIZE + LEGACY_NONCE_SIZE + LEGACY_HMAC_SIZE;
    if encrypted.len() < header_size + LEGACY_TAG_SIZE {
        bail!("legacy ciphertext is too short");
    }
    let salt = &encrypted[..LEGACY_SALT_SIZE];
    let nonce_start = LEGACY_SALT_SIZE;
    let nonce_end = nonce_start + LEGACY_NONCE_SIZE;
    let nonce = &encrypted[nonce_start..nonce_end];
    let hmac_end = nonce_end + LEGACY_HMAC_SIZE;
    let expected_hmac = &encrypted[nonce_end..hmac_end];
    let ciphertext = &encrypted[hmac_end..];

    for key in [
        derive_argon2_key(password, salt).ok(),
        Some(derive_pbkdf2_key(password, salt)),
    ]
    .into_iter()
    .flatten()
    {
        let key = Zeroizing::new(key);
        let mut hmac_key_input = Zeroizing::new(key.to_vec());
        hmac_key_input.extend_from_slice(b"hmac");
        let hmac_key = Zeroizing::new(Sha256::digest(&hmac_key_input[..]).to_vec());
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&hmac_key).expect("HMAC accepts any key length");
        mac.update(salt);
        mac.update(nonce);
        mac.update(ciphertext);
        if mac.verify_slice(expected_hmac).is_err() {
            continue;
        }
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|_| anyhow::anyhow!("invalid legacy AES key"))?;
        return cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &[],
                },
            )
            .map_err(|_| anyhow::anyhow!("legacy AES-GCM authentication failed"));
    }
    bail!("legacy HMAC verification failed")
}

fn derive_argon2_key(password: &[u8], salt: &[u8]) -> Result<Vec<u8>> {
    let params = Params::new(65_536, 3, 4, Some(32))
        .map_err(|_| anyhow::anyhow!("invalid legacy Argon2 parameters"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = vec![0u8; 32];
    argon
        .hash_password_into(password, salt, &mut key)
        .map_err(|_| anyhow::anyhow!("legacy Argon2 derivation failed"))?;
    Ok(key)
}

fn derive_pbkdf2_key(password: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut key = vec![0u8; 32];
    pbkdf2_hmac::<Sha256>(password, salt, 600_000, &mut key);
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;
    use std::io::{Cursor, Write};
    use tempfile::NamedTempFile;

    fn identity_file(identity: &x25519::Identity) -> NamedTempFile {
        let serialized = identity.to_string();
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "{}", serialized.expose_secret()).unwrap();
        file
    }

    fn decrypt_with_identities(
        ciphertext: &[u8],
        identity_files: &[NamedTempFile],
    ) -> Result<Vec<u8>> {
        let paths: Vec<PathBuf> = identity_files
            .iter()
            .map(|file| file.path().to_owned())
            .collect();
        let mut output = Vec::new();
        decrypt_auto(&mut Cursor::new(ciphertext), &mut output, &paths)?;
        Ok(output)
    }

    #[test]
    fn binary_age_encryption_supports_multiple_recipients() {
        let first = x25519::Identity::generate();
        let second = x25519::Identity::generate();
        let recipient_keys = vec![
            first.to_public().to_string(),
            second.to_public().to_string(),
        ];
        let mut plaintext = Cursor::new(b"recipient encryption".to_vec());
        let mut ciphertext = Vec::new();
        encrypt(
            &mut plaintext,
            &mut ciphertext,
            &recipient_keys,
            None,
            false,
        )
        .unwrap();

        let second_file = identity_file(&second);
        assert_eq!(
            decrypt_with_identities(&ciphertext, &[second_file]).unwrap(),
            b"recipient encryption"
        );
    }

    #[test]
    fn armored_age_ciphertext_decrypts() {
        let identity = x25519::Identity::generate();
        let recipient_keys = vec![identity.to_public().to_string()];
        let mut plaintext = Cursor::new(b"armored message".to_vec());
        let mut ciphertext = Vec::new();
        encrypt(&mut plaintext, &mut ciphertext, &recipient_keys, None, true).unwrap();
        assert!(ciphertext.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"));

        let identity_file = identity_file(&identity);
        assert_eq!(
            decrypt_with_identities(&ciphertext, &[identity_file]).unwrap(),
            b"armored message"
        );
    }

    #[test]
    fn passphrase_age_ciphertext_round_trips() {
        let passphrase = "a sufficiently long passphrase";
        let mut plaintext = Cursor::new(b"passphrase encryption".to_vec());
        let mut ciphertext = Vec::new();
        encrypt(
            &mut plaintext,
            &mut ciphertext,
            &[],
            Some(passphrase.to_owned()),
            false,
        )
        .unwrap();

        let mut output = Vec::new();
        decrypt_auto_with_passphrase(
            &mut Cursor::new(ciphertext),
            &[],
            Some(passphrase.to_owned()),
            |reader| {
                io::copy(reader, &mut output)?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(output, b"passphrase encryption");
    }

    #[test]
    fn corrupted_age_stream_is_rejected() {
        let identity = x25519::Identity::generate();
        let recipient_keys = vec![identity.to_public().to_string()];
        let mut plaintext = Cursor::new(b"authenticated data".to_vec());
        let mut ciphertext = Vec::new();
        encrypt(
            &mut plaintext,
            &mut ciphertext,
            &recipient_keys,
            None,
            false,
        )
        .unwrap();
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0x01;

        let identity_file = identity_file(&identity);
        assert!(decrypt_with_identities(&ciphertext, &[identity_file]).is_err());
    }

    #[test]
    fn identity_loading_rejects_symbolic_links_and_oversized_inputs() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let identity = x25519::Identity::generate();
            let real = identity_file(&identity);
            let directory = tempfile::tempdir().unwrap();
            let link = directory.path().join("identity-link");
            symlink(real.path(), &link).unwrap();
            assert!(recipient_from_identity_file(&link).is_err());
            let mut output = Vec::new();
            assert!(decrypt_auto(
                &mut Cursor::new(b"age-encryption.org/v1\n"),
                &mut output,
                &[link]
            )
            .is_err());
        }

        let directory = tempfile::tempdir().unwrap();
        let oversized = directory.path().join("oversized.identity");
        fs::write(
            &oversized,
            vec![b'x'; MAX_AGE_IDENTITY_FILE_BYTES as usize + 1],
        )
        .unwrap();
        assert!(recipient_from_identity_file(&oversized).is_err());
    }

    #[test]
    fn recipient_derivation_reads_a_private_identity_without_echoing_it() {
        let identity = x25519::Identity::generate();
        let expected = identity.to_public().to_string();
        let private = identity.to_string();
        let file = identity_file(&identity);
        let derived = recipient_from_identity_file(file.path()).unwrap();
        assert_eq!(derived, expected);
        assert!(!derived.contains(private.expose_secret()));
    }

    #[test]
    fn oversized_passphrases_are_rejected_before_encryption_writes() {
        let mut ciphertext = Vec::new();
        let result = encrypt(
            &mut Cursor::new(b"payload"),
            &mut ciphertext,
            &[],
            Some("p".repeat(MAX_PASSPHRASE_BYTES + 1)),
            false,
        );
        assert!(result.is_err());
        assert!(ciphertext.is_empty());
    }

    #[test]
    fn encryption_rejects_ambiguous_or_oversized_recipient_lists() {
        let identity = x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        assert!(make_encryptor(
            std::slice::from_ref(&recipient),
            Some("passphrase".to_owned())
        )
        .is_err());
        assert!(make_encryptor(&[recipient.clone(), recipient], None).is_err());

        let recipients: Vec<String> = (0..=MAX_AGE_IDENTITIES)
            .map(|_| x25519::Identity::generate().to_public().to_string())
            .collect();
        assert!(make_encryptor(&recipients, None).is_err());
    }

    #[test]
    fn legacy_argon2id_and_pbkdf2_files_remain_decryptable() {
        let password = b"legacy migration passphrase";
        let plaintext = b"legacy CryptXT payload";
        for use_argon2 in [true, false] {
            let ciphertext = make_legacy_ciphertext(password, plaintext, use_argon2);
            assert_eq!(decrypt_legacy_v1(&ciphertext, password).unwrap(), plaintext);
            if use_argon2 {
                let encoded = STANDARD.encode(&ciphertext).into_bytes();
                let mut recovered = Vec::new();
                decrypt_auto_with_passphrase(
                    &mut Cursor::new(encoded),
                    &[],
                    Some(String::from_utf8(password.to_vec()).unwrap()),
                    |reader| {
                        io::copy(reader, &mut recovered)?;
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(recovered, plaintext);
            }
        }
    }

    fn make_legacy_ciphertext(password: &[u8], plaintext: &[u8], use_argon2: bool) -> Vec<u8> {
        let salt = [0x5A; LEGACY_SALT_SIZE];
        let nonce = [0xA5; LEGACY_NONCE_SIZE];
        let key = if use_argon2 {
            derive_argon2_key(password, &salt).unwrap()
        } else {
            derive_pbkdf2_key(password, &salt)
        };
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .unwrap();
        let mut hmac_key_input = key.clone();
        hmac_key_input.extend_from_slice(b"hmac");
        let hmac_key = Sha256::digest(&hmac_key_input);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&hmac_key).unwrap();
        mac.update(&salt);
        mac.update(&nonce);
        mac.update(&ciphertext);
        let tag = mac.finalize().into_bytes();

        let mut encrypted = Vec::with_capacity(
            LEGACY_SALT_SIZE + LEGACY_NONCE_SIZE + LEGACY_HMAC_SIZE + ciphertext.len(),
        );
        encrypted.extend_from_slice(&salt);
        encrypted.extend_from_slice(&nonce);
        encrypted.extend_from_slice(&tag);
        encrypted.extend_from_slice(&ciphertext);
        encrypted
    }
}
