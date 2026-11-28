use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const VAULT_SCHEMA_VERSION: u16 = 1;
pub const MAX_VAULT_ENTRIES: usize = 100_000;
pub const MAX_AUDIT_EVENTS: usize = 250_000;
pub const MAX_TITLE_BYTES: usize = 256;
pub const MAX_TAG_BYTES: usize = 64;
pub const MAX_TAGS_PER_ENTRY: usize = 64;
pub const MAX_SECRET_BYTES: usize = 1_048_576;
pub const MAX_TEXT_FIELD_BYTES: usize = 2_097_152;
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Secret text is zeroed when dropped and always redacted from debug output.
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.len() > MAX_SECRET_BYTES {
            bail!("secret field exceeds the 1 MiB limit");
        }
        Ok(Self(Zeroizing::new(value)))
    }

    pub fn from_zeroizing(value: Zeroizing<String>) -> Result<Self> {
        if value.len() > MAX_SECRET_BYTES {
            bail!("secret field exceeds the 1 MiB limit");
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl Clone for SecretText {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.to_string()))
    }
}

impl PartialEq for SecretText {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for SecretText {}

impl fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretText([REDACTED])")
    }
}

impl Serialize for SecretText {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Zeroizing::<String>::deserialize(deserializer)?;
        Self::from_zeroizing(value).map_err(D::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Login,
    SecureNote,
    PaymentCard,
    ApiToken,
    SshKey,
    Identity,
    SoftwareLicense,
    Database,
}

impl EntryKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::SecureNote => "secure note",
            Self::PaymentCard => "payment card",
            Self::ApiToken => "API token",
            Self::SshKey => "SSH key",
            Self::Identity => "identity",
            Self::SoftwareLicense => "software license",
            Self::Database => "database credential",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "fields", rename_all = "snake_case")]
pub enum EntryData {
    Login(LoginData),
    SecureNote(SecureNoteData),
    PaymentCard(PaymentCardData),
    ApiToken(ApiTokenData),
    SshKey(SshKeyData),
    Identity(IdentityData),
    SoftwareLicense(SoftwareLicenseData),
    Database(DatabaseData),
}

impl EntryData {
    pub fn kind(&self) -> EntryKind {
        match self {
            Self::Login(_) => EntryKind::Login,
            Self::SecureNote(_) => EntryKind::SecureNote,
            Self::PaymentCard(_) => EntryKind::PaymentCard,
            Self::ApiToken(_) => EntryKind::ApiToken,
            Self::SshKey(_) => EntryKind::SshKey,
            Self::Identity(_) => EntryKind::Identity,
            Self::SoftwareLicense(_) => EntryKind::SoftwareLicense,
            Self::Database(_) => EntryKind::Database,
        }
    }

    pub fn secret_values(&self) -> Vec<(&'static str, &SecretText)> {
        match self {
            Self::Login(data) => {
                let mut fields = vec![("password", &data.password)];
                fields.extend(data.username.iter().map(|value| ("username", value)));
                fields.extend(data.totp_secret.iter().map(|value| ("totp_secret", value)));
                fields.extend(data.notes.iter().map(|value| ("notes", value)));
                fields
            }
            Self::SecureNote(data) => vec![("body", &data.body)],
            Self::PaymentCard(data) => {
                let mut fields = vec![("number", &data.number)];
                fields.extend(data.cardholder.iter().map(|value| ("cardholder", value)));
                fields.extend(
                    data.verification_code
                        .iter()
                        .map(|value| ("verification_code", value)),
                );
                fields.extend(data.notes.iter().map(|value| ("notes", value)));
                fields
            }
            Self::ApiToken(data) => vec![("token", &data.token)],
            Self::SshKey(data) => {
                let mut fields = vec![("private_key", &data.private_key)];
                fields.extend(data.passphrase.iter().map(|value| ("passphrase", value)));
                fields
            }
            Self::Identity(data) => {
                let mut fields = Vec::new();
                fields.extend(data.email.iter().map(|value| ("email", value)));
                fields.extend(data.phone.iter().map(|value| ("phone", value)));
                fields.extend(data.notes.iter().map(|value| ("notes", value)));
                fields
            }
            Self::SoftwareLicense(data) => vec![("license_key", &data.license_key)],
            Self::Database(data) => {
                let mut fields = vec![("password", &data.password)];
                fields.extend(data.username.iter().map(|value| ("username", value)));
                fields
            }
        }
    }

    pub fn searchable_public_values(&self) -> Vec<&str> {
        match self {
            Self::Login(data) => data.urls.iter().map(String::as_str).collect(),
            Self::SecureNote(_) => Vec::new(),
            Self::PaymentCard(data) => data.brand.iter().map(String::as_str).collect(),
            Self::ApiToken(data) => data.endpoint.iter().map(String::as_str).collect(),
            Self::SshKey(data) => data.public_key.iter().map(String::as_str).collect(),
            Self::Identity(data) => data.company.iter().map(String::as_str).collect(),
            Self::SoftwareLicense(data) => data.product.iter().map(String::as_str).collect(),
            Self::Database(data) => data
                .host
                .iter()
                .chain(data.database.iter())
                .map(String::as_str)
                .collect(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        for (name, secret) in self.secret_values() {
            if secret.len() > MAX_TEXT_FIELD_BYTES {
                bail!("{name} field exceeds the configured size limit");
            }
        }
        match self {
            Self::Login(data) => {
                validate_text_list("URL", &data.urls, 64, 2048)?;
                validate_optional_text(
                    "notes",
                    data.notes.as_ref().map(SecretText::expose),
                    MAX_TEXT_FIELD_BYTES,
                )?;
                if let Some(secret) = &data.totp_secret {
                    let decoded = super::totp::base32_decode(secret.expose())
                        .context("login contains an invalid Base32 TOTP secret")?;
                    if decoded.len() < 10 {
                        bail!("TOTP secret must decode to at least 10 bytes");
                    }
                }
            }
            Self::SecureNote(data) => {
                if data.body.is_empty() {
                    bail!("secure note body cannot be empty");
                }
            }
            Self::PaymentCard(data) => {
                if !(1..=12).contains(&data.expiration_month) {
                    bail!("card expiration month must be between 1 and 12");
                }
                if !(2000..=9999).contains(&data.expiration_year) {
                    bail!("card expiration year is outside the supported range");
                }
                if data.number.is_empty() {
                    bail!("card number cannot be empty");
                }
            }
            Self::ApiToken(data) => {
                validate_optional_text("endpoint", data.endpoint.as_deref(), 2048)?;
                validate_text_list(
                    "scope",
                    &data.scopes.iter().cloned().collect::<Vec<_>>(),
                    128,
                    256,
                )?;
            }
            Self::SshKey(data) => {
                if data.private_key.is_empty() {
                    bail!("private key cannot be empty");
                }
                validate_optional_text("public key", data.public_key.as_deref(), 16_384)?;
            }
            Self::Identity(data) => {
                validate_optional_text("email", data.email.as_ref().map(SecretText::expose), 320)?;
                validate_optional_text("phone", data.phone.as_ref().map(SecretText::expose), 128)?;
                validate_optional_text("company", data.company.as_deref(), 256)?;
                validate_optional_text(
                    "notes",
                    data.notes.as_ref().map(SecretText::expose),
                    MAX_TEXT_FIELD_BYTES,
                )?;
            }
            Self::SoftwareLicense(data) => {
                if data.license_key.is_empty() {
                    bail!("license key cannot be empty");
                }
            }
            Self::Database(data) => {
                validate_optional_text("host", data.host.as_deref(), 1024)?;
                validate_optional_text("database", data.database.as_deref(), 1024)?;
                if data.password.is_empty() {
                    bail!("database password cannot be empty");
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoginData {
    pub username: Option<SecretText>,
    pub password: SecretText,
    pub urls: Vec<String>,
    pub totp_secret: Option<SecretText>,
    pub notes: Option<SecretText>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecureNoteData {
    pub body: SecretText,
    pub category: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PaymentCardData {
    pub cardholder: Option<SecretText>,
    pub number: SecretText,
    pub brand: Option<String>,
    pub expiration_month: u8,
    pub expiration_year: u16,
    pub verification_code: Option<SecretText>,
    pub notes: Option<SecretText>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiTokenData {
    pub token: SecretText,
    pub endpoint: Option<String>,
    pub scopes: BTreeSet<String>,
    pub expires_at: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshKeyData {
    pub public_key: Option<String>,
    pub private_key: SecretText,
    pub passphrase: Option<SecretText>,
    pub algorithm: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentityData {
    pub email: Option<SecretText>,
    pub phone: Option<SecretText>,
    pub company: Option<String>,
    pub notes: Option<SecretText>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SoftwareLicenseData {
    pub product: Option<String>,
    pub license_key: SecretText,
    pub vendor: Option<String>,
    pub expires_at: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DatabaseData {
    pub engine: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub username: Option<SecretText>,
    pub password: SecretText,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultEntry {
    pub id: Uuid,
    pub kind: EntryKind,
    pub title: String,
    pub tags: BTreeSet<String>,
    pub favorite: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub expires_at: Option<i64>,
    pub data: EntryData,
    pub custom_fields: BTreeMap<String, SecretText>,
}

impl VaultEntry {
    pub fn new(kind: EntryKind, title: impl Into<String>, data: EntryData) -> Result<Self> {
        let now = unix_time()?;
        let entry = Self {
            id: Uuid::new_v4(),
            kind,
            title: title.into().trim().to_owned(),
            tags: BTreeSet::new(),
            favorite: false,
            created_at: now,
            updated_at: now,
            expires_at: None,
            data,
            custom_fields: BTreeMap::new(),
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn set_tags<I, S>(&mut self, tags: I) -> Result<()>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut normalized = BTreeSet::new();
        for raw in tags {
            let tag = raw.as_ref().trim().to_lowercase();
            if tag.is_empty() {
                continue;
            }
            if tag.len() > MAX_TAG_BYTES {
                bail!("tag exceeds the 64-byte limit");
            }
            normalized.insert(tag);
        }
        if normalized.len() > MAX_TAGS_PER_ENTRY {
            bail!("an entry cannot have more than 64 tags");
        }
        self.tags = normalized;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.is_nil() {
            bail!("entry identifier cannot be nil");
        }
        if self.title.is_empty() {
            bail!("entry title cannot be empty");
        }
        if self.title.len() > MAX_TITLE_BYTES {
            bail!("entry title exceeds the 256-byte limit");
        }
        if self.kind != self.data.kind() {
            bail!("entry type does not match its data payload");
        }
        if self.tags.len() > MAX_TAGS_PER_ENTRY {
            bail!("entry contains too many tags");
        }
        for tag in &self.tags {
            if tag.trim() != tag || tag.len() > MAX_TAG_BYTES {
                bail!("entry contains an invalid tag");
            }
        }
        for (name, value) in &self.custom_fields {
            validate_text("custom field name", name, 128)?;
            if value.len() > MAX_TEXT_FIELD_BYTES {
                bail!("custom field value exceeds the configured size limit");
            }
        }
        self.data.validate()?;
        Ok(())
    }

    pub fn is_expired_at(&self, timestamp: i64) -> bool {
        self.expires_at.is_some_and(|expiry| expiry <= timestamp)
    }

    pub fn add_custom_field(&mut self, name: impl Into<String>, value: SecretText) -> Result<()> {
        let name = name.into().trim().to_owned();
        validate_text("custom field name", &name, 128)?;
        self.custom_fields.insert(name, value);
        self.validate()
    }

    pub fn remove_custom_field(&mut self, name: &str) -> bool {
        self.custom_fields.remove(name).is_some()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    VaultCreated,
    EntryAdded,
    EntryUpdated,
    EntryRestored,
    EntryDeleted,
    VaultImported,
    VaultRestored,
    PassphraseChanged,
    ExportCreated,
    EntryViewed,
    TotpGenerated,
    TotpVerificationAttempted,
}

impl AuditAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::VaultCreated => "vault created",
            Self::EntryAdded => "entry added",
            Self::EntryUpdated => "entry updated",
            Self::EntryRestored => "entry restored",
            Self::EntryDeleted => "entry deleted",
            Self::VaultImported => "vault imported",
            Self::VaultRestored => "vault snapshot restored",
            Self::PassphraseChanged => "passphrase changed",
            Self::ExportCreated => "export created",
            Self::EntryViewed => "entry viewed",
            Self::TotpGenerated => "TOTP generated",
            Self::TotpVerificationAttempted => "TOTP verification attempted",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEvent {
    pub sequence: u64,
    pub timestamp: i64,
    pub action: AuditAction,
    pub entry_id: Option<Uuid>,
    pub summary: String,
    pub previous_hash: String,
    pub event_hash: String,
}

#[derive(Serialize)]
struct AuditPayload<'a> {
    sequence: u64,
    timestamp: i64,
    action: AuditAction,
    entry_id: Option<Uuid>,
    summary: &'a str,
    previous_hash: &'a str,
}

impl AuditEvent {
    fn create(
        sequence: u64,
        timestamp: i64,
        action: AuditAction,
        entry_id: Option<Uuid>,
        summary: String,
        previous_hash: String,
    ) -> Result<Self> {
        let payload = AuditPayload {
            sequence,
            timestamp,
            action,
            entry_id,
            summary: &summary,
            previous_hash: &previous_hash,
        };
        let bytes = serde_json::to_vec(&payload).context("cannot encode audit event")?;
        let event_hash = hex::encode(Sha256::digest(bytes));
        Ok(Self {
            sequence,
            timestamp,
            action,
            entry_id,
            summary,
            previous_hash,
            event_hash,
        })
    }

    pub fn verify(&self) -> Result<()> {
        let expected = Self::create(
            self.sequence,
            self.timestamp,
            self.action,
            self.entry_id,
            self.summary.clone(),
            self.previous_hash.clone(),
        )?;
        if expected.event_hash != self.event_hash {
            bail!("audit event {} has an invalid hash", self.sequence);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultSettings {
    pub history_limit: usize,
    pub entry_history_limit: usize,
    pub warn_on_reuse: bool,
    pub warn_on_weak_secrets: bool,
    pub default_totp_digits: u8,
    pub default_totp_period: u16,
    pub clipboard_clear_seconds: u16,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            history_limit: 20,
            entry_history_limit: 20,
            warn_on_reuse: true,
            warn_on_weak_secrets: true,
            default_totp_digits: 6,
            default_totp_period: 30,
            clipboard_clear_seconds: 30,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultDocument {
    pub schema_version: u16,
    pub vault_id: Uuid,
    pub created_at: i64,
    pub updated_at: i64,
    pub revision: u64,
    pub entries: BTreeMap<Uuid, VaultEntry>,
    #[serde(default)]
    pub entry_history: BTreeMap<Uuid, Vec<EntryRevision>>,
    pub audit_events: Vec<AuditEvent>,
    pub audit_head: String,
    pub settings: VaultSettings,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EntryRevision {
    pub revision: u64,
    pub captured_at: i64,
    pub snapshot: VaultEntry,
    pub deleted: bool,
}

pub const MAX_ENTRY_HISTORY_PER_ENTRY: usize = 100;
pub const MAX_TOTAL_ENTRY_REVISIONS: usize = 100_000;

impl VaultDocument {
    pub fn new() -> Result<Self> {
        let now = unix_time()?;
        let mut document = Self {
            schema_version: VAULT_SCHEMA_VERSION,
            vault_id: Uuid::new_v4(),
            created_at: now,
            updated_at: now,
            revision: 0,
            entries: BTreeMap::new(),
            entry_history: BTreeMap::new(),
            audit_events: Vec::new(),
            audit_head: GENESIS_HASH.to_owned(),
            settings: VaultSettings::default(),
        };
        document.record(AuditAction::VaultCreated, None, "vault initialized")?;
        Ok(document)
    }

    pub fn insert_entry(&mut self, entry: VaultEntry) -> Result<Uuid> {
        entry.validate()?;
        if self.entries.len() >= MAX_VAULT_ENTRIES {
            bail!("vault entry limit has been reached");
        }
        if self.entries.contains_key(&entry.id) {
            bail!("an entry with that identifier already exists");
        }
        let id = entry.id;
        self.entries.insert(id, entry);
        self.record(AuditAction::EntryAdded, Some(id), "entry added")?;
        Ok(id)
    }

    pub fn replace_entry(&mut self, mut entry: VaultEntry) -> Result<()> {
        entry.validate()?;
        let previous = self
            .entries
            .get(&entry.id)
            .context("entry does not exist")?;
        entry.created_at = previous.created_at;
        entry.updated_at = unix_time()?;
        let id = entry.id;
        let previous = previous.clone();
        let mut candidate = self.clone();
        candidate.archive_entry_revision(previous, false)?;
        candidate.entries.insert(id, entry);
        candidate.record(AuditAction::EntryUpdated, Some(id), "entry updated")?;
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    pub fn delete_entry(&mut self, id: Uuid) -> Result<VaultEntry> {
        let entry = self
            .entries
            .get(&id)
            .context("entry does not exist")?
            .clone();
        let mut candidate = self.clone();
        candidate.archive_entry_revision(entry.clone(), true)?;
        candidate.entries.remove(&id);
        candidate.record(AuditAction::EntryDeleted, Some(id), "entry deleted")?;
        candidate.validate()?;
        *self = candidate;
        Ok(entry)
    }

    pub fn update_entry_tags(
        &mut self,
        ids: &[Uuid],
        add_tags: &[String],
        remove_tags: &[String],
    ) -> Result<usize> {
        if add_tags.is_empty() && remove_tags.is_empty() {
            bail!("provide at least one tag to add or remove");
        }
        let ids: BTreeSet<Uuid> = ids.iter().copied().collect();
        if ids.is_empty() {
            return Ok(0);
        }
        for id in &ids {
            if !self.entries.contains_key(id) {
                bail!("entry {id} does not exist");
            }
        }
        let add_tags: BTreeSet<String> = add_tags
            .iter()
            .map(|tag| tag.trim().to_lowercase())
            .filter(|tag| !tag.is_empty())
            .collect();
        let remove_tags: BTreeSet<String> = remove_tags
            .iter()
            .map(|tag| tag.trim().to_lowercase())
            .filter(|tag| !tag.is_empty())
            .collect();
        if add_tags.iter().any(|tag| remove_tags.contains(tag)) {
            bail!("a tag cannot be added and removed in the same operation");
        }

        let mut candidate = self.clone();
        let mut changed = 0;
        for id in ids {
            let previous = candidate.entries.get(&id).cloned().unwrap();
            let mut entry = previous.clone();
            let mut tags = entry.tags.clone();
            for tag in &remove_tags {
                tags.remove(tag);
            }
            tags.extend(add_tags.iter().cloned());
            entry.set_tags(tags)?;
            if entry.tags == previous.tags {
                continue;
            }
            entry.created_at = previous.created_at;
            entry.updated_at = unix_time()?;
            candidate.archive_entry_revision(previous, false)?;
            candidate.entries.insert(id, entry);
            candidate.record(AuditAction::EntryUpdated, Some(id), "entry tags updated")?;
            changed += 1;
        }
        candidate.validate()?;
        *self = candidate;
        Ok(changed)
    }

    pub fn delete_entries(&mut self, ids: &[Uuid]) -> Result<usize> {
        let ids: BTreeSet<Uuid> = ids.iter().copied().collect();
        if ids.is_empty() {
            return Ok(0);
        }
        for id in &ids {
            if !self.entries.contains_key(id) {
                bail!("entry {id} does not exist");
            }
        }
        let mut candidate = self.clone();
        for id in &ids {
            let entry = candidate.entries.get(id).cloned().unwrap();
            candidate.archive_entry_revision(entry, true)?;
            candidate.entries.remove(id);
            candidate.record(AuditAction::EntryDeleted, Some(*id), "entry deleted")?;
        }
        candidate.validate()?;
        *self = candidate;
        Ok(ids.len())
    }

    pub fn set_favorite_for_entries(&mut self, ids: &[Uuid], favorite: bool) -> Result<usize> {
        let ids: BTreeSet<Uuid> = ids.iter().copied().collect();
        if ids.is_empty() {
            return Ok(0);
        }
        for id in &ids {
            if !self.entries.contains_key(id) {
                bail!("entry {id} does not exist");
            }
        }

        let mut candidate = self.clone();
        let mut changed = 0;
        for id in ids {
            let previous = candidate.entries.get(&id).cloned().unwrap();
            if previous.favorite == favorite {
                continue;
            }
            let mut updated = previous.clone();
            updated.favorite = favorite;
            updated.updated_at = unix_time()?;
            candidate.archive_entry_revision(previous, false)?;
            candidate.entries.insert(id, updated);
            candidate.record(
                AuditAction::EntryUpdated,
                Some(id),
                if favorite {
                    "entry marked as favorite"
                } else {
                    "entry removed from favorites"
                },
            )?;
            changed += 1;
        }
        candidate.validate()?;
        *self = candidate;
        Ok(changed)
    }

    pub fn entry_revisions(&self, id: Uuid) -> &[EntryRevision] {
        self.entry_history
            .get(&id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn restore_entry_revision(&mut self, id: Uuid, revision: u64) -> Result<()> {
        let snapshot = self
            .entry_history
            .get(&id)
            .context("entry has no retained revisions")?
            .iter()
            .find(|entry_revision| entry_revision.revision == revision)
            .context("requested entry revision is not available")?
            .snapshot
            .clone();
        let mut restored = snapshot;
        restored.updated_at = unix_time()?;
        let mut candidate = self.clone();
        if candidate.entries.contains_key(&id) {
            let current = candidate.entries.get(&id).cloned().unwrap();
            candidate.archive_entry_revision(current, false)?;
            candidate.entries.insert(id, restored);
        } else {
            candidate.entries.insert(id, restored);
        }
        candidate.record(
            AuditAction::EntryRestored,
            Some(id),
            "entry revision restored",
        )?;
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    fn archive_entry_revision(&mut self, snapshot: VaultEntry, deleted: bool) -> Result<()> {
        let limit = self.settings.entry_history_limit;
        if limit == 0 {
            return Ok(());
        }
        let history = self.entry_history.entry(snapshot.id).or_default();
        if history.len() >= limit {
            let remove_count = history.len() + 1 - limit;
            history.drain(0..remove_count);
        }
        history.push(EntryRevision {
            revision: self.revision,
            captured_at: unix_time()?,
            snapshot,
            deleted,
        });
        Ok(())
    }

    pub fn record(
        &mut self,
        action: AuditAction,
        entry_id: Option<Uuid>,
        summary: &str,
    ) -> Result<()> {
        validate_text("audit summary", summary, 512)?;
        if self.audit_events.len() >= MAX_AUDIT_EVENTS {
            bail!("audit event limit has been reached");
        }
        let sequence = self.audit_events.len() as u64 + 1;
        let event = AuditEvent::create(
            sequence,
            unix_time()?,
            action,
            entry_id,
            summary.to_owned(),
            self.audit_head.clone(),
        )?;
        self.audit_head.clone_from(&event.event_hash);
        self.audit_events.push(event);
        self.revision = self
            .revision
            .checked_add(1)
            .context("vault revision overflow")?;
        self.updated_at = unix_time()?;
        Ok(())
    }

    pub fn verify_audit_chain(&self) -> Result<()> {
        let mut expected_previous = GENESIS_HASH.to_owned();
        for (index, event) in self.audit_events.iter().enumerate() {
            let expected_sequence = index as u64 + 1;
            if event.sequence != expected_sequence {
                bail!("audit sequence is discontinuous at event {expected_sequence}");
            }
            if event.previous_hash != expected_previous {
                bail!("audit chain link is invalid at event {expected_sequence}");
            }
            event.verify()?;
            expected_previous.clone_from(&event.event_hash);
        }
        if expected_previous != self.audit_head {
            bail!("audit head does not match the event chain");
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != VAULT_SCHEMA_VERSION {
            bail!(
                "unsupported vault schema {}; this build supports {}",
                self.schema_version,
                VAULT_SCHEMA_VERSION
            );
        }
        if self.vault_id.is_nil() {
            bail!("vault identifier cannot be nil");
        }
        if self.entries.len() > MAX_VAULT_ENTRIES {
            bail!("vault contains too many entries");
        }
        if self.audit_events.len() > MAX_AUDIT_EVENTS {
            bail!("vault contains too many audit events");
        }
        if self.revision < self.audit_events.len() as u64 {
            bail!("vault revision is older than its audit history");
        }
        if !(6..=8).contains(&self.settings.default_totp_digits) {
            bail!("default TOTP digits must be between 6 and 8");
        }
        if !(15..=120).contains(&self.settings.default_totp_period) {
            bail!("default TOTP period must be between 15 and 120 seconds");
        }
        if self.settings.history_limit > 1000 {
            bail!("history retention limit cannot exceed 1000 revisions");
        }
        if self.settings.entry_history_limit > MAX_ENTRY_HISTORY_PER_ENTRY {
            bail!("entry revision retention cannot exceed 100 revisions per entry");
        }
        let total_entry_revisions: usize = self.entry_history.values().map(Vec::len).sum();
        if total_entry_revisions > MAX_TOTAL_ENTRY_REVISIONS {
            bail!("vault contains too many entry revisions");
        }
        for (id, history) in &self.entry_history {
            if id.is_nil() || history.len() > self.settings.entry_history_limit {
                bail!("vault contains invalid entry revision history");
            }
            let mut previous_revision = 0;
            for revision in history {
                if revision.revision == 0
                    || revision.revision <= previous_revision
                    || revision.revision > self.revision
                    || revision.snapshot.id != *id
                {
                    bail!("vault entry revision history is invalid");
                }
                revision.snapshot.validate()?;
                previous_revision = revision.revision;
            }
        }
        for (id, entry) in &self.entries {
            if id != &entry.id {
                bail!("vault entry map key does not match its identifier");
            }
            entry
                .validate()
                .with_context(|| format!("invalid entry {id}"))?;
        }
        self.verify_audit_chain()
    }
}

pub fn unix_time() -> Result<i64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?;
    i64::try_from(duration.as_secs()).context("system clock value exceeds the supported range")
}

fn validate_optional_text(name: &str, value: Option<&str>, max: usize) -> Result<()> {
    if let Some(value) = value {
        validate_text(name, value, max)?;
    }
    Ok(())
}

fn validate_text_list(
    name: &str,
    values: &[String],
    max_count: usize,
    max_bytes: usize,
) -> Result<()> {
    if values.len() > max_count {
        bail!("too many {name} values");
    }
    for value in values {
        validate_text(name, value, max_bytes)?;
    }
    Ok(())
}

fn validate_text(name: &str, value: &str, max: usize) -> Result<()> {
    if value.len() > max {
        bail!("{name} exceeds the {max}-byte limit");
    }
    if value.contains('\0') {
        bail!("{name} contains a null byte");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(title: &str, password: &str) -> VaultEntry {
        VaultEntry::new(
            EntryKind::Login,
            title,
            EntryData::Login(LoginData {
                username: Some(SecretText::new("account@example.invalid").unwrap()),
                password: SecretText::new(password).unwrap(),
                urls: vec!["https://example.invalid".to_owned()],
                totp_secret: None,
                notes: None,
            }),
        )
        .unwrap()
    }

    #[test]
    fn secret_debug_output_never_contains_the_secret() {
        let secret = SecretText::new("not-for-logs").unwrap();
        let debug = format!("{secret:?}");
        assert_eq!(debug, "SecretText([REDACTED])");
        assert!(!debug.contains("not-for-logs"));
    }

    #[test]
    fn secret_json_round_trip_preserves_data_but_debug_stays_redacted() {
        let secret = SecretText::new("secret-value").unwrap();
        let encoded = serde_json::to_vec(&secret).unwrap();
        let decoded: SecretText = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.expose(), "secret-value");
        assert_eq!(format!("{decoded:?}"), "SecretText([REDACTED])");
    }

    #[test]
    fn secret_deserialization_enforces_size_limit() {
        let encoded = serde_json::to_vec(&"x".repeat(MAX_SECRET_BYTES + 1)).unwrap();
        assert!(serde_json::from_slice::<SecretText>(&encoded).is_err());
    }

    #[test]
    fn entry_requires_a_matching_type_and_payload() {
        let mut entry = login("mail", "correct horse battery staple");
        entry.kind = EntryKind::ApiToken;
        assert!(entry.validate().is_err());
    }

    #[test]
    fn tags_are_normalized_and_deduplicated() {
        let mut entry = login("mail", "correct horse battery staple");
        entry.set_tags([" Work ", "work", "SECURITY"]).unwrap();
        assert_eq!(
            entry.tags,
            BTreeSet::from(["security".to_owned(), "work".to_owned()])
        );
    }

    #[test]
    fn title_and_tag_limits_are_enforced() {
        let valid = login("valid title", "password");
        assert!(VaultEntry::new(
            EntryKind::Login,
            "t".repeat(MAX_TITLE_BYTES + 1),
            valid.data,
        )
        .is_err());
        let mut entry = login("mail", "password");
        assert!(entry.set_tags(["x".repeat(MAX_TAG_BYTES + 1)]).is_err());
    }

    #[test]
    fn payment_card_month_and_year_are_checked() {
        let invalid = EntryData::PaymentCard(PaymentCardData {
            cardholder: None,
            number: SecretText::new("4111111111111111").unwrap(),
            brand: Some("Visa".to_owned()),
            expiration_month: 13,
            expiration_year: 2030,
            verification_code: None,
            notes: None,
        });
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn document_mutations_append_a_valid_hash_chain() {
        let mut document = VaultDocument::new().unwrap();
        let id = document
            .insert_entry(login("mail", "correct horse battery staple"))
            .unwrap();
        let mut updated = document.entries[&id].clone();
        updated.favorite = true;
        document.replace_entry(updated).unwrap();
        document.validate().unwrap();
        assert_eq!(document.revision, 3);
        assert_eq!(document.audit_events.len(), 3);
        assert_eq!(document.entry_revisions(id).len(), 1);
        assert_eq!(
            document.entry_revisions(id)[0]
                .snapshot
                .data
                .secret_values()[0]
                .1
                .expose(),
            "correct horse battery staple"
        );
    }

    #[test]
    fn restoring_an_entry_revision_reverts_the_record_and_keeps_the_newer_version() {
        let mut document = VaultDocument::new().unwrap();
        let id = document
            .insert_entry(login("mail", "initial-secret"))
            .unwrap();
        let initial_revision = document.revision;
        let mut update = document.entries[&id].clone();
        if let EntryData::Login(data) = &mut update.data {
            data.password = SecretText::new("rotated-secret").unwrap();
        }
        document.replace_entry(update).unwrap();

        document
            .restore_entry_revision(id, initial_revision)
            .unwrap();
        let restored = &document.entries[&id];
        assert_eq!(
            restored.data.secret_values()[0].1.expose(),
            "initial-secret"
        );
        assert_eq!(document.entry_revisions(id).len(), 2);
        assert_eq!(
            document.entry_revisions(id)[1]
                .snapshot
                .data
                .secret_values()[0]
                .1
                .expose(),
            "rotated-secret"
        );
        assert_eq!(
            document.audit_events.last().unwrap().action,
            AuditAction::EntryRestored
        );
        document.validate().unwrap();
    }

    #[test]
    fn deleted_entry_revision_can_restore_the_removed_entry() {
        let mut document = VaultDocument::new().unwrap();
        let id = document
            .insert_entry(login("mail", "recoverable-secret"))
            .unwrap();
        let revision = document.revision;
        document.delete_entry(id).unwrap();
        assert!(!document.entries.contains_key(&id));
        assert!(document.entry_revisions(id)[0].deleted);

        document.restore_entry_revision(id, revision).unwrap();
        assert_eq!(
            document.entries[&id].data.secret_values()[0].1.expose(),
            "recoverable-secret"
        );
        document.validate().unwrap();
    }

    #[test]
    fn per_entry_revision_retention_discards_oldest_snapshots() {
        let mut document = VaultDocument::new().unwrap();
        document.settings.entry_history_limit = 2;
        let id = document.insert_entry(login("mail", "secret-0")).unwrap();
        for number in 1..=3 {
            let mut update = document.entries[&id].clone();
            if let EntryData::Login(data) = &mut update.data {
                data.password = SecretText::new(format!("secret-{number}")).unwrap();
            }
            document.replace_entry(update).unwrap();
        }
        let revisions = document.entry_revisions(id);
        assert_eq!(revisions.len(), 2);
        assert_eq!(
            revisions[0].snapshot.data.secret_values()[0].1.expose(),
            "secret-1"
        );
        assert_eq!(
            revisions[1].snapshot.data.secret_values()[0].1.expose(),
            "secret-2"
        );
        document.validate().unwrap();
    }

    #[test]
    fn bulk_tagging_updates_matching_entries_and_archives_prior_versions() {
        let mut document = VaultDocument::new().unwrap();
        let first = document
            .insert_entry(login("mail", "first-secret"))
            .unwrap();
        let second = document
            .insert_entry(login("bank", "second-secret"))
            .unwrap();
        let changed = document
            .update_entry_tags(
                &[first, second, first],
                &[" Finance ".to_owned(), "shared".to_owned()],
                &["old".to_owned()],
            )
            .unwrap();
        assert_eq!(changed, 2);
        assert!(document.entries[&first].tags.contains("finance"));
        assert!(document.entries[&second].tags.contains("shared"));
        assert_eq!(document.entry_revisions(first).len(), 1);
        assert_eq!(document.entry_revisions(second).len(), 1);
        document.validate().unwrap();
    }

    #[test]
    fn bulk_tagging_is_atomic_when_a_tag_is_invalid_or_conflicting() {
        let mut document = VaultDocument::new().unwrap();
        let id = document.insert_entry(login("mail", "secret")).unwrap();
        let previous_revision = document.revision;
        let too_long = "x".repeat(MAX_TAG_BYTES + 1);
        assert!(document.update_entry_tags(&[id], &[too_long], &[]).is_err());
        assert!(document
            .update_entry_tags(&[id], &["finance".to_owned()], &[" FINANCE ".to_owned()])
            .is_err());
        assert_eq!(document.revision, previous_revision);
        assert!(document.entries[&id].tags.is_empty());
        assert!(document.entry_revisions(id).is_empty());
    }

    #[test]
    fn bulk_favorites_are_atomic_audited_and_revisioned() {
        let mut document = VaultDocument::new().unwrap();
        let first = document
            .insert_entry(login("mail", "first-secret"))
            .unwrap();
        let second = document
            .insert_entry(login("bank", "second-secret"))
            .unwrap();
        let changed = document
            .set_favorite_for_entries(&[first, second, first], true)
            .unwrap();
        assert_eq!(changed, 2);
        assert!(document.entries[&first].favorite);
        assert!(document.entries[&second].favorite);
        assert_eq!(document.entry_revisions(first).len(), 1);
        assert_eq!(
            document
                .audit_events
                .iter()
                .filter(|event| event.summary == "entry marked as favorite")
                .count(),
            2
        );
        assert_eq!(
            document.set_favorite_for_entries(&[first], true).unwrap(),
            0
        );
        let revision_before = document.revision;
        assert!(document
            .set_favorite_for_entries(&[first, Uuid::new_v4()], false)
            .is_err());
        assert_eq!(document.revision, revision_before);
        assert!(document.entries[&first].favorite);
        document.validate().unwrap();
    }

    #[test]
    fn bulk_delete_is_atomic_and_retains_recoverable_tombstones() {
        let mut document = VaultDocument::new().unwrap();
        let first = document
            .insert_entry(login("mail", "first-secret"))
            .unwrap();
        let second = document
            .insert_entry(login("bank", "second-secret"))
            .unwrap();
        let previous_revision = document.revision;
        assert!(document.delete_entries(&[first, Uuid::new_v4()]).is_err());
        assert_eq!(document.revision, previous_revision);
        assert_eq!(document.entries.len(), 2);

        assert_eq!(document.delete_entries(&[first, second, first]).unwrap(), 2);
        assert!(document.entries.is_empty());
        assert!(document.entry_revisions(first)[0].deleted);
        assert!(document.entry_revisions(second)[0].deleted);
        assert!(!serde_json::to_string(&document.audit_events)
            .unwrap()
            .contains("first-secret"));
        document.validate().unwrap();
    }

    #[test]
    fn new_optional_history_fields_read_older_vault_json() {
        let document = VaultDocument::new().unwrap();
        let mut encoded = serde_json::to_value(document).unwrap();
        encoded.as_object_mut().unwrap().remove("entry_history");
        encoded["settings"]
            .as_object_mut()
            .unwrap()
            .remove("entry_history_limit");
        let decoded: VaultDocument = serde_json::from_value(encoded).unwrap();
        assert!(decoded.entry_history.is_empty());
        assert_eq!(decoded.settings.entry_history_limit, 20);
        decoded.validate().unwrap();
    }

    #[test]
    fn tampered_audit_summary_is_detected() {
        let mut document = VaultDocument::new().unwrap();
        document.audit_events[0].summary = "altered".to_owned();
        assert!(document.validate().is_err());
    }

    #[test]
    fn deletion_keeps_an_audit_tombstone_without_storing_secret_values() {
        let mut document = VaultDocument::new().unwrap();
        let id = document
            .insert_entry(login("mail", "password-never-copy-into-audit"))
            .unwrap();
        document.delete_entry(id).unwrap();
        let history = serde_json::to_string(&document.audit_events).unwrap();
        assert!(!history.contains("password-never-copy-into-audit"));
        assert_eq!(
            document.audit_events.last().unwrap().action,
            AuditAction::EntryDeleted
        );
    }

    #[test]
    fn custom_fields_use_secret_storage_and_validate_names() {
        let mut entry = login("mail", "some-secret");
        entry
            .add_custom_field(
                "recovery phrase",
                SecretText::new("alpha beta gamma").unwrap(),
            )
            .unwrap();
        assert_eq!(
            entry.custom_fields["recovery phrase"].expose(),
            "alpha beta gamma"
        );
        assert!(entry
            .add_custom_field("\0", SecretText::new("x").unwrap())
            .is_err());
    }

    #[test]
    fn expiration_comparison_uses_inclusive_boundary() {
        let mut entry = login("mail", "password");
        entry.expires_at = Some(50);
        assert!(!entry.is_expired_at(49));
        assert!(entry.is_expired_at(50));
    }

    #[test]
    fn schema_versions_are_rejected_before_use() {
        let mut document = VaultDocument::new().unwrap();
        document.schema_version += 1;
        assert!(document.validate().is_err());
    }
}
