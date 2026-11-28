use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::import_export::DuplicatePolicy;
use super::model::{
    ApiTokenData, AuditAction, EntryData, IdentityData, LoginData, PaymentCardData, SecretText,
    SecureNoteData, SoftwareLicenseData, VaultDocument, VaultEntry,
};
use super::storage;

pub const MAX_CSV_EXPORT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_CSV_RECORDS: usize = 100_000;
pub const MAX_CSV_COLUMNS: usize = 256;
pub const MAX_CSV_FIELD_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CsvRecord {
    pub starting_line: usize,
    pub fields: Vec<Zeroizing<String>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CsvTable {
    pub headers: Vec<String>,
    pub records: Vec<CsvRecord>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct MigrationReport {
    pub source_format: String,
    pub records_read: usize,
    pub entries_imported: usize,
    pub entries_replaced: usize,
    pub entries_skipped: usize,
    pub unsupported_records: usize,
    pub warnings: Vec<String>,
}

impl MigrationReport {
    pub fn has_warnings(&self) -> bool {
        self.unsupported_records > 0 || !self.warnings.is_empty()
    }
}

struct CsvColumns {
    indices: BTreeMap<String, usize>,
}

impl CsvColumns {
    fn new(headers: &[String]) -> Self {
        Self {
            indices: headers
                .iter()
                .enumerate()
                .map(|(index, name)| (name.to_ascii_lowercase(), index))
                .collect(),
        }
    }

    fn get<'a>(&self, record: &'a CsvRecord, names: &[&str]) -> Option<&'a str> {
        names.iter().find_map(|name| {
            self.indices
                .get(*name)
                .and_then(|index| record.fields.get(*index))
                .map(|value| value.as_str())
        })
    }
}

#[derive(Deserialize)]
struct BitwardenCustomField {
    name: String,
    value: Option<Zeroizing<String>>,
    #[serde(rename = "type")]
    field_type: Option<u8>,
}

pub fn load_bitwarden_csv(path: &Path) -> Result<CsvTable> {
    load_csv_file(path)
}

pub fn load_lastpass_csv(path: &Path) -> Result<CsvTable> {
    load_csv_file(path)
}

pub fn load_keepass_csv(path: &Path) -> Result<CsvTable> {
    load_csv_file(path)
}

fn load_csv_file(path: &Path) -> Result<CsvTable> {
    storage::reject_symlink(path)?;
    let metadata = fs::metadata(path)
        .with_context(|| format!("cannot inspect CSV export {}", path.display()))?;
    if !metadata.is_file() {
        bail!("CSV import source must be a regular file");
    }
    if metadata.len() > MAX_CSV_EXPORT_BYTES {
        bail!("CSV import exceeds the 64 MiB safety limit");
    }
    let file = fs::File::open(path)
        .with_context(|| format!("cannot open CSV export {}", path.display()))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    file.take(MAX_CSV_EXPORT_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("cannot read CSV export")?;
    if bytes.len() as u64 > MAX_CSV_EXPORT_BYTES {
        bail!("CSV import exceeds the 64 MiB safety limit");
    }
    let text = std::str::from_utf8(&bytes).context("CSV export must use UTF-8 encoding")?;
    parse_csv(text)
}

pub fn parse_csv(input: &str) -> Result<CsvTable> {
    if input.len() as u64 > MAX_CSV_EXPORT_BYTES {
        bail!("CSV input exceeds the 64 MiB safety limit");
    }
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut records = Vec::new();
    let mut row = Vec::new();
    let mut field = Zeroizing::new(String::new());
    let mut characters = input.chars().peekable();
    let mut line = 1usize;
    let mut row_start = 1usize;
    let mut in_quotes = false;
    let mut after_quote = false;
    let mut field_started = false;

    while let Some(character) = characters.next() {
        if in_quotes {
            if character == '"' {
                if characters.peek() == Some(&'"') {
                    characters.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                    after_quote = true;
                }
            } else {
                if character == '\n' || (character == '\r' && characters.peek() != Some(&'\n')) {
                    line += 1;
                }
                field.push(character);
            }
        } else if after_quote {
            match character {
                ',' => {
                    push_field(&mut row, &mut field)?;
                    after_quote = false;
                    field_started = false;
                }
                '\n' => {
                    push_field(&mut row, &mut field)?;
                    push_record(&mut records, &mut row, row_start)?;
                    line += 1;
                    row_start = line;
                    after_quote = false;
                    field_started = false;
                }
                '\r' => {
                    if characters.peek() == Some(&'\n') {
                        characters.next();
                    }
                    push_field(&mut row, &mut field)?;
                    push_record(&mut records, &mut row, row_start)?;
                    line += 1;
                    row_start = line;
                    after_quote = false;
                    field_started = false;
                }
                ' ' | '\t' => {}
                _ => bail!("malformed CSV near line {line}: unexpected data after a quoted field"),
            }
        } else {
            match character {
                '"' if !field_started && field.is_empty() => {
                    in_quotes = true;
                    field_started = true;
                }
                '"' => {
                    bail!("malformed CSV near line {line}: quote appears inside an unquoted field")
                }
                ',' => {
                    push_field(&mut row, &mut field)?;
                    field_started = false;
                }
                '\n' => {
                    push_field(&mut row, &mut field)?;
                    push_record(&mut records, &mut row, row_start)?;
                    line += 1;
                    row_start = line;
                    field_started = false;
                }
                '\r' => {
                    if characters.peek() == Some(&'\n') {
                        characters.next();
                    }
                    push_field(&mut row, &mut field)?;
                    push_record(&mut records, &mut row, row_start)?;
                    line += 1;
                    row_start = line;
                    field_started = false;
                }
                _ => {
                    field.push(character);
                    field_started = true;
                }
            }
        }
        if field.len() > MAX_CSV_FIELD_BYTES {
            bail!("CSV field near line {line} exceeds the 2 MiB safety limit");
        }
        if row.len() >= MAX_CSV_COLUMNS {
            bail!("CSV record near line {line} exceeds the 256-column safety limit");
        }
        if records.len() > MAX_CSV_RECORDS {
            bail!("CSV input exceeds the 100,000-record safety limit");
        }
    }

    if in_quotes {
        bail!("CSV ends inside a quoted field starting at or before line {row_start}");
    }
    if after_quote || !field.is_empty() || !row.is_empty() {
        push_field(&mut row, &mut field)?;
        push_record(&mut records, &mut row, row_start)?;
    }
    if records.is_empty() {
        bail!("CSV export is empty");
    }

    let header_record = records.remove(0);
    let headers: Vec<String> = header_record
        .fields
        .iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .collect();
    if headers.is_empty() || headers.iter().any(String::is_empty) {
        bail!("CSV export contains an empty header");
    }
    if headers.len() > MAX_CSV_COLUMNS {
        bail!("CSV export contains more than 256 columns");
    }
    let mut unique = std::collections::BTreeSet::new();
    if headers.iter().any(|header| !unique.insert(header)) {
        bail!("CSV export contains duplicate column headers");
    }
    Ok(CsvTable { headers, records })
}

pub fn merge_bitwarden_csv(
    destination: &mut VaultDocument,
    table: &CsvTable,
    duplicate_policy: DuplicatePolicy,
) -> Result<MigrationReport> {
    destination
        .validate()
        .context("destination vault is invalid")?;
    let columns = CsvColumns::new(&table.headers);
    if !columns.indices.contains_key("name") || !columns.indices.contains_key("type") {
        bail!("CSV is missing required Bitwarden `name` or `type` columns");
    }
    let mut report = MigrationReport {
        source_format: "bitwarden_csv".to_owned(),
        records_read: table.records.len(),
        ..MigrationReport::default()
    };
    let mut incoming = Vec::new();
    for record in &table.records {
        validate_record_width(record, table.headers.len(), "Bitwarden")?;
        match parse_bitwarden_record(record, &columns) {
            Ok(Some(entry)) => incoming.push(entry),
            Ok(None) => {
                report.unsupported_records += 1;
                report.warnings.push(format!(
                    "record at line {} has an unsupported type or no name and was skipped",
                    record.starting_line
                ));
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Bitwarden record at line {} is invalid",
                        record.starting_line
                    )
                });
            }
        }
    }

    let mut candidate = destination.clone();
    merge_incoming_entries(&mut candidate, incoming, duplicate_policy, &mut report)?;
    candidate.record(
        AuditAction::VaultImported,
        None,
        &format!(
            "Bitwarden CSV imported {} entries; skipped {}; unsupported {}",
            report.entries_imported, report.entries_skipped, report.unsupported_records
        ),
    )?;
    *destination = candidate;
    Ok(report)
}

pub fn merge_lastpass_csv(
    destination: &mut VaultDocument,
    table: &CsvTable,
    duplicate_policy: DuplicatePolicy,
) -> Result<MigrationReport> {
    destination
        .validate()
        .context("destination vault is invalid")?;
    let columns = CsvColumns::new(&table.headers);
    for required in ["name", "url", "username", "password", "extra"] {
        if !columns.indices.contains_key(required) {
            bail!("CSV is missing required LastPass `{required}` column");
        }
    }

    let mut report = MigrationReport {
        source_format: "lastpass_csv".to_owned(),
        records_read: table.records.len(),
        ..MigrationReport::default()
    };
    let mut incoming = Vec::new();
    for record in &table.records {
        validate_record_width(record, table.headers.len(), "LastPass")?;
        match parse_lastpass_record(record, &columns) {
            Ok(Some(entry)) => incoming.push(entry),
            Ok(None) => {
                report.unsupported_records += 1;
                report.warnings.push(format!(
                    "record at line {} has no importable title or secret and was skipped",
                    record.starting_line
                ));
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "LastPass record at line {} is invalid",
                        record.starting_line
                    )
                });
            }
        }
    }

    let mut candidate = destination.clone();
    merge_incoming_entries(&mut candidate, incoming, duplicate_policy, &mut report)?;
    candidate.record(
        AuditAction::VaultImported,
        None,
        &format!(
            "LastPass CSV imported {} entries; skipped {}; unsupported {}",
            report.entries_imported, report.entries_skipped, report.unsupported_records
        ),
    )?;
    *destination = candidate;
    Ok(report)
}

pub fn merge_keepass_csv(
    destination: &mut VaultDocument,
    table: &CsvTable,
    duplicate_policy: DuplicatePolicy,
) -> Result<MigrationReport> {
    destination
        .validate()
        .context("destination vault is invalid")?;
    let columns = CsvColumns::new(&table.headers);
    if !["title", "account", "name", "entry"]
        .iter()
        .any(|column| columns.indices.contains_key(*column))
    {
        bail!("CSV is missing a KeePass `title`, `account`, or `name` column");
    }
    if !columns.indices.contains_key("password") {
        bail!("CSV is missing the KeePass `password` column");
    }

    let mut report = MigrationReport {
        source_format: "keepass_csv".to_owned(),
        records_read: table.records.len(),
        ..MigrationReport::default()
    };
    let mut incoming = Vec::new();
    for record in &table.records {
        validate_record_width(record, table.headers.len(), "KeePass")?;
        match parse_keepass_record(record, &columns) {
            Ok(Some(entry)) => incoming.push(entry),
            Ok(None) => {
                report.unsupported_records += 1;
                report.warnings.push(format!(
                    "record at line {} has no importable title or credential and was skipped",
                    record.starting_line
                ));
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("KeePass record at line {} is invalid", record.starting_line)
                });
            }
        }
    }

    let mut candidate = destination.clone();
    merge_incoming_entries(&mut candidate, incoming, duplicate_policy, &mut report)?;
    candidate.record(
        AuditAction::VaultImported,
        None,
        &format!(
            "KeePass CSV imported {} entries; skipped {}; unsupported {}",
            report.entries_imported, report.entries_skipped, report.unsupported_records
        ),
    )?;
    *destination = candidate;
    Ok(report)
}

fn parse_keepass_record(record: &CsvRecord, columns: &CsvColumns) -> Result<Option<VaultEntry>> {
    let title = columns
        .get(record, &["title", "account", "name", "entry"])
        .unwrap_or_default()
        .trim();
    if title.is_empty() {
        return Ok(None);
    }
    let password = columns.get(record, &["password"]).unwrap_or_default();
    let username = columns.get(record, &["login name", "username", "user name"]);
    let notes = columns.get(record, &["notes", "comments", "comment"]);
    let group = nonempty_text(columns.get(record, &["group", "group path", "folder"]));
    let data = if password.is_empty() {
        let Some(notes) = nonempty_text(notes) else {
            return Ok(None);
        };
        EntryData::SecureNote(SecureNoteData {
            body: SecretText::from_zeroizing(Zeroizing::new(notes))?,
            category: group.clone(),
        })
    } else {
        let urls = nonempty_text(columns.get(record, &["url", "web site", "website"]))
            .into_iter()
            .collect();
        EntryData::Login(LoginData {
            username: nonempty_secret(username)?,
            password: SecretText::from_zeroizing(Zeroizing::new(password.to_owned()))?,
            urls,
            totp_secret: nonempty_secret(columns.get(record, &["totp", "totp secret"]))?,
            notes: nonempty_secret(notes)?,
        })
    };
    let mut entry = VaultEntry::new(data.kind(), title, data)?;
    if let Some(group) = group {
        entry.set_tags([group])?;
    }
    entry.validate()?;
    Ok(Some(entry))
}

fn parse_lastpass_record(record: &CsvRecord, columns: &CsvColumns) -> Result<Option<VaultEntry>> {
    let title = columns.get(record, &["name"]).unwrap_or_default().trim();
    if title.is_empty() {
        return Ok(None);
    }
    let url = columns.get(record, &["url"]).unwrap_or_default().trim();
    let grouping = nonempty_text(columns.get(record, &["grouping"]));
    let favorite = parse_boolean(columns.get(record, &["fav", "favorite"]));
    let extra = columns
        .get(record, &["extra"])
        .unwrap_or_default()
        .to_owned();
    let data = if url.eq_ignore_ascii_case("http://sn") || url.eq_ignore_ascii_case("https://sn") {
        if extra.is_empty() {
            return Ok(None);
        }
        EntryData::SecureNote(SecureNoteData {
            body: SecretText::from_zeroizing(Zeroizing::new(extra))?,
            category: grouping.clone(),
        })
    } else {
        let password = columns.get(record, &["password"]).unwrap_or_default();
        if password.is_empty() {
            return Ok(None);
        }
        let urls = nonempty_text(Some(url)).into_iter().collect();
        EntryData::Login(LoginData {
            username: nonempty_secret(columns.get(record, &["username"]))?,
            password: SecretText::from_zeroizing(Zeroizing::new(password.to_owned()))?,
            urls,
            totp_secret: None,
            notes: nonempty_secret(Some(&extra))?,
        })
    };
    let mut entry = VaultEntry::new(data.kind(), title, data)?;
    entry.favorite = favorite;
    if let Some(grouping) = grouping {
        entry.set_tags([grouping])?;
    }
    entry.validate()?;
    Ok(Some(entry))
}

fn validate_record_width(record: &CsvRecord, expected: usize, format: &str) -> Result<()> {
    if record.fields.len() != expected {
        bail!(
            "{format} CSV record at line {} has {} fields but the header defines {expected}",
            record.starting_line,
            record.fields.len()
        );
    }
    Ok(())
}

fn merge_incoming_entries(
    candidate: &mut VaultDocument,
    incoming: Vec<VaultEntry>,
    duplicate_policy: DuplicatePolicy,
    report: &mut MigrationReport,
) -> Result<()> {
    let mut identity_ids: BTreeMap<[u8; 32], Uuid> = candidate
        .entries
        .values()
        .map(|entry| (entry_identity(entry), entry.id))
        .collect();
    let mut incoming_identities = std::collections::BTreeSet::new();
    if duplicate_policy == DuplicatePolicy::Fail {
        for entry in &incoming {
            let identity = entry_identity(entry);
            if identity_ids.contains_key(&identity) || !incoming_identities.insert(identity) {
                bail!("CSV import contains a duplicate account identity");
            }
        }
    }

    for mut entry in incoming {
        let identity = entry_identity(&entry);
        match identity_ids.get(&identity).copied() {
            Some(_) if duplicate_policy == DuplicatePolicy::Skip => {
                report.entries_skipped += 1;
            }
            Some(id) if duplicate_policy == DuplicatePolicy::Replace => {
                entry.id = id;
                candidate.replace_entry(entry)?;
                report.entries_replaced += 1;
            }
            Some(_) => unreachable!("duplicate conflicts were preflighted"),
            None => {
                let id = candidate.insert_entry(entry)?;
                identity_ids.insert(identity, id);
                report.entries_imported += 1;
            }
        }
    }
    Ok(())
}

fn parse_bitwarden_record(record: &CsvRecord, columns: &CsvColumns) -> Result<Option<VaultEntry>> {
    let title = columns.get(record, &["name"]).unwrap_or_default().trim();
    let kind = columns
        .get(record, &["type"])
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if title.is_empty() {
        return Ok(None);
    }
    let data = match kind.as_str() {
        "login" => {
            let username = nonempty_secret(columns.get(record, &["login_username"]))?;
            let password = SecretText::from_zeroizing(Zeroizing::new(
                columns
                    .get(record, &["login_password"])
                    .unwrap_or_default()
                    .to_owned(),
            ))?;
            let totp_secret = nonempty_secret(columns.get(record, &["login_totp"]))?;
            let urls = columns
                .get(record, &["login_uri"])
                .into_iter()
                .flat_map(|value| value.split(';'))
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect();
            let notes = nonempty_secret(columns.get(record, &["notes"]))?;
            EntryData::Login(LoginData {
                username,
                password,
                urls,
                totp_secret,
                notes,
            })
        }
        "note" | "securenote" | "secure_note" => {
            let body = columns
                .get(record, &["notes"])
                .unwrap_or_default()
                .to_owned();
            if body.is_empty() {
                return Ok(None);
            }
            EntryData::SecureNote(SecureNoteData {
                body: SecretText::new(body)?,
                category: Some("Imported".to_owned()),
            })
        }
        "card" => EntryData::PaymentCard(PaymentCardData {
            cardholder: nonempty_secret(columns.get(record, &["card_cardholder"]))?,
            number: SecretText::new(
                columns
                    .get(record, &["card_number"])
                    .unwrap_or_default()
                    .to_owned(),
            )?,
            brand: nonempty_text(columns.get(record, &["card_brand"])),
            expiration_month: required_number(columns.get(record, &["card_exp_month"]))?,
            expiration_year: required_number(columns.get(record, &["card_exp_year"]))?,
            verification_code: nonempty_secret(columns.get(record, &["card_code"]))?,
            notes: nonempty_secret(columns.get(record, &["notes"]))?,
        }),
        "identity" => EntryData::Identity(IdentityData {
            email: nonempty_secret(columns.get(record, &["identity_email"]))?,
            phone: nonempty_secret(columns.get(record, &["identity_phone"]))?,
            company: nonempty_text(columns.get(record, &["identity_company"])),
            notes: nonempty_secret(columns.get(record, &["notes"]))?,
        }),
        "apikey" | "api_key" | "apitoken" | "api_token" => EntryData::ApiToken(ApiTokenData {
            token: SecretText::new(
                columns
                    .get(record, &["api_token", "token", "notes"])
                    .unwrap_or_default()
                    .to_owned(),
            )?,
            endpoint: nonempty_text(columns.get(record, &["api_endpoint", "endpoint"])),
            scopes: Default::default(),
            expires_at: None,
        }),
        "softwarelicense" | "software_license" | "license" => {
            EntryData::SoftwareLicense(SoftwareLicenseData {
                product: nonempty_text(columns.get(record, &["product", "name"])),
                license_key: SecretText::new(
                    columns
                        .get(record, &["license_key", "license", "notes"])
                        .unwrap_or_default()
                        .to_owned(),
                )?,
                vendor: nonempty_text(columns.get(record, &["vendor"])),
                expires_at: None,
            })
        }
        _ => return Ok(None),
    };

    let entry_kind = data.kind();
    let mut entry = VaultEntry::new(entry_kind, title, data)?;
    if parse_boolean(columns.get(record, &["favorite"])) {
        entry.favorite = true;
    }
    if let Some(folder) = nonempty_text(columns.get(record, &["folder"])) {
        entry.set_tags([folder])?;
    }
    if let Some(encoded_fields) = columns
        .get(record, &["fields"])
        .filter(|value| !value.trim().is_empty())
    {
        match serde_json::from_str::<Vec<BitwardenCustomField>>(encoded_fields) {
            Ok(fields) => {
                for field in fields {
                    if field.field_type == Some(1) || field.value.is_some() {
                        if let Some(value) = field.value {
                            entry
                                .add_custom_field(field.name, SecretText::from_zeroizing(value)?)?;
                        }
                    }
                }
            }
            Err(_) => {
                // Third-party exports sometimes place non-JSON custom-field text in this column.
                // It is deliberately skipped instead of being copied into an untyped secret.
            }
        }
    }
    entry.validate()?;
    Ok(Some(entry))
}

fn entry_identity(entry: &VaultEntry) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(entry.kind.label().as_bytes());
    let login_has_stable_identity = matches!(
        &entry.data,
        EntryData::Login(data)
            if data.username.is_some() || !data.urls.is_empty()
    );
    if !login_has_stable_identity {
        add_identity_part(&mut hasher, &entry.title.to_lowercase());
    }
    match &entry.data {
        EntryData::Login(data) => {
            if let Some(username) = &data.username {
                add_identity_part(&mut hasher, username.expose());
            }
            for url in &data.urls {
                add_identity_part(&mut hasher, &url.to_lowercase());
            }
        }
        EntryData::PaymentCard(data) => {
            if let Some(brand) = &data.brand {
                add_identity_part(&mut hasher, &brand.to_lowercase());
            }
            let number = data.number.expose();
            let suffix = number
                .chars()
                .rev()
                .take(4)
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>();
            add_identity_part(&mut hasher, &suffix);
        }
        EntryData::SecureNote(data) => {
            if let Some(category) = &data.category {
                add_identity_part(&mut hasher, &category.to_lowercase());
            }
        }
        EntryData::ApiToken(data) => {
            if let Some(endpoint) = &data.endpoint {
                add_identity_part(&mut hasher, &endpoint.to_lowercase());
            }
        }
        EntryData::Identity(data) => {
            if let Some(email) = &data.email {
                add_identity_part(&mut hasher, &email.expose().to_lowercase());
            }
        }
        EntryData::Database(data) => {
            if let Some(host) = &data.host {
                add_identity_part(&mut hasher, &host.to_lowercase());
            }
            if let Some(username) = &data.username {
                add_identity_part(&mut hasher, username.expose());
            }
        }
        EntryData::SshKey(_) | EntryData::SoftwareLicense(_) => {}
    }
    hasher.finalize().into()
}

fn add_identity_part(hasher: &mut Sha256, value: &str) {
    let length = value.len() as u64;
    hasher.update(length.to_be_bytes());
    hasher.update(value.as_bytes());
}

fn nonempty_secret(value: Option<&str>) -> Result<Option<SecretText>> {
    value
        .filter(|value| !value.is_empty())
        .map(|value| SecretText::from_zeroizing(Zeroizing::new(value.to_owned())))
        .transpose()
}

fn nonempty_text(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn parse_boolean(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "true" | "yes" | "1"
        )
    })
}

fn parse_optional_number<T>(value: Option<&str>) -> Result<Option<T>>
where
    T: std::str::FromStr,
{
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid numeric CSV field"))
        })
        .transpose()
}

fn required_number<T>(value: Option<&str>) -> Result<T>
where
    T: std::str::FromStr,
{
    parse_optional_number(value)?.context("required numeric CSV field is missing")
}

fn push_field(row: &mut Vec<Zeroizing<String>>, field: &mut Zeroizing<String>) -> Result<()> {
    if row.len() >= MAX_CSV_COLUMNS {
        bail!("CSV record exceeds the 256-column safety limit");
    }
    row.push(std::mem::replace(field, Zeroizing::new(String::new())));
    Ok(())
}

fn push_record(
    records: &mut Vec<CsvRecord>,
    row: &mut Vec<Zeroizing<String>>,
    line: usize,
) -> Result<()> {
    if row.iter().all(|field| field.is_empty()) {
        row.clear();
        return Ok(());
    }
    if records.len() > MAX_CSV_RECORDS {
        bail!("CSV input exceeds the 100,000-record safety limit");
    }
    records.push(CsvRecord {
        starting_line: line,
        fields: std::mem::take(row),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::import_export::DuplicatePolicy;
    use crate::vault::model::EntryKind;

    const EXPORT: &str = concat!(
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\r\n",
        "Personal,true,login,Mail,Private note,,0,https://mail.example.invalid,operator@example.invalid,VerySecretValue1!,JBSWY3DPEHPK3PXP\r\n",
        "Personal,false,note,Recovery,\"line one\r\nline two\",,0,,,,\r\n",
        "Personal,false,unsupported,Ignored,,,,,,,\r\n",
    );

    const LASTPASS_EXPORT: &str = concat!(
        "url,username,password,extra,name,grouping,fav\r\n",
        "https://mail.example.invalid,operator@example.invalid,\"Comma,Secret2!\",Recovery detail,Mail,Work,1\r\n",
        "http://sn,,,recovery phrase,Recovery,Personal,0\r\n",
    );

    const KEEPASS_EXPORT: &str = concat!(
        "Account,Login Name,Password,URL,Comments,Group,TOTP\r\n",
        "Build dashboard,operator,KeepassSecret-93!,https://build.example.invalid,rotate on release,Engineering,JBSWY3DPEHPK3PXP\r\n",
        "Recovery note,,,,offline phrase,Operations,\r\n",
    );

    #[test]
    fn csv_parser_handles_escaped_quotes_multiline_values_and_bom() {
        let table = parse_csv(&format!("\u{feff}{EXPORT}")).unwrap();
        assert_eq!(table.headers[0], "folder");
        assert_eq!(table.records.len(), 3);
        assert!(table.records[1].fields[4].contains("line one\r\nline two"));
        let escaped = parse_csv("name,notes\nA,\"an \"\"escaped\"\" quote\"\n").unwrap();
        assert_eq!(
            escaped.records[0].fields[1].as_str(),
            "an \"escaped\" quote"
        );
    }

    #[test]
    fn csv_parser_rejects_ambiguous_or_malformed_documents() {
        assert!(parse_csv("name,name\nA,B\n").is_err());
        assert!(parse_csv("name,type\n\"unfinished,login").is_err());
        assert!(parse_csv("name,type\nA\"B,login\n").is_err());
        assert!(parse_csv("\n\r\n").is_err());
    }

    #[test]
    fn csv_parser_enforces_field_and_column_limits() {
        let oversized_field = format!(
            "title,notes\nentry,{}\n",
            "x".repeat(MAX_CSV_FIELD_BYTES + 1)
        );
        assert!(parse_csv(&oversized_field).is_err());

        let oversized_header = (0..=MAX_CSV_COLUMNS)
            .map(|index| format!("field{index}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_csv(&format!("{oversized_header}\n\n")).is_err());

        let oversized_records = (0..=MAX_CSV_RECORDS)
            .map(|_| "record,value\n")
            .collect::<String>();
        assert!(parse_csv(&oversized_records).is_err());
    }

    #[test]
    fn bitwarden_import_maps_records_redacts_report_and_is_idempotent() {
        let table = parse_csv(EXPORT).unwrap();
        let mut destination = VaultDocument::new().unwrap();
        let first = merge_bitwarden_csv(&mut destination, &table, DuplicatePolicy::Skip).unwrap();
        assert_eq!(first.entries_imported, 2);
        assert_eq!(first.unsupported_records, 1);
        assert_eq!(destination.entries.len(), 2);
        let login = destination
            .entries
            .values()
            .find(|entry| entry.kind == EntryKind::Login)
            .unwrap();
        assert!(login.favorite);
        assert!(login.tags.contains("personal"));
        assert!(serde_json::to_string(&first)
            .unwrap()
            .contains("unsupported"));
        assert!(!serde_json::to_string(&first)
            .unwrap()
            .contains("VerySecretValue1!"));

        let second = merge_bitwarden_csv(&mut destination, &table, DuplicatePolicy::Skip).unwrap();
        assert_eq!(second.entries_imported, 0);
        assert_eq!(second.entries_skipped, 2);
        assert_eq!(destination.entries.len(), 2);
    }

    #[test]
    fn duplicate_fail_policy_is_transactional_and_replace_preserves_entry_id() {
        let table = parse_csv(EXPORT).unwrap();
        let mut destination = VaultDocument::new().unwrap();
        merge_bitwarden_csv(&mut destination, &table, DuplicatePolicy::Skip).unwrap();
        let old_revision = destination.revision;
        let old_id = destination.entries.values().next().unwrap().id;
        assert!(merge_bitwarden_csv(&mut destination, &table, DuplicatePolicy::Fail).is_err());
        assert_eq!(destination.revision, old_revision);
        let report =
            merge_bitwarden_csv(&mut destination, &table, DuplicatePolicy::Replace).unwrap();
        assert_eq!(report.entries_replaced, 2);
        assert!(destination.entries.contains_key(&old_id));
    }

    #[test]
    fn custom_field_values_are_imported_as_zeroizing_secrets() {
        let csv = "type,name,fields,login_password\nlogin,Mail,\"[{\"\"name\"\":\"\"recovery\"\",\"\"value\"\":\"\"fieldsecret\"\",\"\"type\"\":1}]\",password\n";
        let table = parse_csv(csv).unwrap();
        let mut destination = VaultDocument::new().unwrap();
        merge_bitwarden_csv(&mut destination, &table, DuplicatePolicy::Skip).unwrap();
        let entry = destination.entries.values().next().unwrap();
        assert_eq!(entry.custom_fields["recovery"].expose(), "fieldsecret");
    }

    #[test]
    fn lastpass_import_maps_logins_notes_favorites_and_groups() {
        let table = parse_csv(LASTPASS_EXPORT).unwrap();
        let mut destination = VaultDocument::new().unwrap();
        let report = merge_lastpass_csv(&mut destination, &table, DuplicatePolicy::Skip).unwrap();
        assert_eq!(report.source_format, "lastpass_csv");
        assert_eq!(report.entries_imported, 2);
        assert_eq!(destination.entries.len(), 2);

        let login = destination
            .entries
            .values()
            .find(|entry| entry.kind == EntryKind::Login)
            .unwrap();
        assert!(login.favorite);
        assert!(login.tags.contains("work"));
        assert_eq!(login.data.secret_values()[0].1.expose(), "Comma,Secret2!");

        let note = destination
            .entries
            .values()
            .find(|entry| entry.kind == EntryKind::SecureNote)
            .unwrap();
        assert_eq!(note.data.secret_values()[0].1.expose(), "recovery phrase");
        assert!(note.tags.contains("personal"));
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("recovery phrase"));

        let second = merge_lastpass_csv(&mut destination, &table, DuplicatePolicy::Skip).unwrap();
        assert_eq!(second.entries_imported, 0);
        assert_eq!(second.entries_skipped, 2);
    }

    #[test]
    fn lastpass_import_fails_transactionally_on_duplicate_conflict_or_bad_row_width() {
        let table = parse_csv(LASTPASS_EXPORT).unwrap();
        let mut destination = VaultDocument::new().unwrap();
        merge_lastpass_csv(&mut destination, &table, DuplicatePolicy::Skip).unwrap();
        let previous_revision = destination.revision;
        assert!(merge_lastpass_csv(&mut destination, &table, DuplicatePolicy::Fail).is_err());
        assert_eq!(destination.revision, previous_revision);

        let malformed = parse_csv("url,username,password,extra,name,grouping,fav\nhttps://example.invalid,a,pass,n,name,group\n").unwrap();
        assert!(merge_lastpass_csv(&mut destination, &malformed, DuplicatePolicy::Skip).is_err());
        assert_eq!(destination.revision, previous_revision);
    }

    #[test]
    fn keepass_import_is_case_insensitive_idempotent_and_secret_safe() {
        let table = parse_csv(KEEPASS_EXPORT).unwrap();
        let mut destination = VaultDocument::new().unwrap();
        let report = merge_keepass_csv(&mut destination, &table, DuplicatePolicy::Skip).unwrap();
        assert_eq!(report.source_format, "keepass_csv");
        assert_eq!(report.entries_imported, 2);
        let login = destination
            .entries
            .values()
            .find(|entry| entry.kind == EntryKind::Login)
            .unwrap();
        assert_eq!(
            login.data.secret_values()[0].1.expose(),
            "KeepassSecret-93!"
        );
        assert!(login.tags.contains("engineering"));
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("KeepassSecret-93!"));
        let repeated = merge_keepass_csv(&mut destination, &table, DuplicatePolicy::Skip).unwrap();
        assert_eq!(repeated.entries_imported, 0);
        assert_eq!(repeated.entries_skipped, 2);
        assert_eq!(destination.entries.len(), 2);
    }

    #[test]
    fn keepass_import_requires_recognized_headers_and_is_atomic_on_bad_rows() {
        let mut destination = VaultDocument::new().unwrap();
        assert!(merge_keepass_csv(
            &mut destination,
            &parse_csv("label,secret\na,b\n").unwrap(),
            DuplicatePolicy::Skip
        )
        .is_err());
        assert!(merge_keepass_csv(
            &mut destination,
            &parse_csv("title,username\naccount,user\n").unwrap(),
            DuplicatePolicy::Skip
        )
        .is_err());

        let table = parse_csv(KEEPASS_EXPORT).unwrap();
        merge_keepass_csv(&mut destination, &table, DuplicatePolicy::Skip).unwrap();
        let before = destination.revision;
        assert!(merge_keepass_csv(&mut destination, &table, DuplicatePolicy::Fail).is_err());
        assert_eq!(destination.revision, before);
        let malformed = parse_csv("title,password,group\nentry,secret,group\nshort,row\n").unwrap();
        assert!(merge_keepass_csv(&mut destination, &malformed, DuplicatePolicy::Skip).is_err());
        assert_eq!(destination.revision, before);
    }
}
