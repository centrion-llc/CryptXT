use std::cmp::Reverse;
use std::collections::BTreeSet;

use anyhow::{bail, Result};
use serde::Serialize;
use uuid::Uuid;

use super::model::{EntryData, EntryKind, VaultDocument, VaultEntry};

const MAX_QUERY_BYTES: usize = 4096;
const MAX_QUERY_TERMS: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QueryFilter {
    Tag(String),
    Kind(EntryKind),
    Favorite,
    Expired,
    HasTotp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryTerm {
    pub value: String,
    pub negative: bool,
    pub filter: Option<QueryFilter>,
    pub phrase: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ParsedQuery {
    pub terms: Vec<QueryTerm>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct QueryMatch {
    pub entry_id: Uuid,
    pub title: String,
    pub kind: EntryKind,
    pub tags: Vec<String>,
    pub score: u32,
    pub matched_fields: Vec<String>,
    pub is_expired: bool,
    pub favorite: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct QueryOptions {
    pub include_secrets: bool,
    pub exact_tags: bool,
    pub kind: Option<EntryKind>,
    pub favorite_only: bool,
    pub expired_only: bool,
}

pub fn parse(input: &str) -> Result<ParsedQuery> {
    if input.len() > MAX_QUERY_BYTES {
        bail!("query exceeds the 4096-byte limit");
    }
    let raw_terms = tokenize(input)?;
    if raw_terms.len() > MAX_QUERY_TERMS {
        bail!("query contains more than 64 terms");
    }
    let mut terms = Vec::with_capacity(raw_terms.len());
    for (raw, phrase) in raw_terms {
        if raw.is_empty() {
            continue;
        }
        let (negative, token) = raw
            .strip_prefix('-')
            .map(|value| (true, value))
            .unwrap_or((false, raw.as_str()));
        if token.is_empty() {
            bail!("a negation marker must be followed by a term");
        }
        let filter = parse_filter(token)?;
        let value = filter
            .as_ref()
            .map(filter_value)
            .unwrap_or(token)
            .to_lowercase();
        terms.push(QueryTerm {
            value,
            negative,
            filter,
            phrase,
        });
    }
    Ok(ParsedQuery { terms })
}

fn tokenize(input: &str) -> Result<Vec<(String, bool)>> {
    let mut terms = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut had_quote = false;
    let mut escaped = false;

    for character in input.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' => {
                quoted = !quoted;
                had_quote = true;
            }
            whitespace if whitespace.is_whitespace() && !quoted => {
                if !current.is_empty() || had_quote {
                    terms.push((std::mem::take(&mut current), had_quote));
                    had_quote = false;
                }
            }
            other => current.push(other),
        }
    }
    if escaped {
        current.push('\\');
    }
    if quoted {
        bail!("query contains an unclosed quotation mark");
    }
    if !current.is_empty() || had_quote {
        terms.push((current, had_quote));
    }
    Ok(terms)
}

fn parse_filter(token: &str) -> Result<Option<QueryFilter>> {
    let Some((name, value)) = token.split_once(':') else {
        return Ok(None);
    };
    let name = name.to_ascii_lowercase();
    let value = value.trim();
    if value.is_empty() {
        bail!("query filter `{name}` requires a value");
    }
    let filter = match name.as_str() {
        "tag" => QueryFilter::Tag(value.to_lowercase()),
        "type" | "kind" => QueryFilter::Kind(parse_kind(value)?),
        "is" => match value.to_ascii_lowercase().as_str() {
            "favorite" | "favourite" => QueryFilter::Favorite,
            "expired" => QueryFilter::Expired,
            other => bail!("unknown `is:` query value `{other}`"),
        },
        "has" => match value.to_ascii_lowercase().as_str() {
            "totp" | "otp" => QueryFilter::HasTotp,
            other => bail!("unknown `has:` query value `{other}`"),
        },
        other => bail!("unknown query filter `{other}`"),
    };
    Ok(Some(filter))
}

fn parse_kind(value: &str) -> Result<EntryKind> {
    match value.to_ascii_lowercase().replace('-', "_").as_str() {
        "login" | "credential" => Ok(EntryKind::Login),
        "note" | "secure_note" => Ok(EntryKind::SecureNote),
        "card" | "payment_card" => Ok(EntryKind::PaymentCard),
        "api" | "api_token" => Ok(EntryKind::ApiToken),
        "ssh" | "ssh_key" => Ok(EntryKind::SshKey),
        "identity" => Ok(EntryKind::Identity),
        "license" | "software_license" => Ok(EntryKind::SoftwareLicense),
        "database" => Ok(EntryKind::Database),
        other => bail!("unknown vault entry type `{other}`"),
    }
}

fn filter_value(filter: &QueryFilter) -> &str {
    match filter {
        QueryFilter::Tag(value) => value,
        QueryFilter::Kind(kind) => kind.label(),
        QueryFilter::Favorite => "favorite",
        QueryFilter::Expired => "expired",
        QueryFilter::HasTotp => "totp",
    }
}

pub fn search(
    document: &VaultDocument,
    query: &ParsedQuery,
    now: i64,
    options: &QueryOptions,
) -> Vec<QueryMatch> {
    let mut matches: Vec<QueryMatch> = document
        .entries
        .values()
        .filter_map(|entry| evaluate_entry(entry, query, now, options))
        .collect();
    matches.sort_by_key(|item| {
        (
            Reverse(item.score),
            !item.favorite,
            item.title.to_lowercase(),
        )
    });
    matches
}

fn evaluate_entry(
    entry: &VaultEntry,
    query: &ParsedQuery,
    now: i64,
    options: &QueryOptions,
) -> Option<QueryMatch> {
    if options.kind.is_some_and(|kind| entry.kind != kind)
        || (options.favorite_only && !entry.favorite)
        || (options.expired_only && !entry.is_expired_at(now))
    {
        return None;
    }

    let mut score = 0u32;
    let mut matched_fields = BTreeSet::new();
    for term in &query.terms {
        let matched = if let Some(filter) = &term.filter {
            match filter {
                QueryFilter::Tag(tag) => entry.tags.iter().any(|candidate| {
                    if options.exact_tags {
                        candidate.eq_ignore_ascii_case(tag)
                    } else {
                        candidate.to_lowercase().contains(tag)
                    }
                }),
                QueryFilter::Kind(kind) => entry.kind == *kind,
                QueryFilter::Favorite => entry.favorite,
                QueryFilter::Expired => entry.is_expired_at(now),
                QueryFilter::HasTotp => matches!(
                    &entry.data,
                    EntryData::Login(data) if data.totp_secret.is_some()
                ),
            }
        } else {
            match_text(
                entry,
                &term.value,
                options.include_secrets,
                &mut matched_fields,
                &mut score,
            )
        };
        if term.negative && matched {
            return None;
        }
        if !term.negative && !matched {
            return None;
        }
    }

    if entry.favorite {
        score = score.saturating_add(2);
    }
    Some(QueryMatch {
        entry_id: entry.id,
        title: entry.title.clone(),
        kind: entry.kind,
        tags: entry.tags.iter().cloned().collect(),
        score,
        matched_fields: matched_fields.into_iter().collect(),
        is_expired: entry.is_expired_at(now),
        favorite: entry.favorite,
    })
}

fn match_text(
    entry: &VaultEntry,
    needle: &str,
    include_secrets: bool,
    matched_fields: &mut BTreeSet<String>,
    score: &mut u32,
) -> bool {
    let needle = needle.to_lowercase();
    let mut any = false;
    let title = entry.title.to_lowercase();
    if title == needle {
        *score = score.saturating_add(100);
        matched_fields.insert("title".to_owned());
        any = true;
    } else if title.starts_with(&needle) {
        *score = score.saturating_add(75);
        matched_fields.insert("title".to_owned());
        any = true;
    } else if title.contains(&needle) {
        *score = score.saturating_add(50);
        matched_fields.insert("title".to_owned());
        any = true;
    }
    for tag in &entry.tags {
        if tag.contains(&needle) {
            *score = score.saturating_add(30);
            matched_fields.insert("tag".to_owned());
            any = true;
            break;
        }
    }
    for value in entry.data.searchable_public_values() {
        if value.to_lowercase().contains(&needle) {
            *score = score.saturating_add(20);
            matched_fields.insert("metadata".to_owned());
            any = true;
            break;
        }
    }
    if include_secrets {
        for (field, value) in entry.data.secret_values() {
            if value.expose().to_lowercase().contains(&needle) {
                *score = score.saturating_add(10);
                matched_fields.insert(format!("secret:{field}"));
                any = true;
            }
        }
        for (field, value) in &entry.custom_fields {
            if value.expose().to_lowercase().contains(&needle) {
                *score = score.saturating_add(10);
                matched_fields.insert(format!("custom:{field}"));
                any = true;
            }
        }
    }
    any
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::vault::model::{LoginData, SecretText, VaultDocument};

    fn document() -> VaultDocument {
        let mut document = VaultDocument::new().unwrap();
        let mut entry = VaultEntry::new(
            EntryKind::Login,
            "Company Mail",
            EntryData::Login(LoginData {
                username: Some(SecretText::new("person@example.invalid").unwrap()),
                password: SecretText::new("classified-password").unwrap(),
                urls: vec!["https://mail.example.invalid".to_owned()],
                totp_secret: Some(SecretText::new("JBSWY3DPEHPK3PXP").unwrap()),
                notes: None,
            }),
        )
        .unwrap();
        entry.set_tags(["Work", "Email"]).unwrap();
        entry.favorite = true;
        entry.expires_at = Some(200);
        document.insert_entry(entry).unwrap();
        document
    }

    #[test]
    fn parser_supports_quoted_phrases_and_negation() {
        let parsed = parse("\"company mail\" -archived tag:work type:login").unwrap();
        assert_eq!(parsed.terms.len(), 4);
        assert!(parsed.terms[0].phrase);
        assert!(parsed.terms[1].negative);
        assert_eq!(
            parsed.terms[2].filter,
            Some(QueryFilter::Tag("work".to_owned()))
        );
    }

    #[test]
    fn parser_rejects_unclosed_quotes_unknown_filters_and_empty_filters() {
        assert!(parse("\"unfinished").is_err());
        assert!(parse("unknown:value").is_err());
        assert!(parse("tag:").is_err());
    }

    #[test]
    fn search_matches_title_and_scores_prefix_higher_than_substring() {
        let mut doc = document();
        let entry = doc.entries.values_mut().next().unwrap();
        entry.title = "CompanyMailbox".to_owned();
        entry.tags.clear();
        if let EntryData::Login(data) = &mut entry.data {
            data.urls.clear();
        }
        let prefix = search(
            &doc,
            &parse("company").unwrap(),
            100,
            &QueryOptions::default(),
        );
        let inner = search(
            &doc,
            &parse("mailbox").unwrap(),
            100,
            &QueryOptions::default(),
        );
        assert_eq!(prefix.len(), 1);
        assert_eq!(inner.len(), 1);
        assert!(prefix[0].score > inner[0].score);
    }

    #[test]
    fn secret_fields_are_ignored_by_default() {
        let doc = document();
        let found = search(
            &doc,
            &parse("classified-password").unwrap(),
            100,
            &QueryOptions::default(),
        );
        assert!(found.is_empty());
        let enabled = QueryOptions {
            include_secrets: true,
            ..QueryOptions::default()
        };
        assert_eq!(
            search(&doc, &parse("classified-password").unwrap(), 100, &enabled).len(),
            1
        );
    }

    #[test]
    fn tag_type_favorite_expired_and_totp_filters_compose() {
        let doc = document();
        let results = search(
            &doc,
            &parse("tag:work type:login is:favorite is:expired has:totp").unwrap(),
            200,
            &QueryOptions::default(),
        );
        assert_eq!(results.len(), 1);
        assert!(results[0].is_expired);
    }

    #[test]
    fn negative_terms_exclude_matching_entries() {
        let doc = document();
        let results = search(
            &doc,
            &parse("mail -tag:work").unwrap(),
            100,
            &QueryOptions::default(),
        );
        assert!(results.is_empty());
    }

    #[test]
    fn query_limits_bound_untrusted_input() {
        assert!(parse(&"x".repeat(MAX_QUERY_BYTES + 1)).is_err());
        let too_many = std::iter::repeat_n("x", MAX_QUERY_TERMS + 1)
            .collect::<Vec<_>>()
            .join(" ");
        assert!(parse(&too_many).is_err());
    }

    #[test]
    fn options_can_restrict_kind_and_favorite_status() {
        let doc = document();
        let no_favorites = QueryOptions {
            favorite_only: false,
            kind: Some(EntryKind::SecureNote),
            ..QueryOptions::default()
        };
        assert!(search(&doc, &parse("").unwrap(), 100, &no_favorites).is_empty());
        let favorite_only = QueryOptions {
            favorite_only: true,
            ..QueryOptions::default()
        };
        assert_eq!(
            search(&doc, &parse("").unwrap(), 100, &favorite_only).len(),
            1
        );
    }

    #[test]
    fn metadata_terms_match_urls_without_revealing_secrets() {
        let doc = document();
        let results = search(
            &doc,
            &parse("mail.example.invalid").unwrap(),
            100,
            &QueryOptions::default(),
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].matched_fields, vec!["metadata"]);
    }

    #[test]
    fn empty_document_has_no_matches() {
        let mut doc = VaultDocument::new().unwrap();
        doc.entries = BTreeMap::new();
        assert!(search(
            &doc,
            &parse("anything").unwrap(),
            0,
            &QueryOptions::default()
        )
        .is_empty());
    }
}
