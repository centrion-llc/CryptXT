use std::io::{Cursor, Write};

use age::secrecy::ExposeSecret;
use tempfile::{tempdir, NamedTempFile};

use crate::archive::{self, ArchivePackOptions};
use crate::config::{ConfigStore, CryptxtConfig};
use crate::crypto;
use crate::diagnostics::{self, DiagnosticStatus};
use crate::manifest::{self, ManifestOptions};
use crate::sarif;
use crate::scanner::{self, CustomTokenRule, ScanOptions, SecretSeverity};
use crate::vault::import_export::DuplicatePolicy;
use crate::vault::migration;
use crate::vault::model::{EntryData, EntryKind, LoginData, SecretText, VaultDocument, VaultEntry};
use crate::vault::policy::{self, PolicyProfile};
use crate::vault::repository::VaultRepository;
use crate::vault::summary;

fn login(title: &str, password: &str) -> VaultEntry {
    VaultEntry::new(
        EntryKind::Login,
        title,
        EntryData::Login(LoginData {
            username: Some(SecretText::new("release-user@example.invalid").unwrap()),
            password: SecretText::new(password).unwrap(),
            urls: vec!["https://service.example.invalid".to_owned()],
            totp_secret: None,
            notes: None,
        }),
    )
    .unwrap()
}

fn identity_file(identity: &age::x25519::Identity) -> NamedTempFile {
    let private_identity = identity.to_string();
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "{}", private_identity.expose_secret()).unwrap();
    file
}

#[test]
fn age_streaming_encryption_authenticates_binary_and_armored_round_trips() {
    let identity = age::x25519::Identity::generate();
    let recipients = vec![identity.to_public().to_string()];
    let private_identity = identity_file(&identity);
    let paths = vec![private_identity.path().to_owned()];
    for armored in [false, true] {
        let mut encrypted = Vec::new();
        crypto::encrypt(
            &mut Cursor::new(b"binary payload\0with a terminal newline\n"),
            &mut encrypted,
            &recipients,
            None,
            armored,
        )
        .unwrap();
        if armored {
            assert!(encrypted.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"));
        } else {
            assert!(encrypted.starts_with(b"age-encryption.org/v1\n"));
        }

        let mut plaintext = Vec::new();
        crypto::decrypt_auto(&mut Cursor::new(&encrypted), &mut plaintext, &paths).unwrap();
        assert_eq!(plaintext, b"binary payload\0with a terminal newline\n");
        assert!(
            crypto::decrypt_auto(&mut Cursor::new(&encrypted), &mut std::io::sink(), &paths)
                .is_ok()
        );
    }
}

#[test]
fn age_terminal_authentication_rejects_modified_ciphertext() {
    let identity = age::x25519::Identity::generate();
    let recipients = vec![identity.to_public().to_string()];
    let private_identity = identity_file(&identity);
    let mut ciphertext = Vec::new();
    crypto::encrypt(
        &mut Cursor::new(b"release-authentication-payload"),
        &mut ciphertext,
        &recipients,
        None,
        false,
    )
    .unwrap();
    let final_byte = ciphertext.len() - 1;
    ciphertext[final_byte] ^= 0x01;

    let mut plaintext = Vec::new();
    let result = crypto::decrypt_auto(
        &mut Cursor::new(ciphertext),
        &mut plaintext,
        &[private_identity.path().to_owned()],
    );
    assert!(result.is_err());
    assert!(!format!("{result:?}").contains("release-authentication-payload"));
}

#[test]
fn age_decryption_rejects_an_unlisted_identity() {
    let intended = age::x25519::Identity::generate();
    let unintended = age::x25519::Identity::generate();
    let recipients = vec![intended.to_public().to_string()];
    let wrong_identity = identity_file(&unintended);
    let mut ciphertext = Vec::new();
    crypto::encrypt(
        &mut Cursor::new(b"private release material"),
        &mut ciphertext,
        &recipients,
        None,
        false,
    )
    .unwrap();
    let mut plaintext = Vec::new();
    let result = crypto::decrypt_auto(
        &mut Cursor::new(ciphertext),
        &mut plaintext,
        &[wrong_identity.path().to_owned()],
    );
    assert!(result.is_err());
    assert!(plaintext.is_empty());
    assert!(!format!("{result:?}").contains("private release material"));
}

#[test]
fn named_recipient_profile_encrypts_for_each_team_member() {
    let directory = tempdir().unwrap();
    let store = ConfigStore::new(directory.path().join("config.json"));
    let first = age::x25519::Identity::generate();
    let second = age::x25519::Identity::generate();
    let mut config = CryptxtConfig::default();
    config
        .add_recipient("release-team", &first.to_public().to_string())
        .unwrap();
    config
        .add_recipient("release-team", &second.to_public().to_string())
        .unwrap();
    store.save(&config).unwrap();
    let restored_config = store.load().unwrap();
    let recipients = restored_config
        .recipients_for_profile("release-team")
        .unwrap()
        .to_vec();

    let mut encrypted = Vec::new();
    crypto::encrypt(
        &mut Cursor::new(b"shared deployment package"),
        &mut encrypted,
        &recipients,
        None,
        false,
    )
    .unwrap();
    for identity in [&first, &second] {
        let private = identity_file(identity);
        let mut recovered = Vec::new();
        crypto::decrypt_auto(
            &mut Cursor::new(&encrypted),
            &mut recovered,
            &[private.path().to_owned()],
        )
        .unwrap();
        assert_eq!(recovered, b"shared deployment package");
    }
}

#[test]
fn removed_profile_member_cannot_decrypt_newly_encrypted_material() {
    let directory = tempdir().unwrap();
    let store = ConfigStore::new(directory.path().join("recipient-config.json"));
    let active = age::x25519::Identity::generate();
    let removed = age::x25519::Identity::generate();
    let active_public = active.to_public().to_string();
    let removed_public = removed.to_public().to_string();
    let mut config = CryptxtConfig::default();
    config.add_recipient("engineering", &active_public).unwrap();
    config
        .add_recipient("engineering", &removed_public)
        .unwrap();
    config
        .remove_recipient("engineering", &removed_public)
        .unwrap();
    store.save(&config).unwrap();
    let recipients = store
        .load()
        .unwrap()
        .recipients_for_profile("engineering")
        .unwrap()
        .to_vec();
    assert_eq!(recipients, vec![active_public]);

    let mut encrypted = Vec::new();
    crypto::encrypt(
        &mut Cursor::new(b"next engineering deployment"),
        &mut encrypted,
        &recipients,
        None,
        false,
    )
    .unwrap();
    let active_file = identity_file(&active);
    let mut recovered = Vec::new();
    crypto::decrypt_auto(
        &mut Cursor::new(&encrypted),
        &mut recovered,
        &[active_file.path().to_owned()],
    )
    .unwrap();
    assert_eq!(recovered, b"next engineering deployment");

    let removed_file = identity_file(&removed);
    assert!(crypto::decrypt_auto(
        &mut Cursor::new(&encrypted),
        &mut Vec::new(),
        &[removed_file.path().to_owned()],
    )
    .is_err());
}

#[test]
fn entry_revision_rollback_is_committed_and_reopenable() {
    let directory = tempdir().unwrap();
    let vault_path = directory.path().join("team-vault.age");
    let mut vault =
        VaultRepository::initialize(&vault_path, "team test passphrase".to_owned()).unwrap();
    let id = vault
        .add(login("deployment", "initial-service-secret"))
        .unwrap();
    vault.commit().unwrap();
    let initial_revision = vault.document().revision;

    let mut changed = vault.get(id).unwrap().clone();
    if let EntryData::Login(data) = &mut changed.data {
        data.password = SecretText::new("rotated-service-secret").unwrap();
    }
    vault.update(changed).unwrap();
    vault.commit().unwrap();
    assert_eq!(vault.entry_revisions(id).unwrap().len(), 1);

    vault.restore_entry_revision(id, initial_revision).unwrap();
    vault.commit().unwrap();
    let reopened = VaultRepository::open(&vault_path, "team test passphrase".to_owned()).unwrap();
    assert_eq!(
        reopened.get(id).unwrap().data.secret_values()[0].1.expose(),
        "initial-service-secret"
    );
    reopened.document().validate().unwrap();
}

#[test]
fn lastpass_import_summary_and_search_survive_encrypted_persistence() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("migrated-vault.age");
    let mut vault = VaultRepository::initialize(&path, "migration passphrase".to_owned()).unwrap();
    let table = migration::parse_csv(
        "url,username,password,extra,name,grouping,fav\nhttps://ci.example.invalid,build-user,BuildSecret77!,deploy note,Build system,Engineering,1\n",
    )
    .unwrap();
    let report = vault
        .merge_lastpass_csv(&table, DuplicatePolicy::Skip)
        .unwrap();
    assert_eq!(report.entries_imported, 1);
    vault.commit().unwrap();

    let reopened = VaultRepository::open(&path, "migration passphrase".to_owned()).unwrap();
    let document = reopened.document();
    let summary = summary::summarize(document, i64::MAX / 2).unwrap();
    assert_eq!(summary.total_entries, 1);
    assert_eq!(summary.favorite_entries, 1);
    assert_eq!(summary.entry_type_counts["login"], 1);
    let query = crate::vault::query::parse("tag:engineering type:login").unwrap();
    let matches = reopened.search(&query, 0, &crate::vault::query::QueryOptions::default());
    assert_eq!(matches.len(), 1);
    assert!(!serde_json::to_string(&summary)
        .unwrap()
        .contains("BuildSecret77!"));
}

#[test]
fn keepass_import_maps_logins_notes_groups_totp_and_commits_encrypted_vault() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("keepass-migrated.age");
    let mut vault =
        VaultRepository::initialize(&path, "keepass migration passphrase".to_owned()).unwrap();
    let table = migration::parse_csv(
        "Account,Login Name,Password,URL,Comments,Group,TOTP\nCI dashboard,build-user,KeepassSecret-93!,https://ci.example.invalid,rotate quarterly,Engineering,JBSWY3DPEHPK3PXP\nRecovery note,,,,offline recovery instructions,Operations,\nEmpty record,,,,,,\n",
    )
    .unwrap();
    let report = vault
        .merge_keepass_csv(&table, DuplicatePolicy::Skip)
        .unwrap();
    assert_eq!(report.source_format, "keepass_csv");
    assert_eq!(report.records_read, 3);
    assert_eq!(report.entries_imported, 2);
    assert_eq!(report.unsupported_records, 1);
    assert!(!serde_json::to_string(&report)
        .unwrap()
        .contains("KeepassSecret-93!"));
    vault.commit().unwrap();

    let reopened = VaultRepository::open(&path, "keepass migration passphrase".to_owned()).unwrap();
    let login_entry = reopened
        .document()
        .entries
        .values()
        .find(|entry| entry.title == "CI dashboard")
        .unwrap();
    assert!(login_entry.tags.contains("engineering"));
    if let EntryData::Login(data) = &login_entry.data {
        assert_eq!(data.username.as_ref().unwrap().expose(), "build-user");
        assert_eq!(
            data.totp_secret.as_ref().unwrap().expose(),
            "JBSWY3DPEHPK3PXP"
        );
        assert_eq!(data.notes.as_ref().unwrap().expose(), "rotate quarterly");
    } else {
        panic!("expected a KeePass login record");
    }
    let note_entry = reopened
        .document()
        .entries
        .values()
        .find(|entry| entry.title == "Recovery note")
        .unwrap();
    assert_eq!(note_entry.kind, EntryKind::SecureNote);
    assert!(note_entry.tags.contains("operations"));
    reopened.document().validate().unwrap();
}

#[test]
fn keepass_replacement_preserves_entry_identity_when_credentials_rotate() {
    let mut document = VaultDocument::new().unwrap();
    let first_export = migration::parse_csv(
        "Title,Login Name,Password,URL,Group\nBuild server,automation,OldBuildSecret-92!,https://build.example.invalid,Engineering\n",
    )
    .unwrap();
    let initial =
        migration::merge_keepass_csv(&mut document, &first_export, DuplicatePolicy::Skip).unwrap();
    assert_eq!(initial.entries_imported, 1);
    let original_id = *document.entries.keys().next().unwrap();

    let rotated_export = migration::parse_csv(
        "Title,Login Name,Password,URL,Group\nCI runner,automation,NewBuildSecret-93!,https://build.example.invalid,Platform\n",
    )
    .unwrap();
    let report =
        migration::merge_keepass_csv(&mut document, &rotated_export, DuplicatePolicy::Replace)
            .unwrap();
    assert_eq!(report.entries_replaced, 1);
    assert_eq!(document.entries.len(), 1);
    assert_eq!(document.entries[&original_id].title, "CI runner");
    assert_eq!(
        document.entries[&original_id].data.secret_values()[0]
            .1
            .expose(),
        "NewBuildSecret-93!"
    );
    assert_eq!(document.entry_revisions(original_id).len(), 1);
    assert_eq!(
        document.entry_revisions(original_id)[0]
            .snapshot
            .data
            .secret_values()[0]
            .1
            .expose(),
        "OldBuildSecret-92!"
    );
    document.validate().unwrap();
}

#[test]
fn bulk_tagging_and_expiration_purge_keep_a_valid_audit_chain() {
    let mut document = VaultDocument::new().unwrap();
    let active_id = document
        .insert_entry(login("active", "active-secret"))
        .unwrap();
    let mut expired = login("expired", "expired-secret");
    expired.expires_at = Some(50);
    let expired_id = document.insert_entry(expired).unwrap();
    let tags = ["production".to_owned()];
    assert_eq!(
        document
            .update_entry_tags(&[active_id], &tags, &[])
            .unwrap(),
        1
    );
    assert!(document.entries[&active_id].tags.contains("production"));
    assert_eq!(
        document
            .entries
            .values()
            .filter(|entry| entry.is_expired_at(50))
            .count(),
        1
    );
    assert_eq!(document.delete_entries(&[expired_id]).unwrap(), 1);
    assert!(document.entry_revisions(expired_id)[0].deleted);
    document.validate().unwrap();
    assert!(!serde_json::to_string(&document.audit_events)
        .unwrap()
        .contains("expired-secret"));
}

#[test]
fn bulk_favorite_changes_are_saved_with_history_and_can_be_reversed() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("favorites-vault.age");
    let mut repository =
        VaultRepository::initialize(&path, "favorite integration passphrase".to_owned()).unwrap();
    let first = repository
        .add(login("build system", "favorite-secret-a"))
        .unwrap();
    let second = repository
        .add(login("mail system", "favorite-secret-b"))
        .unwrap();
    repository.commit().unwrap();

    assert_eq!(
        repository
            .bulk_favorite(&[first, second, first], true)
            .unwrap(),
        2
    );
    assert!(repository.is_dirty());
    repository.commit().unwrap();
    let reopened =
        VaultRepository::open(&path, "favorite integration passphrase".to_owned()).unwrap();
    assert!(reopened.document().entries[&first].favorite);
    assert!(reopened.document().entries[&second].favorite);
    assert_eq!(reopened.document().entry_revisions(first).len(), 1);
    reopened.document().validate().unwrap();
}

#[test]
fn totp_enrollment_is_encrypted_and_verifiable_after_reopening_the_vault() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("totp-vault.age");
    let passphrase = "totp release passphrase".to_owned();
    let mut repository = VaultRepository::initialize(&path, passphrase.clone()).unwrap();
    let id = repository
        .add(login("operator login", "totp-private-password"))
        .unwrap();
    let secret = crate::vault::totp::generate_secret();
    let config = crate::vault::totp::TotpConfig::default();
    let uri = crate::vault::totp::provisioning_uri(
        &secret,
        "operator@example.invalid",
        "Centrion",
        config,
    )
    .unwrap();
    assert!(uri.starts_with("otpauth://totp/"));
    assert!(uri.contains("issuer=Centrion"));
    let mut changed = repository.get(id).unwrap().clone();
    if let EntryData::Login(data) = &mut changed.data {
        data.totp_secret = Some(SecretText::new(&secret).unwrap());
    }
    repository.update(changed).unwrap();
    repository.commit().unwrap();

    let reopened = VaultRepository::open(&path, passphrase).unwrap();
    let stored = match &reopened.get(id).unwrap().data {
        EntryData::Login(data) => data.totp_secret.as_ref().unwrap().expose(),
        _ => panic!("expected login entry"),
    };
    let timestamp = 1_700_000_010u64;
    let code = crate::vault::totp::generate(stored, timestamp, config).unwrap();
    assert!(crate::vault::totp::verify(stored, &code.value, timestamp, config, 1).unwrap());
    assert!(!crate::vault::totp::verify(stored, "000000", timestamp, config, 0).unwrap());
    assert!(!std::fs::read(&path)
        .unwrap()
        .windows(secret.len())
        .any(|window| window == secret.as_bytes()));
}

#[test]
fn passphrase_rotation_is_atomic_and_preserves_vault_history() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("rotated-vault.age");
    let mut vault =
        VaultRepository::initialize(&path, "initial vault passphrase".to_owned()).unwrap();
    let id = vault
        .add(login("service", "passphrase-rotation-secret"))
        .unwrap();
    vault.commit().unwrap();
    vault
        .change_passphrase("replacement vault passphrase".to_owned())
        .unwrap();
    vault.commit().unwrap();

    assert!(VaultRepository::open(&path, "initial vault passphrase".to_owned()).is_err());
    let reopened = VaultRepository::open(&path, "replacement vault passphrase".to_owned()).unwrap();
    assert_eq!(reopened.document().entries.len(), 1);
    assert!(reopened.document().entries.contains_key(&id));
    assert_eq!(
        reopened.document().audit_events.last().unwrap().action,
        crate::vault::model::AuditAction::PassphraseChanged
    );
    assert_eq!(
        reopened.get(id).unwrap().data.secret_values()[0].1.expose(),
        "passphrase-rotation-secret"
    );
    reopened.document().validate().unwrap();
}

#[test]
fn abandoning_uncommitted_vault_changes_restores_the_durable_document() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("abandon-vault.age");
    let passphrase = "durable state passphrase".to_owned();
    let mut repository = VaultRepository::initialize(&path, passphrase.clone()).unwrap();
    let persisted = repository
        .add(login("persisted", "persisted-private-value"))
        .unwrap();
    repository.commit().unwrap();
    let prior_revision = repository.document().revision;

    repository
        .add(login("uncommitted", "uncommitted-private-value"))
        .unwrap();
    repository
        .change_passphrase("never-committed replacement passphrase".to_owned())
        .unwrap();
    assert!(repository.is_dirty());
    repository.abandon_changes().unwrap();
    assert!(!repository.is_dirty());
    assert_eq!(repository.document().revision, prior_revision);
    assert_eq!(repository.document().entries.len(), 1);
    assert!(repository.document().entries.contains_key(&persisted));
    assert!(VaultRepository::open(&path, passphrase).is_ok());
    assert!(
        VaultRepository::open(&path, "never-committed replacement passphrase".to_owned()).is_err()
    );
}

#[test]
fn custom_organization_scan_rules_flow_from_private_config_into_sarif() {
    let directory = tempdir().unwrap();
    let config_path = directory.path().join("private/config.json");
    let store = ConfigStore::new(config_path);
    let mut config = CryptxtConfig::default();
    config.scanner.custom_rules.push(CustomTokenRule {
        id: "custom.centrion.release.credential".to_owned(),
        prefix: "ctrn_release_".to_owned(),
        minimum_token_length: 36,
        severity: SecretSeverity::Critical,
        recommendation: "Rotate the release credential and inspect deployment logs.".to_owned(),
    });
    store.save(&config).unwrap();
    let loaded = store.load().unwrap();
    let repository = directory.path().join("source");
    std::fs::create_dir(&repository).unwrap();
    let secret = format!("ctrn_release_{}", "r8Y6".repeat(8));
    std::fs::write(
        repository.join("release.toml"),
        format!("token = '{secret}'\n"),
    )
    .unwrap();
    let report = scanner::scan_paths(
        &[repository],
        &ScanOptions {
            custom_rules: loaded.scanner.custom_rules,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, SecretSeverity::Critical);
    let sarif = sarif::to_sarif(&report).unwrap();
    assert!(sarif.contains("custom.centrion.release.credential"));
    assert!(sarif.contains("[REDACTED]"));
    assert!(sarif.contains("Rotate the release credential"));
    assert!(!sarif.contains(&secret));
}

#[test]
fn custom_policy_template_evaluates_without_echoing_vault_secrets() {
    let directory = tempdir().unwrap();
    let policy_path = directory.path().join("policy.json");
    policy::write_policy_template(&policy_path, PolicyProfile::Team).unwrap();
    let mut policy = policy::load_policy(&policy_path).unwrap();
    policy.require_login_totp = true;
    policy.minimum_password_length = 20;
    std::fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    let policy = policy::load_policy(&policy_path).unwrap();

    let mut document = VaultDocument::new().unwrap();
    document
        .insert_entry(login("service", "private-password-not-for-report"))
        .unwrap();
    let report = policy::evaluate(&document, &policy, 100).unwrap();
    assert!(report
        .violations
        .iter()
        .any(|finding| finding.rule_id == "login.totp.required"));
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("private-password-not-for-report"));
}

#[test]
fn release_health_policy_summary_and_redacted_export_share_no_secret_values() {
    let directory = tempdir().unwrap();
    let mut document = VaultDocument::new().unwrap();
    let secret = "reused-highly-private-vault-password";
    let first_id = document
        .insert_entry(login("deployment account", secret))
        .unwrap();
    let mut expired = login("retired deployment", secret);
    expired.expires_at = Some(1);
    let second_id = document.insert_entry(expired).unwrap();
    document
        .set_favorite_for_entries(&[first_id], true)
        .unwrap();
    document
        .update_entry_tags(&[first_id, second_id], &["release".to_owned()], &[])
        .unwrap();

    let mut required_policy = PolicyProfile::Team.policy();
    required_policy.require_login_totp = true;
    let policy_report = policy::evaluate(&document, &required_policy, 100).unwrap();
    let health_report = crate::vault::health::analyze(
        &document,
        crate::vault::health::HealthOptions::default(),
        100,
    )
    .unwrap();
    let vault_summary = summary::summarize(&document, 100).unwrap();
    assert!(!policy_report.passed());
    assert!(health_report.has_critical_findings());
    assert_eq!(vault_summary.total_entries, 2);
    assert_eq!(vault_summary.favorite_entries, 1);
    assert_eq!(vault_summary.expired_entries, 1);
    assert!(document.verify_audit_chain().is_ok());

    let combined = format!(
        "{}{}{}",
        serde_json::to_string(&policy_report).unwrap(),
        serde_json::to_string(&health_report).unwrap(),
        serde_json::to_string(&vault_summary).unwrap()
    );
    assert!(!combined.contains(secret));
    let redacted_path = directory.path().join("security-report.json");
    crate::vault::import_export::export_redacted(&document, &redacted_path).unwrap();
    let redacted = std::fs::read_to_string(redacted_path).unwrap();
    assert!(redacted.contains("deployment account"));
    assert!(!redacted.contains(secret));
}

#[test]
fn retained_revision_secrets_never_escape_machine_reports_or_redacted_exports() {
    let directory = tempdir().unwrap();
    let mut document = VaultDocument::new().unwrap();
    let id = document
        .insert_entry(login("rotating service", "old-revision-private-value"))
        .unwrap();
    let mut updated = document.entries[&id].clone();
    if let EntryData::Login(data) = &mut updated.data {
        data.password = SecretText::new("current-revision-private-value").unwrap();
    }
    document.replace_entry(updated).unwrap();
    assert_eq!(document.entry_revisions(id).len(), 1);

    let now = 1_700_000_000;
    let outputs = [
        serde_json::to_string(&summary::summarize(&document, now).unwrap()).unwrap(),
        serde_json::to_string(
            &crate::vault::health::analyze(
                &document,
                crate::vault::health::HealthOptions::default(),
                now,
            )
            .unwrap(),
        )
        .unwrap(),
        serde_json::to_string(&crate::vault::audit::audit_document(&document, now)).unwrap(),
        serde_json::to_string(
            &policy::evaluate(&document, &PolicyProfile::Personal.policy(), now).unwrap(),
        )
        .unwrap(),
    ];
    for output in outputs {
        assert!(!output.contains("old-revision-private-value"));
        assert!(!output.contains("current-revision-private-value"));
    }

    let path = directory.path().join("redacted-revisions.json");
    crate::vault::import_export::export_redacted(&document, &path).unwrap();
    let redacted = std::fs::read_to_string(path).unwrap();
    assert!(redacted.contains("rotating service"));
    assert!(!redacted.contains("old-revision-private-value"));
    assert!(!redacted.contains("current-revision-private-value"));
}

#[test]
fn custom_secret_scan_sarif_is_relative_and_redacted() {
    let directory = tempdir().unwrap();
    let repository = directory.path().join("repository");
    std::fs::create_dir(&repository).unwrap();
    let secret = format!("centrion_ci_{}", "G7a2".repeat(8));
    std::fs::write(
        repository.join("deployment.env"),
        format!("CENTRION_TOKEN={secret}\n"),
    )
    .unwrap();
    let options = ScanOptions {
        custom_rules: vec![CustomTokenRule {
            id: "custom.centrion.ci".to_owned(),
            prefix: "centrion_ci_".to_owned(),
            minimum_token_length: 40,
            severity: SecretSeverity::Critical,
            recommendation: "Revoke and replace this CI token.".to_owned(),
        }],
        ..ScanOptions::default()
    };
    let report = scanner::scan_paths(std::slice::from_ref(&repository), &options).unwrap();
    assert_eq!(report.findings.len(), 1);
    let sarif = sarif::to_sarif(&report).unwrap();
    assert!(sarif.contains("2.1.0"));
    assert!(sarif.contains("deployment.env"));
    assert!(sarif.contains("[REDACTED]"));
    assert!(!sarif.contains(&secret));
    assert!(!sarif.contains(repository.parent().unwrap().to_string_lossy().as_ref()));
}

#[test]
fn manifest_verification_reports_modified_missing_and_untracked_paths() {
    let directory = tempdir().unwrap();
    let root = directory.path().join("release");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("binary-a"), b"release A").unwrap();
    std::fs::write(root.join("binary-b"), b"release B").unwrap();
    let manifest_path = directory.path().join("release-manifest.json");
    manifest::create_manifest(&root, &manifest_path, &ManifestOptions::default()).unwrap();

    std::fs::write(root.join("binary-a"), b"changed release A").unwrap();
    std::fs::remove_file(root.join("binary-b")).unwrap();
    std::fs::write(root.join("extra"), b"unexpected artifact").unwrap();
    let report =
        manifest::verify_manifest(&root, &manifest_path, true, &ManifestOptions::default())
            .unwrap();
    assert_eq!(report.modified.len(), 1);
    assert_eq!(report.missing.len(), 1);
    assert_eq!(report.untracked.len(), 1);
    assert!(!report.passed());
}

#[test]
fn doctor_checks_private_assets_without_unlocking_the_vault() {
    let directory = tempdir().unwrap();
    let config_path = directory.path().join("config/config.json");
    let config_store = ConfigStore::new(config_path.clone());
    config_store.save(&CryptxtConfig::default()).unwrap();
    let vault_path = directory.path().join("vault.age");
    let repository =
        VaultRepository::initialize(&vault_path, "doctor test passphrase".to_owned()).unwrap();
    drop(repository);
    let identity = age::x25519::Identity::generate();
    let private_identity = identity_file(&identity);
    let report = diagnostics::diagnose(
        &config_path,
        Some(&vault_path),
        &[private_identity.path().to_owned()],
    );
    assert!(!report.has_failures());
    assert!(report.checks.iter().any(|check| {
        check.name == "vault"
            && check.status == DiagnosticStatus::Pass
            && check.detail.contains("passphrase was not requested")
    }));
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains(identity.to_string().expose_secret()));
}

#[test]
fn configuration_defaults_round_trip_for_release_workflows() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("centrion/cryptxt/config.json");
    let store = ConfigStore::new(path);
    let identity = age::x25519::Identity::generate();
    let mut config = CryptxtConfig::default();
    config.manifest_algorithm = manifest::ManifestAlgorithm::Blake3;
    config.output_mode = crate::config::OutputMode::Json;
    config.vault.entry_history_limit = 40;
    config
        .add_recipient("production", &identity.to_public().to_string())
        .unwrap();
    store.save(&config).unwrap();

    let loaded = store.load().unwrap();
    assert_eq!(loaded, config);
    assert_eq!(loaded.manifest_algorithm.label(), "blake3");
    assert_eq!(loaded.vault.entry_history_limit, 40);
    assert_eq!(
        loaded.recipients_for_profile("production").unwrap().len(),
        1
    );
}

#[test]
fn password_and_passphrase_generators_honor_rules_and_report_estimate_context() {
    let generated = crate::generator::generate_password(&crate::generator::PasswordOptions {
        length: 64,
        avoid_ambiguous: true,
        excluded_characters: "abcXYZ09!".to_owned(),
        ..crate::generator::PasswordOptions::default()
    })
    .unwrap();
    let password = generated.expose();
    assert_eq!(password.chars().count(), 64);
    assert!(!password
        .chars()
        .any(|character| "abcXYZ09!0O1lI|`'\"".contains(character)));
    assert!(password.chars().any(char::is_lowercase));
    assert!(password.chars().any(char::is_uppercase));
    assert!(password.chars().any(char::is_numeric));
    assert!(password
        .chars()
        .any(|character| !character.is_alphanumeric()));

    let phrase = crate::generator::generate_passphrase(&crate::generator::PassphraseOptions {
        words: 8,
        separator: '.',
        capitalize_random_words: true,
        append_two_digits: true,
        unique_words: true,
    })
    .unwrap();
    let parts: Vec<_> = phrase.expose().split('.').collect();
    assert_eq!(parts.len(), 9);
    assert!(parts[8].len() == 2 && parts[8].bytes().all(|byte| byte.is_ascii_digit()));
    assert!(phrase.entropy_bits > 40.0);
    assert!(phrase.entropy_note.contains("fixed 256-word list"));
}

#[test]
fn plaintext_and_redacted_exports_follow_distinct_safety_contracts() {
    let directory = tempdir().unwrap();
    let plaintext_path = directory.path().join("private-export.json");
    let redacted_path = directory.path().join("metadata-export.json");
    let mut document = VaultDocument::new().unwrap();
    document
        .insert_entry(login("production login", "never-write-this-secret"))
        .unwrap();

    assert!(
        crate::vault::import_export::export_plaintext(&document, &plaintext_path, false).is_err()
    );
    crate::vault::import_export::export_plaintext(&document, &plaintext_path, true).unwrap();
    crate::vault::import_export::export_redacted(&document, &redacted_path).unwrap();

    let restored = crate::vault::import_export::load_plaintext(&plaintext_path).unwrap();
    assert_eq!(restored.entries.len(), 1);
    let plain = std::fs::read_to_string(&plaintext_path).unwrap();
    let redacted = std::fs::read_to_string(&redacted_path).unwrap();
    assert!(plain.contains("never-write-this-secret"));
    assert!(!redacted.contains("never-write-this-secret"));
    assert!(redacted.contains("secret_field_names"));
    assert!(crate::vault::import_export::export_redacted(&document, &redacted_path).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&plaintext_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&redacted_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn vault_merge_duplicate_modes_are_atomic_and_audited() {
    let mut source = VaultDocument::new().unwrap();
    let original = login("shared account", "source-version-secret");
    let id = source.insert_entry(original.clone()).unwrap();
    let mut destination = source.clone();
    let mut replacement = original;
    if let EntryData::Login(data) = &mut replacement.data {
        data.password = SecretText::new("destination-version-secret").unwrap();
    }
    destination.replace_entry(replacement).unwrap();
    let before_revision = destination.revision;
    let before_secret = destination.entries[&id].data.secret_values()[0]
        .1
        .expose()
        .to_owned();

    assert!(crate::vault::import_export::merge_documents(
        &mut destination,
        &source,
        DuplicatePolicy::Fail
    )
    .is_err());
    assert_eq!(destination.revision, before_revision);
    assert_eq!(
        destination.entries[&id].data.secret_values()[0].1.expose(),
        before_secret
    );

    let skipped = crate::vault::import_export::merge_documents(
        &mut destination,
        &source,
        DuplicatePolicy::Skip,
    )
    .unwrap();
    assert_eq!(skipped.entries_skipped, 1);
    assert_eq!(skipped.entries_imported, 0);
    let replaced = crate::vault::import_export::merge_documents(
        &mut destination,
        &source,
        DuplicatePolicy::Replace,
    )
    .unwrap();
    assert_eq!(replaced.entries_imported, 1);
    assert_eq!(
        destination.entries[&id].data.secret_values()[0].1.expose(),
        "source-version-secret"
    );
    destination.validate().unwrap();
    assert!(!serde_json::to_string(&destination.audit_events)
        .unwrap()
        .contains("source-version-secret"));
}

#[test]
fn encrypted_snapshots_survive_repository_reopen_and_restore() {
    let directory = tempdir().unwrap();
    let vault_path = directory.path().join("snapshot-vault.age");
    let settings = crate::vault::model::VaultSettings {
        history_limit: 3,
        ..crate::vault::model::VaultSettings::default()
    };
    let mut repository = VaultRepository::initialize_with_settings(
        &vault_path,
        "snapshot integration passphrase".to_owned(),
        settings,
    )
    .unwrap();
    let original_id = repository
        .add(login("before snapshot", "snapshot-original-secret"))
        .unwrap();
    repository.commit().unwrap();
    let original_revision = repository.document().revision;

    repository
        .add(login("after snapshot", "new-record-secret"))
        .unwrap();
    let snapshot = repository.commit().unwrap().unwrap();
    let newer =
        VaultRepository::open(&vault_path, "snapshot integration passphrase".to_owned()).unwrap();
    assert!(newer.document().revision > original_revision);
    assert_eq!(newer.document().entries.len(), 2);

    crate::vault::backup::restore_snapshot(&vault_path, &snapshot.ciphertext_path, true).unwrap();
    let restored =
        VaultRepository::open(&vault_path, "snapshot integration passphrase".to_owned()).unwrap();
    assert!(restored.document().entries.contains_key(&original_id));
    assert_eq!(restored.document().entries.len(), 1);
    assert_eq!(
        restored.document().entries[&original_id].title,
        "before snapshot"
    );
    assert!(!std::fs::read(&snapshot.ciphertext_path)
        .unwrap()
        .windows(b"snapshot-original-secret".len())
        .any(|window| window == b"snapshot-original-secret"));
}

#[test]
fn archive_pack_filters_and_unpack_preserves_only_selected_regular_files() {
    let directory = tempdir().unwrap();
    let source = directory.path().join("source-tree");
    std::fs::create_dir_all(source.join("nested")).unwrap();
    std::fs::create_dir_all(source.join("target")).unwrap();
    std::fs::write(source.join("nested/keep.txt"), "included content").unwrap();
    std::fs::write(source.join("nested/skip.log"), "excluded content").unwrap();
    std::fs::write(source.join("target/build.bin"), "ignored build output").unwrap();

    let options = ArchivePackOptions {
        include_patterns: vec!["nested/**".to_owned()],
        exclude_patterns: vec!["**/*.log".to_owned()],
        ..ArchivePackOptions::default()
    };
    let mut archive_bytes = Vec::new();
    archive::write_directory_with_options(&source, &mut archive_bytes, &options).unwrap();
    let destination = directory.path().join("unpacked");
    archive::unpack_tar(Cursor::new(&archive_bytes), &destination).unwrap();
    assert_eq!(
        std::fs::read_to_string(destination.join("nested/keep.txt")).unwrap(),
        "included content"
    );
    assert!(!destination.join("nested/skip.log").exists());
    assert!(!destination.join("target/build.bin").exists());
}

#[test]
fn archive_limits_fail_before_publishing_partial_output() {
    let directory = tempdir().unwrap();
    let source = directory.path().join("limited-source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("first"), b"1234").unwrap();
    std::fs::write(source.join("second"), b"5678").unwrap();
    let options = ArchivePackOptions {
        max_files: 1,
        ..ArchivePackOptions::default()
    };
    let mut bytes = Vec::new();
    assert!(archive::write_directory_with_options(&source, &mut bytes, &options).is_err());

    let mut valid = Vec::new();
    archive::write_directory(&source, &mut valid).unwrap();
    let destination = directory.path().join("limited-output");
    let limits = archive::ArchiveLimits {
        max_entries: 1,
        ..archive::ArchiveLimits::default()
    };
    assert!(archive::unpack_tar_with_limits(Cursor::new(valid), &destination, &limits).is_err());
    assert!(!destination.exists());
}

#[test]
fn blake3_manifest_round_trip_is_stable_and_respects_hidden_file_policy() {
    let directory = tempdir().unwrap();
    let root = directory.path().join("manifest-root");
    std::fs::create_dir_all(root.join(".metadata")).unwrap();
    std::fs::write(root.join("release.bin"), b"stable artifact bytes").unwrap();
    std::fs::write(root.join(".metadata/build.txt"), b"private build metadata").unwrap();
    let manifest_path = directory.path().join("integrity.json");
    let options = ManifestOptions {
        algorithm: manifest::ManifestAlgorithm::Blake3,
        include_hidden: false,
        ..ManifestOptions::default()
    };
    let created = manifest::create_manifest(&root, &manifest_path, &options).unwrap();
    assert_eq!(created.file_count, 1);
    assert_eq!(created.algorithm, manifest::ManifestAlgorithm::Blake3);
    assert_eq!(created.files[0].path, "release.bin");
    let verified = manifest::verify_manifest(&root, &manifest_path, false, &options).unwrap();
    assert!(verified.passed());
    assert_eq!(verified.unchanged, 1);

    let include_hidden_options = ManifestOptions {
        include_hidden: true,
        ..options
    };
    let hidden_manifest = manifest::create_manifest(
        &root,
        &directory.path().join("including-hidden.json"),
        &include_hidden_options,
    )
    .unwrap();
    assert_eq!(hidden_manifest.file_count, 2);
}

#[test]
fn sha256_and_blake3_manifests_verify_the_same_release_tree_independently() {
    let directory = tempdir().unwrap();
    let root = directory.path().join("dual-hash-release");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(
        root.join("cryptxt-release.bin"),
        b"immutable release artifact",
    )
    .unwrap();
    let sha_path = directory.path().join("sha256-manifest.json");
    let blake_path = directory.path().join("blake3-manifest.json");
    let sha_options = ManifestOptions::default();
    let blake_options = ManifestOptions {
        algorithm: manifest::ManifestAlgorithm::Blake3,
        ..ManifestOptions::default()
    };
    let sha = manifest::create_manifest(&root, &sha_path, &sha_options).unwrap();
    let blake = manifest::create_manifest(&root, &blake_path, &blake_options).unwrap();
    assert_ne!(sha.files[0].digest, blake.files[0].digest);
    assert!(
        manifest::verify_manifest(&root, &sha_path, false, &sha_options)
            .unwrap()
            .passed()
    );
    assert!(
        manifest::verify_manifest(&root, &blake_path, false, &blake_options)
            .unwrap()
            .passed()
    );
}

#[test]
fn scanner_ignores_binary_files_and_returns_stable_empty_json() {
    let directory = tempdir().unwrap();
    let binary = directory.path().join("fixture.bin");
    std::fs::write(&binary, [0u8, 159, 146, 150, b'G', b'H', b'I', b'J']).unwrap();
    let report = scanner::scan_paths(&[binary], &ScanOptions::default()).unwrap();
    assert_eq!(report.files_examined, 1);
    assert!(report.findings.is_empty());
    assert!(report
        .issues
        .iter()
        .any(|warning| warning.message.contains("binary-looking file was skipped")));
    let encoded = serde_json::to_value(&report).unwrap();
    assert_eq!(encoded["findings"].as_array().unwrap().len(), 0);
    assert!(encoded["issues"].as_array().is_some());
}

#[test]
fn scanner_file_and_finding_limits_return_explicit_truncation_state() {
    let directory = tempdir().unwrap();
    for index in 0..4 {
        let path = directory.path().join(format!("source-{index}.env"));
        std::fs::write(path, format!("TOKEN_{index}=ghp_{}\n", "A".repeat(36))).unwrap();
    }
    let file_limited = scanner::scan_paths(
        &[directory.path().to_owned()],
        &ScanOptions {
            max_files: 2,
            max_findings: 10,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(file_limited.files_examined, 2);
    assert_eq!(file_limited.findings.len(), 2);
    assert!(file_limited.truncated);
    let finding_limited = scanner::scan_paths(
        &[directory.path().to_owned()],
        &ScanOptions {
            max_files: 10,
            max_findings: 1,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(finding_limited.files_examined, 1);
    assert_eq!(finding_limited.findings.len(), 1);
    assert!(finding_limited.truncated);
    let json = serde_json::to_string(&finding_limited).unwrap();
    assert!(!json.contains(&"A".repeat(36)));
    assert!(json.contains("\"truncated\":true"));
}

#[cfg(unix)]
#[test]
fn archive_and_manifest_refuse_symbolic_link_inputs() {
    use std::os::unix::fs::symlink;

    let directory = tempdir().unwrap();
    let real = directory.path().join("real-directory");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(real.join("input.txt"), b"content").unwrap();
    let linked = directory.path().join("linked-directory");
    symlink(&real, &linked).unwrap();
    let mut archive_bytes = Vec::new();
    assert!(archive::write_directory(&linked, &mut archive_bytes).is_err());
    assert!(manifest::create_manifest(
        &linked,
        &directory.path().join("linked.json"),
        &ManifestOptions::default()
    )
    .is_err());
}
