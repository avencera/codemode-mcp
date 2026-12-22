//! `codemode-mcp op write`: a program hands values back to 1Password, written
//! by a fake `op` that keeps its items as files, on this Mac, a companion Mac
//! or, for a spoke, the hub

use std::{error::Error, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration};

use codemode_mcp::{
    companion::{self, CompanionHandle, Role},
    config::Config,
    mac::{Mac, TouchId},
};
use serde_json::{Value, json};

use super::harness::{FakeMac, Harness, Setup, TestResult, temp_state_dir};

const REFERENCE: &str = "op://Private/XPost API Key/refresh_token";
const OLD: &str = "old-refresh-token-1";
const NEW: &str = "new-refresh-token-7c1d";
/// Another secret on the same item, which must survive an edit untouched
const CLIENT_SECRET: &str = "client-secret-kept-9f2";
const ACCESS: &str = "new-access-token-41ab";
const CREATED: &str = "new-service-token-88e0";

/// A stand-in for `op` that keeps items as JSON files in its directory: it
/// lists `list-<vault>.json`, gets `item-<id>.json`, replaces that file with
/// what `item edit` reads on stdin, keeps what `item create` reads, and reads
/// [`REFERENCE`] from the current item. It logs each call's arguments and
/// environment
///
/// `item edit --dry-run` answers what it reads and writes nothing. An `op` that
/// loses part of an item is played by `preview-<id>.json`, answered to a dry
/// run instead, and `saved-<id>.json`, stored by an edit instead
fn vault_op() -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let directory = temp_state_dir();
    std::fs::create_dir_all(&directory)?;
    let program = directory.join("op");
    std::fs::write(
        &program,
        format!(
            r#"#!/bin/sh
d='{directory}'
echo "$*" >> "$d/argv.log"
env >> "$d/env.log"
case "$1 $2" in
  'item list') if [ "$5" = '--include-archive' ] && [ -e "$d/archived-$4.json" ]; then cat "$d/archived-$4.json"
    elif [ -e "$d/list-$4.json" ]; then cat "$d/list-$4.json"; else printf '[]'; fi ;;
  'item get') cat "$d/item-$3.json" ;;
  'item edit') if [ "$3" = broken1 ]; then echo "[ERROR] the server refused the edit" >&2; exit 1; fi
    case "$*" in *--dry-run*) cat > "$d/dry-run-$3.json"
      if [ -e "$d/preview-$3.json" ]; then cat "$d/preview-$3.json"; else cat "$d/dry-run-$3.json"; fi
      exit 0 ;; esac
    cat > "$d/item-$3.json"; [ -e "$d/saved-$3.json" ] && cp "$d/saved-$3.json" "$d/item-$3.json"; echo "$3" >> "$d/edits.log" ;;
  'item create') cat > "$d/created.json"; printf '{{"id":"newitem1"}}' ;;
  'read --no-newline') echo "$3" >> "$d/reads.log"
    case "$3" in
      '{REFERENCE}') sed -n 's/.*"label":"refresh_token","type":"[A-Z]*","value":"\([^"]*\)".*/\1/p' "$d/item-xpost1.json" | tr -d '\n' ;;
      *) echo "[ERROR] could not read secret '$3': no item matched" >&2; exit 1 ;;
    esac ;;
  *) exit 2 ;;
esac
"#,
            directory = directory.display(),
        ),
    )?;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))?;
    std::fs::write(
        directory.join("list-Private.json"),
        json!([
            { "id": "xpost1", "title": "XPost API Key" },
            { "id": "pk1", "title": "Passkey Login" },
            { "id": "doc1", "title": "Signing Cert" },
            { "id": "login1", "title": "Plain Login" },
            { "id": "broken1", "title": "Broken Item" },
        ])
        .to_string(),
    )?;
    std::fs::write(
        directory.join("item-xpost1.json"),
        json!({
            "category": "API_CREDENTIAL",
            "fields": [
                { "id": "client_secret", "label": "client_secret", "type": "CONCEALED",
                  "value": CLIENT_SECRET },
                { "id": "refresh_token", "label": "refresh_token", "type": "CONCEALED",
                  "value": OLD },
            ],
            "id": "xpost1",
            "title": "XPost API Key",
            "vault": { "id": "v1", "name": "Private" },
        })
        .to_string(),
    )?;
    std::fs::write(
        directory.join("item-pk1.json"),
        json!({
            "category": "LOGIN",
            "fields": [
                { "id": "password", "label": "password", "type": "CONCEALED",
                  "purpose": "PASSWORD", "value": CLIENT_SECRET },
                { "id": "passkey", "label": "passkey", "type": "PASSKEY" },
            ],
            "id": "pk1",
            "title": "Passkey Login",
        })
        .to_string(),
    )?;
    std::fs::write(
        directory.join("item-broken1.json"),
        json!({
            "category": "API_CREDENTIAL",
            "fields": [{ "id": "token", "label": "token", "type": "CONCEALED", "value": "x" }],
            "id": "broken1",
            "title": "Broken Item",
        })
        .to_string(),
    )?;
    std::fs::write(
        directory.join("item-login1.json"),
        json!({
            "category": "LOGIN",
            "fields": [{ "id": "password", "label": "password", "type": "CONCEALED",
                         "purpose": "PASSWORD", "value": CLIENT_SECRET }],
            "id": "login1",
            "title": "Plain Login",
        })
        .to_string(),
    )?;
    std::fs::write(
        directory.join("item-doc1.json"),
        json!({
            "category": "API_CREDENTIAL",
            "fields": [
                { "id": "token", "label": "token", "type": "CONCEALED", "value": "x" },
                { "id": "client_secret", "label": "client_secret", "type": "CONCEALED",
                  "value": CLIENT_SECRET },
            ],
            "files": [{ "id": "f1", "name": "cert.p12", "size": 5,
                        "section": { "id": "certs", "label": "Certs" } }],
            "id": "doc1",
            "sections": [{ "id": "certs", "label": "Certs" }],
            "tags": ["build"],
            "title": "Signing Cert",
        })
        .to_string(),
    )?;

    Ok((program, directory))
}

/// A file the fake `op` wrote, empty when it never did
fn op_file(directory: &std::path::Path, name: &str) -> String {
    std::fs::read_to_string(directory.join(name)).unwrap_or_default()
}

/// The item `op` holds as `id`
fn item(directory: &std::path::Path, id: &str) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_str(&op_file(
        directory,
        &format!("item-{id}.json"),
    ))?)
}

/// The value of the field labelled `label` in `item`
fn field<'a>(item: &'a Value, label: &str) -> Option<&'a str> {
    item["fields"]
        .as_array()?
        .iter()
        .find(|field| field["label"] == label)?["value"]
        .as_str()
}

/// How many times the fake `op` read `reference`
fn reads(directory: &std::path::Path, reference: &str) -> usize {
    op_file(directory, "reads.log")
        .lines()
        .filter(|line| *line == reference)
        .count()
}

/// A gateway Mac whose `op` is [`vault_op`], with `[secrets]` holding
/// `secrets` besides the `op` line
struct Rig {
    harness: Harness,
    mac: Arc<FakeMac>,
    op: PathBuf,
}

impl Rig {
    async fn start(present: bool, secrets: &str) -> Result<Option<Self>, Box<dyn Error>> {
        let (program, op) = vault_op()?;
        let mac = Arc::new(FakeMac::default());
        mac.set_present(present);
        mac.set_answer(Some(TouchId::Approved));
        let extra = format!(
            "[secrets]\nop = \"{program}\"\n{secrets}\n",
            program = program.display()
        );
        let Some(harness) = Harness::with(Setup {
            extra: &extra,
            mac: Some(Arc::clone(&mac)),
            ..Setup::default()
        })
        .await?
        else {
            return Ok(None);
        };

        Ok(Some(Self { harness, mac, op }))
    }

    async fn write(&self, values: Value) -> Result<Value, Box<dyn Error>> {
        let (status, body) = self
            .harness
            .admin_json(
                "/admin/op/write",
                &json!({ "values": values, "reason": "rotate X token" }),
            )
            .await?;
        assert_eq!(status, 200, "{body}");

        Ok(body)
    }

    /// Prompts this Mac showed for writes
    fn write_prompts(&self) -> Vec<String> {
        self.mac
            .shown()
            .into_iter()
            .filter(|prompt| prompt.contains("into 1Password"))
            .collect()
    }
}

/// Asserts no value of a write reached `op`'s arguments or environment, or
/// `text`
fn assert_unseen(op: &std::path::Path, text: &str) {
    for value in [NEW, ACCESS, CREATED, CLIENT_SECRET] {
        assert!(!op_file(op, "argv.log").contains(value), "{value} in argv");
        assert!(!op_file(op, "env.log").contains(value), "{value} in env");
        assert!(!text.contains(value), "{value} in {text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_on_this_mac_sets_the_field_with_the_value_only_on_stdin() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };

    let body = rig
        .write(json!([{ "reference": REFERENCE, "value": NEW }]))
        .await?;
    assert_eq!(
        body,
        json!({ "written": {
            "source": "this Mac",
            "written": [{ "reference": REFERENCE, "outcome": "set" }],
        } })
    );
    assert_eq!(
        rig.write_prompts(),
        [format!(
            "touch_id write 1 value from a program on this Mac into 1Password, overwriting what \
             is there and adding what is missing: {REFERENCE}, for \"rotate X token\""
        )]
    );
    assert!(rig.mac.cancel_titles().iter().all(|title| title == "Deny"));

    // the edit went to `op` on stdin; the item keeps its other field
    let edited = item(&rig.op, "xpost1")?;
    assert_eq!(field(&edited, "refresh_token"), Some(NEW));
    assert_eq!(field(&edited, "client_secret"), Some(CLIENT_SECRET));
    assert_eq!(op_file(&rig.op, "edits.log"), "xpost1\n");
    let argv = op_file(&rig.op, "argv.log");
    assert!(
        argv.contains("item list --vault Private --format json"),
        "{argv}"
    );
    assert!(
        argv.contains("item get xpost1 --vault Private --format json"),
        "{argv}"
    );
    assert!(argv.contains("item edit xpost1 --vault Private"), "{argv}");
    assert_unseen(&rig.op, &body.to_string());

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn one_approval_sets_adds_and_creates_from_a_json_batch_on_stdin() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };
    let access = "op://Private/XPost API Key/access_token";
    let created = "op://Private/New Service/oauth/token";

    let input = json!({ REFERENCE: NEW, access: ACCESS, created: CREATED }).to_string();
    let (ok, stdout, stderr) = rig
        .harness
        .cli_with_stdin(
            &["op", "write", "--json", "--reason", "rotate X token"],
            input.as_bytes(),
        )
        .await?;
    assert!(ok, "{stderr}");
    let mut lines: Vec<&str> = stdout.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            format!("added {access}"),
            format!("created {created}"),
            format!("set {REFERENCE}"),
        ]
    );
    assert!(
        stderr.contains("Approved and written on this Mac"),
        "{stderr}"
    );
    assert_unseen(&rig.op, &format!("{stdout}{stderr}"));

    // one prompt named all three
    let prompts = rig.write_prompts();
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    for reference in [REFERENCE, access, created] {
        assert!(prompts[0].contains(reference), "{prompts:?}");
    }
    assert!(prompts[0].contains("write 3 values"), "{prompts:?}");

    // the new field is concealed, beside the one set
    let edited = item(&rig.op, "xpost1")?;
    assert_eq!(field(&edited, "refresh_token"), Some(NEW));
    assert_eq!(field(&edited, "access_token"), Some(ACCESS));
    let added = edited["fields"]
        .as_array()
        .and_then(|fields| fields.iter().find(|field| field["label"] == "access_token"))
        .ok_or("no access_token field")?;
    assert_eq!(added["type"], "CONCEALED");

    // the new item is an API credential with its field in the named section
    let new: Value = serde_json::from_str(&op_file(&rig.op, "created.json"))?;
    assert_eq!(new["title"], "New Service");
    assert_eq!(new["category"], "API_CREDENTIAL");
    assert_eq!(new["sections"][0]["label"], "oauth");
    assert_eq!(new["fields"][0]["label"], "token");
    assert_eq!(new["fields"][0]["value"], CREATED);
    assert_eq!(new["fields"][0]["type"], "CONCEALED");
    assert_eq!(new["fields"][0]["section"]["id"], new["sections"][0]["id"]);
    let argv = op_file(&rig.op, "argv.log");
    assert!(
        argv.contains("item create --vault Private --format json -"),
        "{argv}"
    );

    // a value is never taken from the arguments
    let (ok, _, stderr) = rig
        .harness
        .cli(&["op", "write", REFERENCE, NEW, "--reason", "x"])
        .await?;
    assert!(!ok, "{stderr}");
    assert_eq!(rig.write_prompts().len(), 1);

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_nobody_may_make_is_refused_before_anyone_is_asked() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };

    // a vault this Mac does not write to, and no companion to ask
    let body = rig
        .write(json!([{ "reference": "op://Work/XPost API Key/refresh_token", "value": NEW }]))
        .await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("nobody can write this: this Mac: Work is not in [secrets] write_vaults"),
        "{body}"
    );

    // the owner away from this Mac
    rig.mac.set_present(false);
    let body = rig
        .write(json!([{ "reference": REFERENCE, "value": NEW }]))
        .await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("this Mac: the owner is away"), "{body}");

    // a reference that is not plain, and a write with no reason
    let body = rig
        .write(json!([{ "reference": "op://Private/X/f?attribute=otp", "value": NEW }]))
        .await?;
    assert!(body["invalid"]["message"].is_string(), "{body}");
    let (_, body) = rig
        .harness
        .admin_json(
            "/admin/op/write",
            &json!({ "values": [{ "reference": REFERENCE, "value": NEW }] }),
        )
        .await?;
    assert!(body["invalid"]["message"].is_string(), "{body}");

    assert!(rig.mac.shown().is_empty(), "{:?}", rig.mac.shown());
    assert_eq!(op_file(&rig.op, "argv.log"), "");
    assert_eq!(item(&rig.op, "xpost1")?["fields"][1]["value"], OLD);

    // without the owner's proof nothing is asked either
    let response = rig
        .harness
        .http
        .post(format!("{}/admin/op/write", rig.harness.admin_base()))
        .json(&json!({ "values": [{ "reference": REFERENCE, "value": NEW }], "reason": "x" }))
        .send()
        .await?;
    assert_eq!(response.status().as_u16(), 403);
    assert!(rig.mac.shown().is_empty());

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_item_that_may_hold_a_passkey_is_left_as_it_was() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };

    let body = rig
        .write(json!([
            { "reference": REFERENCE, "value": NEW },
            { "reference": "op://Private/Passkey Login/password", "value": ACCESS },
        ]))
        .await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("\"Passkey Login\" in Private holds a passkey"),
        "{body}"
    );
    // how `op` shows a passkey is unconfirmed, so a Login with none showing
    // is refused too
    let body = rig
        .write(json!([{ "reference": "op://Private/Plain Login/password", "value": NEW }]))
        .await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("\"Plain Login\" in Private is a Login or Passkey item"),
        "{body}"
    );
    assert_eq!(
        field(&item(&rig.op, "login1")?, "password"),
        Some(CLIENT_SECRET)
    );

    // every item is checked before any is written
    assert_eq!(op_file(&rig.op, "edits.log"), "");
    assert_eq!(field(&item(&rig.op, "xpost1")?, "refresh_token"), Some(OLD));
    assert!(!op_file(&rig.op, "argv.log").contains("item edit"));
    assert_unseen(&rig.op, "");

    rig.harness.stop().await
}

const CERT_TOKEN: &str = "op://Private/Signing Cert/token";

#[tokio::test(flavor = "multi_thread")]
async fn an_item_with_an_attached_file_is_edited_with_everything_else_kept() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };
    let mut expected = item(&rig.op, "doc1")?;

    let added = "op://Private/Signing Cert/certs/passphrase";
    let body = rig
        .write(json!([
            { "reference": CERT_TOKEN, "value": NEW },
            { "reference": added, "value": ACCESS },
        ]))
        .await?;
    assert_eq!(
        body["written"]["written"],
        json!([
            { "reference": CERT_TOKEN, "outcome": "set" },
            { "reference": added, "outcome": "added" },
        ]),
        "{body}"
    );
    assert_eq!(rig.write_prompts().len(), 1);

    // the item is what it was but for the two fields: file id, name, size
    // and section, the other field, the tags
    expected["fields"][0]["value"] = json!(NEW);
    expected["fields"].as_array_mut().ok_or("fields")?.push(
        json!({ "id": "passphrase", "label": "passphrase", "type": "CONCEALED",
                      "value": ACCESS, "section": { "id": "certs" } }),
    );
    assert_eq!(item(&rig.op, "doc1")?, expected);

    // tried first, written once, then read back past the cache; no file is
    // ever uploaded
    let argv = op_file(&rig.op, "argv.log");
    let calls: Vec<&str> = argv.lines().filter(|line| line.contains("doc1")).collect();
    assert_eq!(
        calls,
        [
            "item get doc1 --vault Private --format json",
            "item edit doc1 --vault Private --dry-run --reveal --format json",
            "item edit doc1 --vault Private",
            "item get doc1 --vault Private --cache=false --format json",
        ]
    );
    assert_eq!(op_file(&rig.op, "edits.log"), "doc1\n");
    assert_unseen(&rig.op, &body.to_string());

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edit_that_would_lose_an_attached_file_is_not_made() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };
    let before = item(&rig.op, "doc1")?;
    let batch = json!([
        { "reference": REFERENCE, "value": NEW },
        { "reference": CERT_TOKEN, "value": NEW },
    ]);

    // an `op` that drops the file, gives it another identity, or loses a field
    let mut renewed = before.clone();
    renewed["files"][0]["id"] = json!("f2");
    let mut dropped = before.clone();
    dropped["files"] = json!([]);
    let mut other_field = before.clone();
    other_field["fields"][1]["value"] = json!("");
    for (preview, lost) in [
        (dropped.to_string(), "the attached file \"cert.p12\""),
        (renewed.to_string(), "the attached file \"cert.p12\""),
        (other_field.to_string(), "the field \"client_secret\""),
        ("not json".to_owned(), "did not answer a JSON item"),
    ] {
        std::fs::write(rig.op.join("preview-doc1.json"), preview)?;
        let body = rig.write(batch.clone()).await?;
        let message = body["failed"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(lost), "{body}");
        assert!(message.contains("nothing was written"), "{body}");
        assert_unseen(&rig.op, &body.to_string());
    }

    // nor is anything else in the batch written
    assert_eq!(op_file(&rig.op, "edits.log"), "");
    assert_eq!(item(&rig.op, "doc1")?, before);
    assert_eq!(field(&item(&rig.op, "xpost1")?, "refresh_token"), Some(OLD));

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_lost_despite_the_dry_run_is_reported_as_unconfirmed() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };
    let mut saved = item(&rig.op, "doc1")?;
    saved["fields"][0]["value"] = json!(NEW);
    saved["files"] = json!([]);
    std::fs::write(rig.op.join("saved-doc1.json"), saved.to_string())?;

    let body = rig
        .write(json!([
            { "reference": CERT_TOKEN, "value": NEW },
            { "reference": REFERENCE, "value": NEW },
        ]))
        .await?;
    let message = body["unconfirmed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&format!(
            "{CERT_TOKEN} was written; the item no longer holds the attached file \"cert.p12\""
        )),
        "{body}"
    );
    assert!(message.contains("item history"), "{body}");
    assert_unseen(&rig.op, &body.to_string());

    // the write stops there
    assert_eq!(op_file(&rig.op, "edits.log"), "doc1\n");
    assert_eq!(field(&item(&rig.op, "xpost1")?, "refresh_token"), Some(OLD));

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reference_to_an_attached_file_or_a_login_with_one_is_refused() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };

    // as a field it would share the file's reference
    for reference in [
        "op://Private/Signing Cert/cert.p12",
        "op://Private/Signing Cert/Certs/CERT.p12",
    ] {
        let body = rig
            .write(json!([{ "reference": reference, "value": NEW }]))
            .await?;
        let message = body["failed"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("names the attached file \"cert.p12\""),
            "{body}"
        );
    }

    // a passkey stays protected on an item that also has a file
    let mut login = item(&rig.op, "login1")?;
    login["files"] = json!([{ "id": "f1", "name": "cert.p12", "size": 5 }]);
    std::fs::write(rig.op.join("item-login1.json"), login.to_string())?;
    let body = rig
        .write(json!([{ "reference": "op://Private/Plain Login/password", "value": NEW }]))
        .await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("is a Login or Passkey item"), "{body}");
    assert!(!op_file(&rig.op, "argv.log").contains("item edit"));

    rig.harness.stop().await
}

const NOTES: &str = "op://Private/Signing Cert/notesPlain";
const OLD_NOTES: &str = "Issued by \"Example CA\"\nPassword is in: the token field\n";

/// Gives the item with an attached file notes, and answers the item
fn with_notes(op: &std::path::Path) -> Result<Value, Box<dyn Error>> {
    let mut cert = item(op, "doc1")?;
    cert["fields"].as_array_mut().ok_or("fields")?.push(
        json!({ "id": "notesPlain", "type": "STRING", "purpose": "NOTES",
                      "label": "notesPlain", "value": OLD_NOTES }),
    );
    std::fs::write(op.join("item-doc1.json"), cert.to_string())?;

    Ok(cert)
}

#[tokio::test(flavor = "multi_thread")]
async fn notes_are_appended_to_on_an_item_with_an_attached_file() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };
    let mut expected = with_notes(&rig.op)?;
    let args = ["op", "append", NOTES, "--reason", "note the renewal"];
    let added = "Renewed: 2026-12-21\nNext: 2027-12-21";

    let (ok, stdout, stderr) = rig
        .harness
        .cli_with_stdin(&args, format!("{added}\n").as_bytes())
        .await?;
    assert!(ok, "{stderr}");
    assert_eq!(stdout, format!("appended to {NOTES}\n"));

    // the notes hold the old text and the new; nothing else is different
    expected["fields"][2]["value"] = json!(format!("{OLD_NOTES}{added}"));
    assert_eq!(item(&rig.op, "doc1")?, expected);
    assert_eq!(
        rig.mac.shown(),
        [format!(
            "touch_id add text from a program on this Mac to the end of {NOTES} in 1Password, \
             keeping what is there, for \"note the renewal\""
        )]
    );
    let argv = op_file(&rig.op, "argv.log");
    assert!(argv.contains("item edit doc1 --vault Private --dry-run"));
    assert!(!argv.contains("Renewed") && !argv.contains("Example CA"));
    assert_unseen(&rig.op, &format!("{stdout}{stderr}"));

    // run again, as after a lost answer, it adds nothing
    let (ok, _, stderr) = rig.harness.cli_with_stdin(&args, added.as_bytes()).await?;
    assert!(!ok);
    assert!(stderr.contains("already ends with this text"), "{stderr}");
    assert_eq!(item(&rig.op, "doc1")?, expected);
    assert_eq!(op_file(&rig.op, "edits.log"), "doc1\n");

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_append_that_cannot_keep_everything_is_not_made() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };
    let append = async |reference: &str| -> Result<Value, Box<dyn Error>> {
        let (status, body) = rig
            .harness
            .admin_json(
                "/admin/op/append",
                &json!({ "reference": reference, "text": "more", "reason": "note it" }),
            )
            .await?;
        assert_eq!(status, 200, "{body}");
        assert!(!body.to_string().contains("Example CA"), "{body}");

        Ok(body)
    };
    let before = with_notes(&rig.op)?;

    // refused before anyone is asked: another vault, no owner proof, the
    // owner away
    let body = append("op://Work/Signing Cert/notesPlain").await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("not in [secrets] write_vaults"), "{body}");
    let response = rig
        .harness
        .http
        .post(format!("{}/admin/op/append", rig.harness.admin_base()))
        .json(&json!({ "reference": NOTES, "text": "more", "reason": "x" }))
        .send()
        .await?;
    assert_eq!(response.status().as_u16(), 403);
    rig.mac.set_present(false);
    let body = append(NOTES).await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("the owner is away"), "{body}");
    rig.mac.set_present(true);
    assert!(rig.mac.shown().is_empty(), "{:?}", rig.mac.shown());
    assert_eq!(op_file(&rig.op, "argv.log"), "");

    // an `op` that would replace the notes, or drop the file
    let mut replaced = before.clone();
    replaced["fields"][2]["value"] = json!("more");
    let mut dropped = before.clone();
    dropped["fields"][2]["value"] = json!(format!("{OLD_NOTES}more"));
    dropped["files"] = json!([]);
    for (preview, lost) in [
        (replaced, "the field \"notesPlain\""),
        (dropped, "the attached file \"cert.p12\""),
    ] {
        std::fs::write(rig.op.join("preview-doc1.json"), preview.to_string())?;
        let body = append(NOTES).await?;
        let message = body["failed"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(lost), "{body}");
        assert!(message.contains("nothing was written"), "{body}");
    }

    // a Login, a field that is not text, an item that is not there
    for (reference, why) in [
        (
            "op://Private/Plain Login/notesPlain",
            "is a Login or Passkey item",
        ),
        (CERT_TOKEN, "only a text field"),
        ("op://Private/Missing/notesPlain", "no item in Private"),
    ] {
        let body = append(reference).await?;
        let message = body["failed"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(why), "{body}");
    }

    assert_eq!(op_file(&rig.op, "edits.log"), "");
    assert_eq!(op_file(&rig.op, "created.json"), "");
    assert_eq!(item(&rig.op, "doc1")?, before);

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_field_added_to_an_item_with_an_attached_file_is_checked_to_be_there() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };
    let append = json!({ "reference": NOTES, "text": "first note", "reason": "note it" });
    let write = json!({
        "values": [{ "reference": "op://Private/Signing Cert/extra", "value": "sk-extra-value" }],
        "reason": "add it",
    });
    let before = item(&rig.op, "doc1")?;

    // an `op` whose dry run leaves the new field out
    let preview = rig.op.join("preview-doc1.json");
    std::fs::write(&preview, before.to_string())?;
    for (path, request, field) in [
        ("/admin/op/append", &append, "the field \"notesPlain\""),
        ("/admin/op/write", &write, "the field \"extra\""),
    ] {
        let (_, body) = rig.harness.admin_json(path, request).await?;
        let message = body["failed"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(field), "{body}");
        assert!(message.contains("nothing was written"), "{body}");
    }
    assert_eq!(op_file(&rig.op, "edits.log"), "");
    std::fs::remove_file(preview)?;

    // one that saves the item without the note, or with another text
    let saved = rig.op.join("saved-doc1.json");
    let mut other = before.clone();
    other["fields"].as_array_mut().ok_or("fields")?.push(
        json!({ "id": "notesPlain", "type": "STRING", "purpose": "NOTES",
                      "label": "notesPlain", "value": "first" }),
    );
    for kept in [&before, &other] {
        std::fs::write(rig.op.join("item-doc1.json"), before.to_string())?;
        std::fs::write(&saved, kept.to_string())?;
        let (_, body) = rig.harness.admin_json("/admin/op/append", &append).await?;
        let message = body["unconfirmed"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("the field \"notesPlain\""), "{body}");
    }
    std::fs::remove_file(saved)?;

    // one that keeps it: the notes are the built-in field, and are told as added
    std::fs::write(rig.op.join("item-doc1.json"), before.to_string())?;
    let (_, body) = rig.harness.admin_json("/admin/op/append", &append).await?;
    assert_eq!(
        body["written"]["written"],
        json!([{ "reference": NOTES, "outcome": "added" }]),
        "{body}"
    );
    let mut expected = other;
    let notes = expected["fields"].as_array().ok_or("fields")?.len() - 1;
    expected["fields"][notes]["value"] = json!("first note");
    assert_eq!(item(&rig.op, "doc1")?, expected);

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_forgets_what_the_daemon_held_so_the_next_read_gets_the_new_value() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };
    let onepassword = &rig.harness.app.gateway().secrets().onepassword;
    let kept_read = json!({
        "targets": [{ "reference": REFERENCE }],
        "reason": "call X",
        "destination": "/tmp/x-token",
        "keep_secs": 900,
    });

    // the config cache and a program's kept grant both hold the old value
    assert_eq!(onepassword.read_reference(REFERENCE).await?, OLD);
    assert_eq!(onepassword.read_reference(REFERENCE).await?, OLD);
    let (_, first) = rig.harness.admin_json("/admin/op/read", &kept_read).await?;
    assert_eq!(first["values"]["values"], json!([OLD]), "{first}");
    let (_, kept) = rig.harness.admin_json("/admin/op/read", &kept_read).await?;
    assert_eq!(
        kept["values"]["source"], "kept from an earlier approval",
        "{kept}"
    );
    assert_eq!(reads(&rig.op, REFERENCE), 2);

    let body = rig
        .write(json!([{ "reference": REFERENCE, "value": NEW }]))
        .await?;
    assert!(body["written"].is_object(), "{body}");

    // both ask `op` again and get the new value
    assert_eq!(onepassword.read_reference(REFERENCE).await?, NEW);
    let (_, after) = rig.harness.admin_json("/admin/op/read", &kept_read).await?;
    assert_eq!(after["values"]["source"], "this Mac", "{after}");
    assert_eq!(after["values"]["values"], json!([NEW]), "{after}");
    assert_eq!(reads(&rig.op, REFERENCE), 4);

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_naming_one_item_two_ways_or_an_unknown_id_writes_nothing() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };

    // by title and by id: two edits from one fetch would undo each other
    let body = rig
        .write(json!([
            { "reference": REFERENCE, "value": NEW },
            { "reference": "op://Private/xpost1/access_token", "value": ACCESS },
        ]))
        .await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("is an item the batch already names another way"),
        "{body}"
    );
    // titles in another case are one item, edited once with both fields
    let body = rig
        .write(json!([
            { "reference": REFERENCE, "value": NEW },
            { "reference": "op://Private/xpost api key/access_token", "value": ACCESS },
        ]))
        .await?;
    assert!(body["written"].is_object(), "{body}");
    assert_eq!(op_file(&rig.op, "edits.log"), "xpost1\n");
    let edited = item(&rig.op, "xpost1")?;
    assert_eq!(field(&edited, "refresh_token"), Some(NEW));
    assert_eq!(field(&edited, "access_token"), Some(ACCESS));

    // an archived item, which only `--include-archive` lists, is not written,
    // and a title it shares with an active item is ambiguous
    let archived = json!([
        { "id": "xpost1", "title": "XPost API Key" },
        { "id": "old1", "title": "Old Token" },
        { "id": "old2", "title": "XPost API Key" },
    ]);
    std::fs::write(rig.op.join("archived-Private.json"), archived.to_string())?;
    let body = rig
        .write(json!([{ "reference": "op://Private/Old Token/token", "value": CREATED }]))
        .await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("\"Old Token\" in Private is archived"),
        "{body}"
    );
    let body = rig
        .write(json!([{ "reference": REFERENCE, "value": CREATED }]))
        .await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("2 items in Private are titled \"XPost API Key\""),
        "{body}"
    );
    std::fs::remove_file(rig.op.join("archived-Private.json"))?;
    assert_eq!(field(&item(&rig.op, "xpost1")?, "refresh_token"), Some(NEW));

    // an id nothing lists is not taken as the title of a new item
    let body = rig
        .write(json!([{
            "reference": "op://Private/abcdefghijklmnopqrstuvwxyz/token",
            "value": CREATED,
        }]))
        .await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("no item in Private has the id abcdefghijklmnopqrstuvwxyz"),
        "{body}"
    );
    assert_eq!(op_file(&rig.op, "created.json"), "");

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_write_body_is_refused_without_quoting_it() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };

    // values given as bare strings instead of objects
    let (status, body) = rig
        .harness
        .admin_json(
            "/admin/op/write",
            &json!({ "values": [NEW], "reason": "rotate X token" }),
        )
        .await?;
    let text = body.to_string();
    assert_eq!(status, 422, "{text}");
    assert!(text.contains("is not a JSON object of `values`"), "{text}");
    assert!(!text.contains(NEW), "{text}");
    assert!(rig.mac.shown().is_empty());

    rig.harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_through_the_items_id_forgets_a_copy_read_by_its_title() -> TestResult {
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };
    let onepassword = &rig.harness.app.gateway().secrets().onepassword;
    assert_eq!(onepassword.read_reference(REFERENCE).await?, OLD);

    let body = rig
        .write(json!([{ "reference": "op://Private/xpost1/refresh_token", "value": NEW }]))
        .await?;
    assert!(body["written"].is_object(), "{body}");

    assert_eq!(onepassword.read_reference(REFERENCE).await?, NEW);
    assert_eq!(reads(&rig.op, REFERENCE), 2);

    rig.harness.stop().await
}

/// A batch whose first item `op` edits and whose second it refuses to edit
fn partial_batch() -> Value {
    json!([
        { "reference": REFERENCE, "value": NEW },
        { "reference": "op://Private/Broken Item/token", "value": ACCESS },
    ])
}

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_that_fails_partway_is_unconfirmed_names_what_was_written_and_forgets() -> TestResult
{
    let Some(rig) = Rig::start(true, "write_vaults = [\"Private\"]").await? else {
        return Ok(());
    };
    let onepassword = &rig.harness.app.gateway().secrets().onepassword;
    assert_eq!(onepassword.read_reference(REFERENCE).await?, OLD);

    let body = rig.write(partial_batch()).await?;
    let message = body["unconfirmed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&format!("{REFERENCE} was written, then")),
        "{body}"
    );
    assert!(message.contains("the server refused the edit"), "{body}");
    assert_eq!(field(&item(&rig.op, "xpost1")?, "refresh_token"), Some(NEW));
    assert_eq!(field(&item(&rig.op, "broken1")?, "token"), Some("x"));
    assert_unseen(&rig.op, &body.to_string());

    // the value already written is read anew
    assert_eq!(onepassword.read_reference(REFERENCE).await?, NEW);

    rig.harness.stop().await
}

/// A gateway whose owner is away and one companion Mac, whose `op` is
/// [`vault_op`] and whose `write_vaults` are `companion_vaults`
struct CompanionRig {
    harness: Harness,
    companion: CompanionHandle,
    companion_mac: Arc<FakeMac>,
    /// The gateway Mac, whose owner is away until a test says otherwise
    gateway_mac: Arc<FakeMac>,
    /// The companion's `op` directory
    companion_op: PathBuf,
    /// The gateway's `op` directory
    gateway_op: PathBuf,
}

impl CompanionRig {
    async fn start(companion_vaults: &[&str]) -> Result<Option<Self>, Box<dyn Error>> {
        let directory = temp_state_dir();
        std::fs::create_dir_all(&directory)?;
        let gateway_key = directory.join("gateway.key");
        let gateway_id = companion::load_or_create(Role::Gateway, Some(&gateway_key))?.public();

        let (program, companion_op) = vault_op()?;
        let companion_mac = Arc::new(FakeMac::default());
        companion_mac.set_answer(Some(TouchId::Approved));
        let text = format!(
            "[companion]\n\
             gateway = \"{gateway_id}\"\n\
             gateway_name = \"main\"\n\
             write_vaults = {vaults}\n\
             listen = \"127.0.0.1:0\"\n\
             discovery = false\n\
             identity_file = \"{key}\"\n\
             op = \"{op}\"\n",
            vaults = serde_json::to_string(companion_vaults)?,
            key = directory.join("companion.key").display(),
            op = program.display(),
        );
        let config = Config::parse(&text, std::path::Path::new("companion.toml"))?;
        let companion_config = config.companion.ok_or("the companion section is missing")?;
        let companion = companion::serve(
            companion_config,
            companion::Relays::N0,
            Some(Arc::clone(&companion_mac) as Arc<dyn Mac>),
        )
        .await?;
        let address = companion
            .bound_addrs()
            .into_iter()
            .find(|address| address.is_ipv4())
            .ok_or("the companion bound no IPv4 socket")?;

        let Some((harness, gateway_op, gateway_mac)) =
            gateway_with(&gateway_key, &companion.id().to_string(), address).await?
        else {
            companion.shutdown().await;

            return Ok(None);
        };

        Ok(Some(Self {
            harness,
            companion,
            companion_mac,
            gateway_mac,
            companion_op,
            gateway_op,
        }))
    }

    async fn stop(self) -> TestResult {
        self.companion.shutdown().await;

        self.harness.stop().await
    }
}

/// A gateway whose owner is away, writing to `Private` itself, with one
/// companion `mba` at `id` and `address`
async fn gateway_with(
    key: &std::path::Path,
    id: &str,
    address: std::net::SocketAddr,
) -> Result<Option<(Harness, PathBuf, Arc<FakeMac>)>, Box<dyn Error>> {
    let (program, op) = vault_op()?;
    let mac = Arc::new(FakeMac::default());
    mac.set_present(false);
    mac.set_answer(Some(TouchId::Approved));
    let extra = format!(
        "[secrets]\n\
         op = \"{program}\"\n\
         discovery = false\n\
         identity_file = \"{key}\"\n\
         write_vaults = [\"Private\"]\n\
         companions = [{{ name = \"mba\", id = \"{id}\", addrs = [\"{address}\"] }}]\n",
        program = program.display(),
        key = key.display(),
    );
    let harness = Harness::with(Setup {
        extra: &extra,
        mac: Some(Arc::clone(&mac)),
        ..Setup::default()
    })
    .await?;

    Ok(harness.map(|harness| (harness, op, mac)))
}

async fn write_as_owner(harness: &Harness, values: Value) -> Result<Value, Box<dyn Error>> {
    let (status, body) = harness
        .admin_json(
            "/admin/op/write",
            &json!({ "values": values, "reason": "rotate X token" }),
        )
        .await?;
    assert_eq!(status, 200, "{body}");

    Ok(body)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_companion_writes_while_the_owner_is_away_from_this_mac() -> TestResult {
    let Some(rig) = CompanionRig::start(&["Private"]).await? else {
        return Ok(());
    };

    let body = write_as_owner(
        &rig.harness,
        json!([{ "reference": REFERENCE, "value": NEW }]),
    )
    .await?;
    assert_eq!(
        body,
        json!({ "written": {
            "source": "mba",
            "written": [{ "reference": REFERENCE, "outcome": "set" }],
        } })
    );
    assert_eq!(
        rig.companion_mac.shown(),
        [format!(
            "touch_id write 1 value from a program on main into 1Password, overwriting what is \
             there and adding what is missing: {REFERENCE}, for \"rotate X token\""
        )]
    );
    assert_eq!(
        field(&item(&rig.companion_op, "xpost1")?, "refresh_token"),
        Some(NEW)
    );
    assert_unseen(&rig.companion_op, &body.to_string());
    // the gateway's own `op` never ran
    assert_eq!(op_file(&rig.gateway_op, "argv.log"), "");

    rig.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_companions_partial_write_outranks_a_deny_on_this_mac() -> TestResult {
    let Some(rig) = CompanionRig::start(&["Private"]).await? else {
        return Ok(());
    };
    // the owner turns this Mac's prompt down, then the companion approves
    rig.gateway_mac.set_present(true);
    rig.gateway_mac.set_answer(Some(TouchId::Review));

    let body = write_as_owner(&rig.harness, partial_batch()).await?;
    let message = body["unconfirmed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&format!("{REFERENCE} was written, then")),
        "{body}"
    );
    assert!(body.get("denied").is_none(), "{body}");
    assert_eq!(rig.gateway_mac.shown().len(), 1);
    assert_eq!(rig.companion_mac.shown().len(), 1);
    assert_eq!(
        field(&item(&rig.companion_op, "xpost1")?, "refresh_token"),
        Some(NEW)
    );
    assert_eq!(op_file(&rig.gateway_op, "edits.log"), "");

    rig.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_companion_refuses_a_vault_off_its_write_list_before_asking() -> TestResult {
    let Some(rig) = CompanionRig::start(&["Other"]).await? else {
        return Ok(());
    };

    let body = write_as_owner(
        &rig.harness,
        json!([{ "reference": REFERENCE, "value": NEW }]),
    )
    .await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("mba: not_allowed: Private is not in this companion's write_vaults"),
        "{body}"
    );
    assert!(message.contains("this Mac: the owner is away"), "{body}");
    assert!(rig.companion_mac.shown().is_empty());
    assert_eq!(op_file(&rig.companion_op, "argv.log"), "");

    rig.stop().await
}

/// A companion from before writes: it answers every request it cannot read
/// as a malformed read request
async fn old_companion() -> Result<(iroh::Endpoint, std::net::SocketAddr), Box<dyn Error>> {
    let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(iroh::SecretKey::generate())
        .alpns(vec![companion::ALPN.to_vec()])
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>()?)?
        .bind()
        .await?;
    let address = endpoint
        .bound_sockets()
        .into_iter()
        .find(|address| address.is_ipv4())
        .ok_or("the old companion bound no IPv4 socket")?;
    let accepting = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                while let Ok((mut send, mut receive)) = connection.accept_bi().await {
                    let _ = receive.read_to_end(companion::MAX_BODY_BYTES).await;
                    let answer = json!({ "error": {
                        "code": "not_allowed",
                        "message": companion::MALFORMED_REQUEST,
                    } });
                    let _ = send.write_all(answer.to_string().as_bytes()).await;
                    let _ = send.finish();
                }
            });
        }
    });

    Ok((endpoint, address))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_companion_from_before_writes_is_reported_as_needing_an_update() -> TestResult {
    let (endpoint, address) = old_companion().await?;
    let directory = temp_state_dir();
    std::fs::create_dir_all(&directory)?;
    let Some((harness, gateway_op, _)) = gateway_with(
        &directory.join("gateway.key"),
        &endpoint.id().to_string(),
        address,
    )
    .await?
    else {
        endpoint.close().await;

        return Ok(());
    };

    let body = write_as_owner(&harness, json!([{ "reference": REFERENCE, "value": NEW }])).await?;
    let message = body["failed"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("mba: mba does not support writing; update codemode-mcp there"),
        "{body}"
    );
    assert_eq!(op_file(&gateway_op, "argv.log"), "");

    endpoint.close().await;
    harness.stop().await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spoke_writes_through_the_hub_and_forgets_its_own_copy() -> TestResult {
    let (program, op) = vault_op()?;
    let hub_mac = Arc::new(FakeMac::default());
    hub_mac.set_present(true);
    hub_mac.set_answer(Some(TouchId::Approved));
    let hub_extra = format!(
        "[secrets]\nop = \"{program}\"\nwrite_vaults = [\"Private\"]\n",
        program = program.display()
    );
    let Some(hub) = Harness::with(Setup {
        notify: true,
        mac: Some(Arc::clone(&hub_mac)),
        extra: &hub_extra,
        ..Setup::default()
    })
    .await?
    else {
        return Ok(());
    };
    let hub_host = format!("127.0.0.1:{}", hub.server.local_addr().port());
    let spoke_extra = format!("[hub]\nhost = \"{hub_host}\"\nexclude = [\"fixture\"]\n");
    let Some(spoke) = Harness::with(Setup {
        extra: &spoke_extra,
        ..Setup::default()
    })
    .await?
    else {
        return Ok(());
    };
    spoke.app.connect_hub(Duration::from_secs(5)).await?;
    let name = spoke
        .app
        .gateway()
        .hub()
        .ok_or("the spoke has no hub")?
        .machine()
        .name
        .clone();

    // the spoke holds the old value, read on the hub
    let on_spoke = &spoke.app.gateway().secrets().onepassword;
    assert_eq!(on_spoke.read_reference(REFERENCE).await?, OLD);
    assert_eq!(on_spoke.read_reference(REFERENCE).await?, OLD);
    assert_eq!(reads(&op, REFERENCE), 1);

    let (ok, stdout, stderr) = spoke
        .cli_with_stdin(
            &["op", "write", REFERENCE, "--reason", "rotate X token"],
            format!("{NEW}\n").as_bytes(),
        )
        .await?;
    assert!(ok, "{stderr}");
    assert_eq!(stdout, format!("set {REFERENCE}\n"));
    assert!(
        stderr.contains(&format!("on hub {hub_host}"))
            && stderr.contains(&format!("Approved and written on hub {hub_host}"))
            && !stderr.contains("this Mac"),
        "{stderr}"
    );
    assert_unseen(&op, &format!("{stdout}{stderr}"));
    // the hub's Mac asked, naming the spoke in the reason; the trailing
    // newline was not written
    let prompt = hub_mac
        .shown()
        .into_iter()
        .find(|prompt| prompt.contains("into 1Password"))
        .ok_or("the hub never asked")?;
    assert!(
        prompt.contains(&format!("\"{name}: rotate X token\"")) && prompt.contains(REFERENCE),
        "{prompt}"
    );
    assert_eq!(field(&item(&op, "xpost1")?, "refresh_token"), Some(NEW));

    // neither the spoke nor the hub hands out the old value again
    assert_eq!(on_spoke.read_reference(REFERENCE).await?, NEW);
    assert_eq!(reads(&op, REFERENCE), 2);

    // when the hub cannot authenticate, the spoke error names the hub host
    // instead of an ambiguous "this Mac"
    hub_mac.set_answer(Some(TouchId::Unavailable));
    let (ok, _, stderr) = spoke
        .cli_with_stdin(
            &["op", "write", REFERENCE, "--reason", "rotate X token again"],
            format!("{NEW}\n").as_bytes(),
        )
        .await?;
    assert!(!ok);
    assert!(
        stderr.contains(&format!("hub {hub_host}: Touch ID is unavailable"))
            && !stderr.contains("this Mac"),
        "{stderr}"
    );

    spoke.stop().await?;
    hub.stop().await
}
