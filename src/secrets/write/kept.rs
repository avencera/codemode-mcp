//! What an item with attached files holds, compared before and after an edit
//!
//! 1Password does not document what a template edit does to attached files.
//! In `op` 2.43.0, `op item edit` copies them from the item it edits and
//! ignores the template's `files`, so they survive and a new name for one is
//! dropped without an error. Rather than trust that of every version, an
//! edit of such an item is compared with what the item held: once in `op`'s
//! own dry run, before anything is written, and once in the item read back

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer};
use serde_json::Value;

use super::WriteTarget;
use crate::prompt::one_line;

/// Longest name of a file, field or section an error shows
const MAX_NAME_CHARS: usize = 80;

/// An item with attached files as an edit is to leave it
pub(super) struct Kept {
    /// The item sent to `op`: what it held, the new values and the new fields
    wanted: Contents,
    /// How many of `wanted`'s fields the item had already; those after them
    /// are the ones the edit adds
    old_fields: usize,
    /// How many of `wanted`'s sections the item had already
    old_sections: usize,
    /// Indexes of the fields that are set, which may end with any value,
    /// since 1Password may store one in a form of its own
    any_value: BTreeSet<usize>,
}

impl Kept {
    /// What must be left of `before` once it is edited into `edited`, whose
    /// fields at `any_value` may end with any value
    pub(super) fn new(
        before: &Contents,
        edited: &Value,
        any_value: BTreeSet<usize>,
    ) -> Result<Self, String> {
        Ok(Self {
            wanted: Contents::parse(edited)?,
            old_fields: before.fields.len(),
            old_sections: before.sections.len(),
            any_value,
        })
    }

    /// The first thing `after` lost or changed that the edit did not ask
    /// for, named without any value, or `None` when all of it is there
    ///
    /// The fields the edit adds must be there too, in the section they were
    /// put in. They, and a section the edit adds, are found by label, since
    /// `op` may give them ids of its own
    pub(super) fn missing_from(&self, after: &Value) -> Option<String> {
        let mut after = match Contents::parse(after) {
            Ok(after) => after,
            Err(reason) => return Some(reason),
        };

        for file in &self.wanted.files {
            if !take(&mut after.files, |found| found == file) {
                return Some(format!("the attached file {}", shown(&file.name)));
            }
        }
        if let Some(added) = after.files.first() {
            return Some(format!(
                "the attached files, by adding {}",
                shown(&added.name)
            ));
        }
        for (index, field) in self.wanted.fields.iter().enumerate() {
            let any_value = self.any_value.contains(&index);
            let added = index >= self.old_fields;
            if !take(&mut after.fields, |found| {
                let same = if added {
                    found.same_kind(field) && self.same_place(field, found, &after.sections)
                } else {
                    found.same_field(field)
                };

                same && (any_value || found.value == field.value)
            }) {
                return Some(format!("the field {}", shown(&field.label)));
            }
        }
        // an empty one is allowed, since `op` may show a built-in field, such as
        // the notes, that it left out before
        if let Some(added) = after.fields.iter().find(|field| !field.value.is_empty()) {
            return Some(format!("the fields, by adding {}", shown(&added.label)));
        }
        for section in self.wanted.sections.iter().take(self.old_sections) {
            if !take(&mut after.sections, |found| found == section) {
                return Some(format!("the section {}", shown(&section.label)));
            }
        }

        (self.wanted.about != after.about)
            .then(|| "the title, category, tags, websites or favorite mark".to_owned())
    }

    /// Whether `found`, a field of an item with `sections`, is in the section
    /// that `added`, a field the edit adds, was put in
    fn same_place(&self, added: &Field, found: &Field, sections: &[Section]) -> bool {
        let (Some(wanted), Some(id)) = (&added.section, &found.section) else {
            return added.section == found.section;
        };
        let (old, new) = self.wanted.sections.split_at(self.old_sections);
        let is_old = |id: &str| old.iter().any(|section| section.id == id);
        if is_old(wanted) || is_old(id) {
            return wanted == id;
        }

        new.iter()
            .filter(|section| section.id == *wanted)
            .any(|section| {
                sections
                    .iter()
                    .any(|other| other.id == *id && other.label == section.label)
            })
    }
}

/// The parts of `op item get --format json` that an edit must keep
///
/// Not [`Debug`], since it holds the item's values. What 1Password works out
/// itself, such as a one-time code or a password's strength, is left out
#[derive(Deserialize)]
pub(super) struct Contents {
    #[serde(flatten)]
    about: About,
    #[serde(default, deserialize_with = "or_default")]
    sections: Vec<Section>,
    #[serde(default, deserialize_with = "or_default")]
    fields: Vec<Field>,
    #[serde(default, deserialize_with = "or_default")]
    files: Vec<File>,
}

impl Contents {
    /// What `item` holds; an error says what could not be read, never a value
    fn parse(item: &Value) -> Result<Self, String> {
        // serde's own message could quote a value
        Self::deserialize(item)
            .map_err(|_| "its contents, which `op` showed in a form not understood here".to_owned())
    }

    /// What `item` holds when it has attached files or is a Document, which
    /// is a file, else `None`
    pub(super) fn with_files(item: &Value) -> Result<Option<Self>, &'static str> {
        // looked at before the rest is parsed, so an item without files whose
        // JSON is not understood here is still edited as it always was
        let no_files = match &item["files"] {
            Value::Null => true,
            Value::Array(files) => files.is_empty(),
            _ => false,
        };
        if no_files {
            let document = item["category"]
                .as_str()
                .is_some_and(|category| category.eq_ignore_ascii_case("DOCUMENT"));

            return if document {
                Err("is a Document whose file `op` did not show")
            } else {
                Ok(None)
            };
        }

        Self::parse(item)
            .map(Some)
            .map_err(|_| "has attached files that `op` showed in a form not understood here")
    }

    /// The name of the attached file `target` names as `op read` would find
    /// it, if it names one
    pub(super) fn file_named(&self, target: &WriteTarget) -> Option<&str> {
        let named = |id: &str, label: &str, name: &str| {
            id == name || (!label.is_empty() && label.eq_ignore_ascii_case(name))
        };
        let in_section = |file: &File| match (&target.section, &file.section) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(name), Some(id)) => {
                id == name
                    || self.sections.iter().any(|section| {
                        section.id == *id && named(&section.id, &section.label, name)
                    })
            }
        };

        self.files
            .iter()
            .find(|file| named(&file.id, &file.name, &target.field) && in_section(file))
            .map(|file| file.name.as_str())
    }
}

#[derive(PartialEq, Deserialize)]
struct About {
    #[serde(default, deserialize_with = "or_default")]
    title: String,
    #[serde(default, deserialize_with = "or_default")]
    category: String,
    #[serde(default, deserialize_with = "or_default")]
    tags: Vec<String>,
    #[serde(default, deserialize_with = "or_default")]
    urls: Vec<Value>,
    #[serde(default, deserialize_with = "or_default")]
    favorite: bool,
}

#[derive(PartialEq, Deserialize)]
struct Section {
    id: String,
    #[serde(default, deserialize_with = "or_default")]
    label: String,
}

#[derive(Deserialize)]
struct Field {
    id: String,
    #[serde(default, deserialize_with = "section_id")]
    section: Option<String>,
    #[serde(default, rename = "type", deserialize_with = "or_default")]
    kind: String,
    #[serde(default, deserialize_with = "or_default")]
    purpose: String,
    #[serde(default, deserialize_with = "or_default")]
    label: String,
    /// No value and an empty one are the same
    #[serde(default, deserialize_with = "or_default")]
    value: String,
}

impl Field {
    /// Whether `other` is this field, whatever its value
    fn same_field(&self, other: &Self) -> bool {
        self.id == other.id && self.section == other.section && self.same_kind(other)
    }

    /// Whether `other` has this field's label, type and purpose
    fn same_kind(&self, other: &Self) -> bool {
        self.kind == other.kind && self.purpose == other.purpose && self.label == other.label
    }
}

/// An attached file; 1Password keeps its bytes apart from the item, under
/// its id, so the same id is the same contents
#[derive(PartialEq, Deserialize)]
struct File {
    id: String,
    name: String,
    #[serde(default, deserialize_with = "or_default")]
    size: u64,
    #[serde(default, deserialize_with = "section_id")]
    section: Option<String>,
}

/// Reads `null` as the default, as `op` writes an empty list
fn or_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// The id of the section a field or file is in; an empty one is none
fn section_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    struct InSection {
        #[serde(default)]
        id: String,
    }
    let section: Option<InSection> = Option::deserialize(deserializer)?;

    Ok(section
        .map(|section| section.id)
        .filter(|id| !id.is_empty()))
}

/// Removes the first of `items` that `matches`, and says whether one did
fn take<T>(items: &mut Vec<T>, matches: impl Fn(&T) -> bool) -> bool {
    match items.iter().position(matches) {
        Some(index) => {
            items.swap_remove(index);

            true
        }
        None => false,
    }
}

fn shown(name: &str) -> String {
    format!("\"{}\"", one_line(name, MAX_NAME_CHARS))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn item() -> Value {
        json!({
            "id": "doc1",
            "title": "Signing Cert",
            "category": "API_CREDENTIAL",
            "tags": ["build"],
            "sections": [{ "id": "certs", "label": "Certs" }, { "id": "add more" }],
            "fields": [
                { "id": "token", "label": "token", "type": "CONCEALED", "value": "old" },
                { "id": "note", "label": "note", "type": "STRING", "value": "kept-value" },
                { "id": "empty", "label": "empty", "type": "STRING" },
            ],
            "files": [
                { "id": "f1", "name": "cert.p12", "size": 5, "section": { "id": "certs" } },
                { "id": "f2", "name": "chain.pem", "size": 9, "section": { "id": "add more" } },
            ],
        })
    }

    /// [`item`] with its `token` field to be set and one named `added` to be added
    fn kept() -> Result<Kept, String> {
        let before = Contents::with_files(&item())?.ok_or("no files")?;
        let mut edited = item();
        edited["fields"][0]["value"] = json!("new");
        edited["fields"]
            .as_array_mut()
            .ok_or("fields")?
            .push(json!({ "id": "added", "label": "added", "type": "CONCEALED", "value": "x" }));

        Kept::new(&before, &edited, BTreeSet::from([0, 3]))
    }

    /// [`item`] as the edit [`kept`] describes leaves it
    fn edited() -> Result<Value, String> {
        let mut after = item();
        after["fields"].as_array_mut().ok_or("fields")?.insert(
            0,
            json!({ "id": "given-by-op", "label": "added", "type": "CONCEALED", "value": "x" }),
        );

        Ok(after)
    }

    #[test]
    fn an_edit_may_change_only_the_fields_it_sets_and_add_new_ones() -> Result<(), String> {
        let mut after = edited()?;
        after["fields"][1]["value"] = json!("new");
        after["fields"][2]["reference"] = json!("op://V/I/note");
        after["fields"][3]["value"] = json!("");
        assert_eq!(kept()?.missing_from(&after), None);

        // the field it adds has to be there
        assert_eq!(
            kept()?.missing_from(&item()),
            Some("the field \"added\"".to_owned())
        );

        Ok(())
    }

    #[test]
    fn a_field_an_edit_adds_must_be_in_the_section_it_names() -> Result<(), String> {
        let with = |section: Value, sections: Value| -> Result<Value, String> {
            let mut item = item();
            let field = json!({ "id": "pass", "label": "passphrase", "type": "CONCEALED",
                                "value": "x", "section": section });
            item["fields"].as_array_mut().ok_or("fields")?.push(field);
            if let Some(added) = sections.as_array() {
                let sections = item["sections"].as_array_mut().ok_or("sections")?;
                sections.extend(added.iter().cloned());
            }

            Ok(item)
        };
        let missing = |edited: &Value, after: &Value| -> Result<bool, String> {
            let before = Contents::with_files(&item())?.ok_or("no files")?;
            let kept = Kept::new(&before, edited, BTreeSet::from([3]))?;

            match kept.missing_from(after).as_deref() {
                None => Ok(false),
                Some("the field \"passphrase\"") => Ok(true),
                Some(other) => Err(other.to_owned()),
            }
        };
        let certs = json!({ "id": "certs" });
        let none = Value::Null;

        // in a section the item has, which keeps its id
        let old = with(certs.clone(), none.clone())?;
        assert!(!missing(&old, &old)?);
        assert!(missing(&old, &with(none.clone(), none.clone())?)?);
        assert!(missing(
            &old,
            &with(json!({ "id": "add more" }), none.clone())?
        )?);

        // in a new one, which may be given another id but not another name
        let oauth = |id: &str, label: &str| {
            with(json!({ "id": id }), json!([{ "id": id, "label": label }]))
        };
        let new = oauth("oauth", "OAuth")?;
        assert!(!missing(&new, &oauth("s7", "OAuth")?)?);
        assert!(missing(&new, &oauth("s7", "Other")?)?);
        assert!(missing(&new, &with(certs.clone(), none.clone())?)?);
        assert!(missing(&new, &with(none.clone(), none.clone())?)?);

        // in none
        let loose = with(none.clone(), none.clone())?;
        assert!(!missing(&loose, &loose)?);
        assert!(missing(&loose, &with(certs, none)?)?);

        Ok(())
    }

    #[test]
    fn a_field_nobody_asked_for_is_named_unless_it_is_empty() -> Result<(), String> {
        let with = |extra: Value| -> Result<Option<String>, String> {
            let mut after = edited()?;
            let fields = after["fields"].as_array_mut().ok_or("fields")?;
            fields.push(extra);

            Ok(kept()?.missing_from(&after))
        };
        let twin = json!({ "id": "t2", "label": "token", "type": "CONCEALED", "value": "old" });
        assert_eq!(
            with(twin)?,
            Some("the fields, by adding \"token\"".to_owned())
        );
        // built in, and shown by `op` with nothing in it
        let notes = json!({ "id": "notesPlain", "label": "notesPlain", "type": "STRING",
                            "purpose": "NOTES" });
        assert_eq!(with(notes)?, None);

        Ok(())
    }

    #[test]
    fn anything_else_an_edit_would_change_is_named_without_its_value() -> Result<(), String> {
        let changed = |pointer: &str, value: Value| -> Result<Option<String>, String> {
            let mut after = edited()?;
            *after.pointer_mut(pointer).ok_or(pointer)? = value;

            Ok(kept()?.missing_from(&after))
        };
        let file = Some("the attached file \"cert.p12\"".to_owned());
        for (pointer, value) in [
            ("/files/0/id", json!("f9")),
            ("/files/0/name", json!("renamed.p12")),
            ("/files/0/size", json!(6)),
            ("/files/0/section/id", json!("add more")),
            ("/files", json!([])),
            ("/files", Value::Null),
        ] {
            assert_eq!(changed(pointer, value)?, file, "{pointer}");
        }
        let note = Some("the field \"note\"".to_owned());
        assert_eq!(changed("/fields/2/value", json!("other"))?, note);
        assert_eq!(changed("/fields/2/type", json!("CONCEALED"))?, note);
        assert_eq!(
            changed("/fields/1/label", json!("renamed"))?,
            Some("the field \"token\"".to_owned())
        );
        assert_eq!(
            changed("/sections/0/label", json!("Keys"))?,
            Some("the section \"Certs\"".to_owned())
        );
        assert_eq!(
            changed("/tags", json!([]))?,
            Some("the title, category, tags, websites or favorite mark".to_owned())
        );

        let mut after = edited()?;
        after["files"]
            .as_array_mut()
            .ok_or("files")?
            .push(json!({ "id": "f3", "name": "extra", "size": 1 }));
        assert_eq!(
            kept()?.missing_from(&after),
            Some("the attached files, by adding \"extra\"".to_owned())
        );

        Ok(())
    }

    #[test]
    fn a_reference_to_an_attached_file_is_told_from_one_to_a_field() -> Result<(), String> {
        let contents = Contents::with_files(&item())?.ok_or("no files")?;
        let named = |reference: &str| -> Result<Option<&str>, String> {
            Ok(contents.file_named(&WriteTarget::parse(reference)?))
        };
        assert_eq!(named("op://V/I/CERT.p12")?, Some("cert.p12"));
        assert_eq!(named("op://V/I/f1")?, Some("cert.p12"));
        assert_eq!(named("op://V/I/certs/cert.p12")?, Some("cert.p12"));
        assert_eq!(named("op://V/I/add more/chain.pem")?, Some("chain.pem"));
        assert_eq!(named("op://V/I/other/cert.p12")?, None);
        assert_eq!(named("op://V/I/token")?, None);

        Ok(())
    }

    #[test]
    fn files_that_cannot_be_read_are_an_error_and_not_an_item_without_files() {
        let files = |item: Value| Contents::with_files(&item).map(|found| found.is_some());
        assert_eq!(files(json!({ "fields": [], "files": [] })), Ok(false));
        assert_eq!(files(json!({ "category": "API_CREDENTIAL" })), Ok(false));
        assert!(files(json!({ "files": [{ "name": "no id" }] })).is_err());
        assert!(files(json!({ "files": { "f1": {} } })).is_err());
        assert!(files(json!({ "category": "DOCUMENT" })).is_err());
        assert!(files(json!({ "category": "DOCUMENT", "fields": [{}] })).is_err());
        assert_eq!(files(json!({ "fields": [{}] })), Ok(false));
        assert_eq!(
            files(json!({ "category": "DOCUMENT", "files": [{ "id": "f1", "name": "a" }] })),
            Ok(true)
        );
    }
}
