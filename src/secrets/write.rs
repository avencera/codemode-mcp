//! Values a program hands back to 1Password, such as a rotated OAuth token
//! (`codemode-mcp op write`), written with this Mac's `op`
//!
//! The batch is parsed once at the edge into [`Writes`]: plain-named
//! `op://vault/item/[section/]field` targets, each with its text. On the Mac
//! that runs `op`, every item is resolved and checked before anything is
//! written, so an item that cannot be written safely (a title several items
//! share, a passkey) leaves the whole batch unwritten. An item with attached
//! files goes through `op`'s own dry run first and is read back afterwards
//! (see [`kept`]), so an edit that would lose one is not made.
//! Each existing item is fetched as JSON, its fields set and the JSON piped
//! back to `op item edit` on stdin; a missing item is created as
//! `op item create` does for `companion create`. Values never reach `op`'s
//! arguments, its environment, a file or a log, and neither does the rest of
//! the item

mod kept;

use std::{
    collections::{BTreeSet, HashMap, hash_map::Entry},
    sync::Arc,
    time::Duration,
};

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use self::kept::{Contents, Kept};
use super::{CreateError, MAX_ITEM_VALUE_JSON_BYTES, OnePassword, is_item_name, is_reference};
use crate::companion::{
    MAX_BODY_BYTES,
    wire::{
        DEFAULT_CATEGORY, MAX_REASON_CHARS, MAX_WRITE_ITEMS, WriteOutcome, WriteValue,
        WrittenReference,
    },
};

/// Id and label of the notes every item has built in
const NOTES_FIELD: &str = "notesPlain";

/// Room left in a companion request for the reason and the JSON around the
/// values
const REQUEST_OVERHEAD_BYTES: usize = 4 * MAX_REASON_CHARS + 512;

/// Where one value goes: `op://vault/item/field` or
/// `op://vault/item/section/field`, every part a plain name as
/// [`is_item_name`] allows, so the reference reads back exactly what was
/// written, `op` takes no part as an option and `?` cannot turn it into an
/// attribute query
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTarget {
    reference: String,
    vault: String,
    item: String,
    section: Option<String>,
    field: String,
}

impl WriteTarget {
    /// The target `reference` names, trimmed
    pub fn parse(reference: &str) -> Result<Self, String> {
        let reference = reference.trim();
        let shown = crate::prompt::one_line(reference, 80);
        if !is_reference(reference) {
            return Err(format!(
                "{shown} is not an op://vault/item/[section/]field reference"
            ));
        }
        let parts: Vec<&str> = reference
            .strip_prefix("op://")
            .unwrap_or_default()
            .split('/')
            .collect();
        if !parts.iter().all(|part| is_item_name(part)) {
            return Err(format!(
                "{shown}: every part of a reference to write must be ASCII letters, digits, \
                 spaces, `-`, `_` or `.`, with no leading `-` and no leading or trailing space"
            ));
        }
        // a vault named by its id and by its name would be two vaults to the
        // allowlist and to the batch's checks
        if super::looks_like_id(parts[0]) {
            return Err(format!(
                "{shown}: name the vault by its name, not its id, so `write_vaults` and the \
                 batch's checks see one vault one way"
            ));
        }
        let (vault, item, section, field) = match parts.as_slice() {
            [vault, item, field] => (vault, item, None, field),
            [vault, item, section, field] => (vault, item, Some(section.to_string()), field),
            _ => {
                return Err(format!(
                    "{shown} is not an op://vault/item/[section/]field reference"
                ));
            }
        };

        Ok(Self {
            reference: reference.to_owned(),
            vault: (*vault).to_owned(),
            item: (*item).to_owned(),
            section,
            field: (*field).to_owned(),
        })
    }

    /// The reference as given, trimmed
    pub fn reference(&self) -> &str {
        &self.reference
    }

    /// The vault it is in
    pub fn vault(&self) -> &str {
        &self.vault
    }

    /// Whether `other` may name the same field, as 1Password matches names
    /// without regard to case
    ///
    /// The section is not compared: `Item/token` finds a `token` in any
    /// section, so it and `Item/OAuth/token` can be one field, and when they
    /// are two, the first no longer reads back one value
    fn same_field(&self, other: &Self) -> bool {
        let same = |left: &str, right: &str| left.eq_ignore_ascii_case(right);

        same(&self.vault, &other.vault)
            && same(&self.item, &other.item)
            && same(&self.field, &other.field)
    }
}

/// One value to store at its target
#[derive(Clone)]
struct FieldWrite {
    target: WriteTarget,
    value: Zeroizing<String>,
}

/// A program's write: 1 to [`MAX_WRITE_ITEMS`] distinct targets, each with
/// non-empty text no longer than a created item's value may be, together
/// small enough for one companion request
#[derive(Clone)]
pub struct Writes(Vec<FieldWrite>);

impl std::fmt::Debug for Writes {
    // the values stay out of logs
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("Writes")
            .field(&self.references())
            .finish()
    }
}

impl Writes {
    /// The checked batch `values` asks for
    pub fn parse(values: &[WriteValue]) -> Result<Self, String> {
        if values.is_empty() || values.len() > MAX_WRITE_ITEMS {
            return Err(format!("a write sets 1 to {MAX_WRITE_ITEMS} references"));
        }
        let mut writes: Vec<FieldWrite> = Vec::with_capacity(values.len());
        for value in values {
            let target = WriteTarget::parse(&value.reference)?;
            if value.value.is_empty() {
                return Err(format!("the value for {} is empty", target.reference));
            }
            if serde_json::to_string(&value.value).map_or(usize::MAX, |escaped| escaped.len())
                > MAX_ITEM_VALUE_JSON_BYTES
            {
                return Err(format!(
                    "the value for {} is too long; it must stay under {} KiB",
                    target.reference,
                    MAX_ITEM_VALUE_JSON_BYTES / 1024
                ));
            }
            if writes
                .iter()
                .any(|earlier| earlier.target.same_field(&target))
            {
                return Err(format!(
                    "{} names a field the batch already names; give each field name of an item \
                     one value, in one section",
                    target.reference
                ));
            }
            writes.push(FieldWrite {
                target,
                value: Zeroizing::new(value.value.clone()),
            });
        }
        let writes = Self(writes);
        let size = serde_json::to_vec(&writes.to_wire()).map_or(usize::MAX, |bytes| bytes.len());
        if size + REQUEST_OVERHEAD_BYTES > MAX_BODY_BYTES {
            return Err(format!(
                "the values are too large to write together; keep them under {} KiB in all",
                (MAX_BODY_BYTES - REQUEST_OVERHEAD_BYTES) / 1024
            ));
        }

        Ok(writes)
    }

    /// The references, in the order given
    pub fn references(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|write| write.target.reference.clone())
            .collect()
    }

    /// Every vault written to
    pub fn vaults(&self) -> BTreeSet<&str> {
        self.0
            .iter()
            .map(|write| write.target.vault.as_str())
            .collect()
    }

    /// The batch as a companion or a hub is sent it
    pub fn to_wire(&self) -> Vec<WriteValue> {
        self.0
            .iter()
            .map(|write| WriteValue {
                reference: write.target.reference.clone(),
                value: write.value.as_str().to_owned(),
            })
            .collect()
    }

    /// One [`FieldEdit`] per write, grouped by the item they name
    fn edits(&self) -> Vec<Vec<FieldEdit<'_>>> {
        self.by_item()
            .into_iter()
            .map(|group| {
                group
                    .into_iter()
                    .map(|write| FieldEdit {
                        target: &write.target,
                        change: Change::Set(&write.value),
                    })
                    .collect()
            })
            .collect()
    }

    /// The values, for redacting `op`'s error output
    fn values(&self) -> Vec<&str> {
        self.0.iter().map(|write| write.value.as_str()).collect()
    }

    /// The writes grouped by the item they name, without regard to case as
    /// 1Password matches titles, in the order each item is first named
    fn by_item(&self) -> Vec<Vec<&FieldWrite>> {
        let mut groups: Vec<Vec<&FieldWrite>> = Vec::new();
        for write in &self.0 {
            let same_item = |group: &&mut Vec<&FieldWrite>| {
                group.first().is_some_and(|first| {
                    first.target.vault.eq_ignore_ascii_case(&write.target.vault)
                        && first.target.item.eq_ignore_ascii_case(&write.target.item)
                })
            };
            match groups.iter_mut().find(same_item) {
                Some(group) => group.push(write),
                None => groups.push(vec![write]),
            }
        }

        groups
    }
}

/// Text a program adds to the end of what a text field, such as an item's
/// notes, already holds
#[derive(Clone)]
pub struct Append {
    target: WriteTarget,
    text: Zeroizing<String>,
}

impl std::fmt::Debug for Append {
    // the text stays out of logs
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("Append")
            .field(&self.target.reference)
            .finish()
    }
}

impl Append {
    /// The checked request to append `text` to the field `reference` names
    pub fn parse(reference: &str, text: &str) -> Result<Self, String> {
        let target = WriteTarget::parse(reference)?;
        if text.trim().is_empty() {
            return Err("the text to append is empty".to_owned());
        }
        if serde_json::to_string(text).map_or(usize::MAX, |escaped| escaped.len())
            > MAX_ITEM_VALUE_JSON_BYTES
        {
            return Err(format!(
                "the text to append is too long; it must stay under {} KiB",
                MAX_ITEM_VALUE_JSON_BYTES / 1024
            ));
        }

        Ok(Self {
            target,
            text: Zeroizing::new(text.to_owned()),
        })
    }

    /// The field it appends to
    pub fn target(&self) -> &WriteTarget {
        &self.target
    }
}

/// What an edit does to one field
#[derive(Clone, Copy)]
enum Change<'a> {
    /// Replaces its value, adding the field, and its item, when missing
    Set(&'a str),
    /// Adds a line, or several, below its text
    Append(&'a str),
}

/// One change to one field
#[derive(Clone, Copy)]
struct FieldEdit<'a> {
    target: &'a WriteTarget,
    change: Change<'a>,
}

/// Why a write did not finish; no message holds a value
#[derive(Debug, Clone, thiserror::Error)]
pub enum WriteError {
    /// Nothing was written, or, as the message says, only some items were
    #[error("{0}")]
    Failed(String),
    /// `op` had the values but did not confirm it wrote them
    #[error("{0}")]
    Unconfirmed(String),
}

/// What one item needs, worked out before anything is written
enum Planned {
    /// Pipe the edited item to `op item edit`
    Edit {
        vault: String,
        id: String,
        item: Value,
        secrets: Vec<String>,
        written: Vec<WrittenReference>,
        /// What an item with attached files must still hold afterwards;
        /// `None` when it has none
        kept: Option<Box<Kept>>,
    },
    /// Pipe a new item to `op item create`
    Create {
        vault: String,
        item: Value,
        written: Vec<WrittenReference>,
    },
}

/// What `op item list` says is in one vault
struct VaultItems {
    items: Vec<Value>,
    /// Ids of the archived ones
    archived: BTreeSet<String>,
}

impl VaultItems {
    /// Ids of the items titled `name` without regard to case, or whose id it
    /// is
    fn find(&self, name: &str) -> Vec<&str> {
        self.items
            .iter()
            .filter(|item| {
                item["id"].as_str() == Some(name)
                    || item["title"]
                        .as_str()
                        .is_some_and(|found| found.trim().eq_ignore_ascii_case(name))
            })
            .filter_map(|item| item["id"].as_str())
            .collect()
    }
}

impl OnePassword {
    /// Writes `writes` with this Mac's `op`, with no cache and no
    /// companions; one entry per reference in the order given
    ///
    /// Every item is resolved and checked first, so a refusal writes
    /// nothing. Setting the same values again only adds an item history
    /// entry, so a write two Macs both run ends the same
    pub async fn write_local(&self, writes: &Writes) -> Result<Vec<WrittenReference>, WriteError> {
        let mut written = self.edit_local(writes.edits(), &writes.values()).await?;
        // the answer follows the order the program gave
        let order = writes.references();
        written.sort_by_key(|done| {
            order
                .iter()
                .position(|reference| *reference == done.reference)
        });

        Ok(written)
    }

    /// Makes `edits`, one group per item, once every item is resolved and
    /// checked; `values` are kept out of errors
    async fn edit_local(
        &self,
        edits: Vec<Vec<FieldEdit<'_>>>,
        values: &[&str],
    ) -> Result<Vec<WrittenReference>, WriteError> {
        let mut listed: HashMap<String, VaultItems> = HashMap::new();
        // two spellings of one item, such as its title and its id, would
        // each edit a copy fetched before the other's edit and undo it
        let mut resolved: BTreeSet<String> = BTreeSet::new();
        let mut plans = Vec::new();
        for group in edits {
            let Some(first) = group.first() else {
                continue;
            };
            let (vault, title) = (&first.target.vault, &first.target.item);
            let vault_key = vault.to_ascii_lowercase();
            let items = match listed.entry(vault_key.clone()) {
                Entry::Occupied(items) => items.into_mut(),
                Entry::Vacant(place) => place.insert(self.list_vault(vault, values).await?),
            };
            let plan = match items.find(title).as_slice() {
                // an id is never taken as a new item's title
                [] if super::looks_like_id(title) => {
                    return Err(WriteError::Failed(format!(
                        "no item in {vault} has the id {title}, and an id is not taken as a new \
                         item's title; nothing was written"
                    )));
                }
                [] if group
                    .iter()
                    .any(|edit| matches!(edit.change, Change::Append(_))) =>
                {
                    return Err(WriteError::Failed(format!(
                        "no item in {vault} is titled \"{title}\"; nothing was written"
                    )));
                }
                [] => {
                    if !resolved.insert(format!("{vault_key}/title:{}", title.to_ascii_lowercase()))
                    {
                        return Err(named_twice(vault, title));
                    }
                    plan_create(vault, title, &group)?
                }
                [id] if items.archived.contains(*id) => {
                    return Err(WriteError::Failed(format!(
                        "\"{title}\" in {vault} is archived; restore it in 1Password to write to \
                         it. Nothing was written"
                    )));
                }
                [id] => {
                    // ids are unique, so a vault named by its id and by its
                    // name still finds the one item
                    if !resolved.insert(format!("id:{id}")) {
                        return Err(named_twice(vault, title));
                    }
                    let id = (*id).to_owned();
                    self.plan_edit(vault, title, id, &group, values).await?
                }
                several => {
                    return Err(WriteError::Failed(format!(
                        "{} items in {vault} are titled \"{title}\"; nothing was written. Name \
                         the item by its id in the reference",
                        several.len()
                    )));
                }
            };
            plans.push(plan);
        }

        let mut written: Vec<WrittenReference> = Vec::new();
        for plan in plans {
            let done = match plan {
                Planned::Edit {
                    vault,
                    id,
                    item,
                    secrets,
                    written: planned,
                    kept,
                } => {
                    let body = Zeroizing::new(serde_json::to_vec(&item).map_err(|error| {
                        WriteError::Failed(format!("the item could not be encoded: {error}"))
                    })?);
                    let mut redact: Vec<&str> = values.to_vec();
                    redact.extend(secrets.iter().map(String::as_str));
                    let edited = self
                        .run(
                            "item edit",
                            &["item", "edit", &id, "--vault", &vault],
                            Some(&body),
                            &redact,
                        )
                        .await;
                    if let (Ok(_), Some(kept)) = (&edited, &kept)
                        && let Err(problem) = self.check_kept(&vault, &id, kept, &redact).await
                    {
                        let mut done = written_refs(&written);
                        done.extend(written_refs(&planned));

                        return Err(WriteError::Unconfirmed(format!(
                            "{}{problem}; check the item and its item history in 1Password. \
                             Nothing after it was written",
                            written_before(&done)
                        )));
                    }

                    edited.map(|_| planned)
                }
                Planned::Create {
                    vault,
                    item,
                    written: planned,
                } => {
                    let body = Zeroizing::new(serde_json::to_vec(&item).map_err(|error| {
                        WriteError::Failed(format!("the item could not be encoded: {error}"))
                    })?);
                    let created = self
                        .run(
                            "item create",
                            &["item", "create", "--vault", &vault, "--format", "json", "-"],
                            Some(&body),
                            values,
                        )
                        .await;
                    match created {
                        Ok(answer) => {
                            let answer = Zeroizing::new(answer);
                            let confirmed = serde_json::from_slice::<Value>(&answer)
                                .ok()
                                .is_some_and(|answer| answer["id"].is_string());
                            if !confirmed {
                                return Err(unconfirmed(
                                    &written_before(&written_refs(&written)),
                                    "`op item create` succeeded but its answer had no item id",
                                ));
                            }

                            Ok(planned)
                        }
                        Err(error) => Err(error),
                    }
                }
            };
            match done {
                Ok(done) => written.extend(done),
                // once `op` has the item, running out of time or losing its
                // answer says nothing about whether it went on to write it
                Err(error @ (CreateError::TimedOut { .. } | CreateError::Lost { .. })) => {
                    return Err(unconfirmed(
                        &written_before(&written_refs(&written)),
                        &error.to_string(),
                    ));
                }
                Err(error) => {
                    let before = written_refs(&written);
                    if before.is_empty() {
                        return Err(WriteError::Failed(format!("nothing was written: {error}")));
                    }

                    // a partial write is not a refusal: it outranks another
                    // Mac's Deny, so the program is told to check the items
                    return Err(WriteError::Unconfirmed(format!(
                        "{} {} written, then {error}; the rest was not",
                        before.join(", "),
                        if before.len() == 1 { "was" } else { "were" }
                    )));
                }
            }
        }

        Ok(written)
    }

    /// Every item of `vault`, archived ones too: a title an archived item
    /// shares is then refused as ambiguous and an archived item's id is
    /// known; which are archived is told by the list without them
    async fn list_vault(&self, vault: &str, redact: &[&str]) -> Result<VaultItems, WriteError> {
        let mut lists = Vec::with_capacity(2);
        for archive in [true, false] {
            let mut args = vec!["item", "list", "--vault", vault];
            if archive {
                args.push("--include-archive");
            }
            args.extend(["--format", "json"]);
            let list = self
                .run("item list", &args, None, redact)
                .await
                .map_err(|error| WriteError::Failed(error.to_string()))?;
            let items: Vec<Value> = serde_json::from_slice(&list).map_err(|_| {
                WriteError::Failed("`op item list` did not answer a JSON list".to_owned())
            })?;
            lists.push(items);
        }
        let active: BTreeSet<&str> = lists[1]
            .iter()
            .filter_map(|item| item["id"].as_str())
            .collect();
        let archived = lists[0]
            .iter()
            .filter_map(|item| item["id"].as_str())
            .filter(|id| !active.contains(*id))
            .map(str::to_owned)
            .collect();

        Ok(VaultItems {
            items: lists.swap_remove(0),
            archived,
        })
    }

    /// [`Self::write_local`] in a task of its own that runs to the end, or
    /// to `deadline`, even when the caller stops waiting: once the owner has
    /// approved, killing `op` mid-edit would leave the program told nothing
    /// was written when it may have been. Writes on this Mac take turns
    pub(crate) async fn write_detached(
        &self,
        writes: &Writes,
        deadline: Duration,
    ) -> Result<Vec<WrittenReference>, WriteError> {
        let batch = writes.clone();

        self.detached(
            writes.references(),
            deadline,
            move |onepassword: OnePassword| async move { onepassword.write_local(&batch).await },
        )
        .await
    }

    /// Appends with this Mac's `op`, in a task of its own as
    /// [`Self::write_detached`]
    ///
    /// The text goes on a line of its own below what the field holds. A field
    /// that ends with it already is refused, so trying again after an answer
    /// was lost adds it twice only when something else was added in between
    pub(crate) async fn append_detached(
        &self,
        append: &Append,
        deadline: Duration,
    ) -> Result<Vec<WrittenReference>, WriteError> {
        let references = vec![append.target.reference.clone()];
        let append = append.clone();

        self.detached(
            references,
            deadline,
            move |onepassword: OnePassword| async move {
                let edit = FieldEdit {
                    target: &append.target,
                    change: Change::Append(&append.text),
                };
                onepassword
                    .edit_local(vec![vec![edit]], &[&append.text])
                    .await
            },
        )
        .await
    }

    /// Runs `edit` to the end or to `deadline`, one at a time on this Mac, then
    /// forgets what was held for `references`
    async fn detached<Edit, Editing>(
        &self,
        references: Vec<String>,
        deadline: Duration,
        edit: Edit,
    ) -> Result<Vec<WrittenReference>, WriteError>
    where
        Edit: FnOnce(OnePassword) -> Editing + Send + 'static,
        Editing: Future<Output = Result<Vec<WrittenReference>, WriteError>> + Send,
    {
        let onepassword = self.clone();
        let task = tokio::spawn(async move {
            let _turn = Arc::clone(&onepassword.writing).lock_owned().await;
            let written = tokio::time::timeout(deadline, edit(onepassword.clone())).await;
            // the caller may have stopped waiting and forgotten already, so a
            // read in between may have cached the old value again
            onepassword.forget_written(&references).await;

            written
        });

        match task.await {
            Ok(Ok(written)) => written,
            Ok(Err(_)) => Err(unconfirmed("", "the write did not finish in time")),
            Err(_) => Err(unconfirmed("", "the write stopped unexpectedly")),
        }
    }

    /// Fetches the one item titled or identified `title` and sets the
    /// group's fields on it, refusing an item the edit could damage
    async fn plan_edit(
        &self,
        vault: &str,
        title: &str,
        id: String,
        group: &[FieldEdit<'_>],
        values: &[&str],
    ) -> Result<Planned, WriteError> {
        let got = self
            .run(
                "item get",
                &["item", "get", &id, "--vault", vault, "--format", "json"],
                None,
                values,
            )
            .await
            .map_err(|error| WriteError::Failed(format!("nothing was written: {error}")))?;
        let got = Zeroizing::new(got);
        let mut item: Value = serde_json::from_slice(&got).map_err(|_| {
            WriteError::Failed("`op item get` did not answer a JSON item".to_owned())
        })?;
        if let Some(reason) = unsafe_to_edit(&item) {
            return Err(WriteError::Failed(format!(
                "\"{title}\" in {vault} {reason}; nothing was written"
            )));
        }
        let before = Contents::with_files(&item).map_err(|reason| {
            WriteError::Failed(format!(
                "\"{title}\" in {vault} {reason}; nothing was written"
            ))
        })?;
        for write in group {
            // set as a field, it would share its reference with the file
            if let Some(name) = before
                .as_ref()
                .and_then(|before| before.file_named(write.target))
            {
                return Err(WriteError::Failed(format!(
                    "{} names the attached file \"{}\", and a write sets text fields only: `op` \
                     cannot replace or rename an attached file in place, so do that in the \
                     1Password app. Nothing was written",
                    write.target.reference,
                    crate::prompt::one_line(name, 80)
                )));
            }
        }
        // the other fields' values, so `op`'s error output never shows them
        let secrets = field_values(&item);

        let mut written = Vec::with_capacity(group.len());
        let mut fields_set = BTreeSet::new();
        let mut any_value = BTreeSet::new();
        for write in group {
            let (outcome, index) = set_field(&mut item, write).map_err(|reason| {
                WriteError::Failed(format!(
                    "{}: {reason}; nothing was written",
                    write.target.reference
                ))
            })?;
            // `Item/token` and `Item/OAuth/token` can find the same field
            if !fields_set.insert(index) {
                return Err(WriteError::Failed(format!(
                    "{} names a field another reference in the batch also sets; nothing was \
                     written",
                    write.target.reference
                )));
            }
            // an append's field must end with exactly the old text and the new
            if let Change::Set(_) = write.change {
                any_value.insert(index);
            }
            written.push(WrittenReference {
                reference: write.target.reference.clone(),
                outcome,
            });
        }

        let kept = before
            .map(|before| Kept::new(&before, &item, any_value).map(Box::new))
            .transpose()
            .map_err(|reason| {
                WriteError::Failed(format!(
                    "\"{title}\" in {vault}: {reason}; nothing was written"
                ))
            })?;
        if let Some(kept) = &kept {
            let mut redact: Vec<&str> = values.to_vec();
            redact.extend(secrets.iter().map(String::as_str));
            self.rehearse(vault, &id, &item, kept, &redact)
                .await
                .map_err(|problem| {
                    WriteError::Failed(format!(
                        "\"{title}\" in {vault} has attached files, and {problem}; nothing was \
                         written"
                    ))
                })?;
        }

        Ok(Planned::Edit {
            vault: vault.to_owned(),
            id,
            item,
            secrets,
            written,
            kept,
        })
    }

    /// Has `op` work out the edit to `item` without making it, and says what
    /// the result would lose of `kept`, if anything
    ///
    /// The dry run is the edit up to the save, so it shows what this version
    /// of `op` does with attached files; one without `--dry-run` fails here
    async fn rehearse(
        &self,
        vault: &str,
        id: &str,
        item: &Value,
        kept: &Kept,
        redact: &[&str],
    ) -> Result<(), String> {
        let body = Zeroizing::new(
            serde_json::to_vec(item)
                .map_err(|error| format!("the item could not be encoded: {error}"))?,
        );
        let args = [
            "item",
            "edit",
            id,
            "--vault",
            vault,
            "--dry-run",
            "--reveal",
            "--format",
            "json",
        ];
        let preview = self
            .run("item edit --dry-run", &args, Some(&body), redact)
            .await
            .map_err(|error| format!("the edit could not be tried first: {error}"))?;
        let preview = Zeroizing::new(preview);
        let preview: Value = serde_json::from_slice(&preview)
            .map_err(|_| "`op item edit --dry-run` did not answer a JSON item".to_owned())?;

        match kept.missing_from(&preview) {
            Some(lost) => Err(format!(
                "this edit through `op` would lose or change {lost}"
            )),
            None => Ok(()),
        }
    }

    /// Reads the edited item back from 1Password, past `op`'s cache, and says
    /// what it no longer holds of `kept`, if anything
    async fn check_kept(
        &self,
        vault: &str,
        id: &str,
        kept: &Kept,
        redact: &[&str],
    ) -> Result<(), String> {
        let args = [
            "item",
            "get",
            id,
            "--vault",
            vault,
            "--cache=false",
            "--format",
            "json",
        ];
        let unread = "the item could not be read back to check its attached files";
        let got = self
            .run("item get", &args, None, redact)
            .await
            .map_err(|error| format!("{unread}: {error}"))?;
        let got = Zeroizing::new(got);
        let item: Value = serde_json::from_slice(&got).map_err(|_| unread.to_owned())?;

        match kept.missing_from(&item) {
            Some(lost) => Err(format!("the item no longer holds {lost} as it was")),
            None => Ok(()),
        }
    }
}

/// A new `API_CREDENTIAL` item titled `title` holding the group's fields
fn plan_create(vault: &str, title: &str, group: &[FieldEdit<'_>]) -> Result<Planned, WriteError> {
    let mut item = json!({
        "title": title,
        "category": DEFAULT_CATEGORY,
        "sections": [],
        "fields": [],
    });
    let mut written = Vec::with_capacity(group.len());
    for write in group {
        set_field(&mut item, write).map_err(|reason| {
            WriteError::Failed(format!(
                "{}: {reason}; nothing was written",
                write.target.reference
            ))
        })?;
        written.push(WrittenReference {
            reference: write.target.reference.clone(),
            outcome: WriteOutcome::Created,
        });
    }

    Ok(Planned::Create {
        vault: vault.to_owned(),
        item,
        written,
    })
}

/// Why an item cannot go through a JSON template edit, if it cannot: `op
/// item edit` overwrites a passkey from a template (`op item edit --help`,
/// op 2.42)
///
/// How `op item get` shows a passkey is not confirmed, so every Login and
/// Passkey item is refused, not only one whose JSON names a passkey
fn unsafe_to_edit(item: &Value) -> Option<&'static str> {
    if holds_passkey(item) {
        return Some("holds a passkey, which an edit through `op` would lose");
    }
    let category = item["category"].as_str().unwrap_or_default();
    if ["LOGIN", "PASSKEY"]
        .iter()
        .any(|refused| category.eq_ignore_ascii_case(refused))
    {
        return Some(
            "is a Login or Passkey item, which can hold a passkey an edit through `op` would lose",
        );
    }

    None
}

/// Whether anything in the item's JSON names a passkey: a key holding
/// `passkey`, or a field or category of that type, in any case
fn holds_passkey(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, inner)| {
            let named = key.to_ascii_lowercase().contains("passkey");
            let typed = matches!(key.as_str(), "type" | "category" | "purpose")
                && inner
                    .as_str()
                    .is_some_and(|text| text.to_ascii_lowercase().contains("passkey"));

            named || typed || holds_passkey(inner)
        }),
        Value::Array(items) => items.iter().any(holds_passkey),
        _ => false,
    }
}

/// Every non-empty field value of `item`
fn field_values(item: &Value) -> Vec<String> {
    item["fields"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|field| field["value"].as_str())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Makes `edit` on `item`, adding the field, and its section, when
/// missing; an existing field keeps its type and a new one is `CONCEALED`.
/// Returns what happened and the index of the field set
///
/// Names match a label without regard to case, or an id exactly. Without a
/// section, a field in any section matches, as `op read` finds it
fn set_field(item: &mut Value, edit: &FieldEdit<'_>) -> Result<(WriteOutcome, usize), String> {
    let target = edit.target;
    let Some(object) = item.as_object_mut() else {
        return Err("the item is not a JSON object".to_owned());
    };
    let named = |entry: &Value, name: &str| {
        entry["id"].as_str() == Some(name)
            || entry["label"]
                .as_str()
                .is_some_and(|label| label.eq_ignore_ascii_case(name))
    };

    let section_id = match &target.section {
        None => None,
        Some(section) => {
            let sections = array_at(object, "sections")?;
            let found: Vec<String> = sections
                .iter()
                .filter(|entry| named(entry, section))
                .filter_map(|entry| entry["id"].as_str().map(str::to_owned))
                .collect();
            match found.as_slice() {
                [id] => Some(id.clone()),
                [] => {
                    let taken: Vec<&str> = sections
                        .iter()
                        .filter_map(|entry| entry["id"].as_str())
                        .collect();
                    let id = new_id(section, &taken);
                    sections.push(json!({ "id": id, "label": section }));

                    Some(id)
                }
                _ => return Err(format!("several sections are named \"{section}\"")),
            }
        }
    };

    let fields = array_at(object, "fields")?;
    let matching: Vec<usize> = fields
        .iter()
        .enumerate()
        .filter(|(_, field)| named(field, &target.field))
        .filter(|(_, field)| match &section_id {
            Some(id) => field["section"]["id"].as_str() == Some(id.as_str()),
            None => true,
        })
        .map(|(index, _)| index)
        .collect();
    match matching.as_slice() {
        [index] => {
            let Some(field) = fields.get_mut(*index).and_then(Value::as_object_mut) else {
                return Err("a field is not a JSON object".to_owned());
            };
            let value = match edit.change {
                Change::Set(value) => value.to_owned(),
                Change::Append(text) => appended(field, text)?,
            };
            field.insert("value".to_owned(), Value::String(value));
            // worked out by 1Password from the old value
            field.remove("entropy");
            field.remove("password_details");

            Ok((WriteOutcome::Set, *index))
        }
        // `op` may leave the notes out of an item that has none; added under
        // any other id they would be a custom field beside them
        [] if section_id.is_none() && target.field.eq_ignore_ascii_case(NOTES_FIELD) => {
            let (Change::Set(value) | Change::Append(value)) = edit.change;
            fields.push(json!({
                "id": NOTES_FIELD,
                "type": "STRING",
                "purpose": "NOTES",
                "label": NOTES_FIELD,
                "value": value,
            }));

            Ok((WriteOutcome::Added, fields.len() - 1))
        }
        [] => {
            let Change::Set(value) = edit.change else {
                return Err("the item has no such field to append to".to_owned());
            };
            let taken: Vec<&str> = fields
                .iter()
                .filter_map(|field| field["id"].as_str())
                .collect();
            let mut field = Map::new();
            field.insert(
                "id".to_owned(),
                Value::String(new_id(&target.field, &taken)),
            );
            field.insert("label".to_owned(), Value::String(target.field.clone()));
            field.insert("type".to_owned(), Value::String("CONCEALED".to_owned()));
            field.insert("value".to_owned(), Value::String(value.to_owned()));
            if let Some(id) = section_id {
                field.insert("section".to_owned(), json!({ "id": id }));
            }
            fields.push(Value::Object(field));

            Ok((WriteOutcome::Added, fields.len() - 1))
        }
        _ => Err(format!(
            "several fields are named \"{}\"; name its section in the reference",
            target.field
        )),
    }
}

/// The text of `field` with `text` on a new line below it
fn appended(field: &Map<String, Value>, text: &str) -> Result<String, String> {
    let is_text = field
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind.eq_ignore_ascii_case("STRING"));
    if !is_text {
        return Err("only a text field, such as the notes, can be appended to".to_owned());
    }
    let old = field
        .get("value")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if old == text || old.ends_with(&format!("\n{text}")) {
        return Err("the field already ends with this text".to_owned());
    }
    let between = if old.is_empty() || old.ends_with('\n') {
        ""
    } else {
        "\n"
    };

    Ok(format!("{old}{between}{text}"))
}

/// The array at `key` of `object`, created when missing
fn array_at<'a>(
    object: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Vec<Value>, String> {
    object
        .entry(key)
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| format!("the item's {key} are not a JSON list"))
}

/// An id for a new field or section: its label, as `companion create` gives
/// a field, unless an id like it is taken, then a random one
fn new_id(label: &str, taken: &[&str]) -> String {
    if taken.iter().any(|id| id.eq_ignore_ascii_case(label)) {
        return hex::encode(rand::random::<[u8; 13]>());
    }

    label.to_owned()
}

/// A batch that names one item two ways, such as by its title and its id
fn named_twice(vault: &str, title: &str) -> WriteError {
    WriteError::Failed(format!(
        "\"{title}\" in {vault} is an item the batch already names another way; name each item \
         one way. Nothing was written"
    ))
}

fn written_refs(written: &[WrittenReference]) -> Vec<String> {
    written.iter().map(|done| done.reference.clone()).collect()
}

/// What an unconfirmed write says about the items written before it
fn written_before(before: &[String]) -> String {
    match before {
        [] => String::new(),
        [one] => format!("{one} was written; "),
        several => format!("{} were written; ", several.join(", ")),
    }
}

fn unconfirmed(before: &str, reason: &str) -> WriteError {
    WriteError::Unconfirmed(format!(
        "{before}{reason}; the rest may or may not have been written, so check the items in \
         1Password"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn writes(pairs: &[(&str, &str)]) -> Result<Writes, String> {
        Writes::parse(
            &pairs
                .iter()
                .map(|(reference, value)| WriteValue {
                    reference: (*reference).to_owned(),
                    value: (*value).to_owned(),
                })
                .collect::<Vec<_>>(),
        )
    }

    fn set(write: &FieldWrite) -> FieldEdit<'_> {
        FieldEdit {
            target: &write.target,
            change: Change::Set(&write.value),
        }
    }

    #[test]
    fn text_is_appended_on_its_own_line_to_text_fields_only() -> Result<(), String> {
        let append = |field: Value, reference: &str, text: &str| -> Result<Value, String> {
            let target = WriteTarget::parse(reference)?;
            let mut item = json!({ "fields": [field] });
            let edit = FieldEdit {
                target: &target,
                change: Change::Append(text),
            };
            let (_, index) = set_field(&mut item, &edit)?;

            Ok(item["fields"][index].clone())
        };
        let notes = |value: &str| {
            json!({ "id": "notesPlain", "type": "STRING", "purpose": "NOTES",
                    "label": "notesPlain", "value": value })
        };
        let reference = "op://V/I/notesPlain";
        for (old, text, new) in [
            (
                "line one\nline two",
                "line three",
                "line one\nline two\nline three",
            ),
            ("line one\n", "line two", "line one\nline two"),
            (
                "line one",
                "\nline two\nline three",
                "line one\n\nline two\nline three",
            ),
            ("", "first", "first"),
            // the end of a line is not the line
            ("not done", "done", "not done\ndone"),
        ] {
            assert_eq!(
                append(notes(old), reference, text),
                Ok(notes(new)),
                "{old:?}"
            );
        }
        for old in ["done", "before\ndone"] {
            assert_eq!(
                append(notes(old), reference, "done"),
                Err("the field already ends with this text".to_owned())
            );
        }

        // no notes shown at all: the built-in field, not a custom one
        let other = json!({ "id": "token", "label": "token", "type": "CONCEALED", "value": "x" });
        assert_eq!(
            append(other.clone(), reference, "first"),
            Ok(notes("first"))
        );
        assert!(append(other.clone(), "op://V/I/token", "more").is_err());
        assert!(append(other, "op://V/I/missing", "more").is_err());

        Ok(())
    }

    #[test]
    fn references_parse_into_plain_parts_or_are_refused() {
        let target = WriteTarget::parse(" op://Private/XPost API Key/oauth/refresh_token ");
        assert_eq!(
            target,
            Ok(WriteTarget {
                reference: "op://Private/XPost API Key/oauth/refresh_token".to_owned(),
                vault: "Private".to_owned(),
                item: "XPost API Key".to_owned(),
                section: Some("oauth".to_owned()),
                field: "refresh_token".to_owned(),
            })
        );
        for refused in [
            "op://Private/X",
            "op://Private/X/a/b/c",
            "op://Private/-X/field",
            "op://Private/X/field?attribute=otp",
            "op://Private/X$Y/field",
            "op://abcdefghijklmnopqrstuvwxyz/X/field",
            "Private/X/field",
        ] {
            assert!(WriteTarget::parse(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_batch_refuses_repeats_empty_values_and_too_many_references() {
        assert!(writes(&[("op://V/I/f", "a"), ("op://v/i/F", "b")]).is_err());
        assert!(writes(&[("op://V/I/f", "")]).is_err());
        let many: Vec<(String, &str)> = (0..=MAX_WRITE_ITEMS)
            .map(|index| (format!("op://V/I/f{index}"), "x"))
            .collect();
        let many: Vec<(&str, &str)> = many
            .iter()
            .map(|(reference, value)| (reference.as_str(), *value))
            .collect();
        assert!(writes(&many).is_err());
        let big = "a".repeat(MAX_ITEM_VALUE_JSON_BYTES - 100);
        assert!(writes(&[("op://V/I/one", &big), ("op://V/I/two", &big)]).is_err());
        // with and without a section, one name may be one field
        assert!(writes(&[("op://V/I/f", "a"), ("op://V/I/s/f", "b")]).is_err());
        assert!(writes(&[("op://V/I/s/f", "a"), ("op://V/I/f", "b")]).is_err());
        assert_eq!(
            writes(&[("op://V/I/f", "a"), ("op://V/J/f", "b")]).map(|ok| ok.references()),
            Ok(vec!["op://V/I/f".to_owned(), "op://V/J/f".to_owned()])
        );
    }

    #[test]
    fn fields_are_set_in_place_or_added_with_their_section() -> Result<(), String> {
        let batch = writes(&[
            ("op://V/I/password", "new-password"),
            ("op://V/I/OAuth/refresh_token", "new-refresh"),
            ("op://V/I/access_token", "new-access"),
        ])?;
        let mut item = json!({
            "id": "abc",
            "title": "I",
            "fields": [
                { "id": "password", "label": "password", "type": "CONCEALED",
                  "purpose": "PASSWORD", "value": "old", "entropy": 40.5 },
            ],
        });
        let outcomes: Vec<WriteOutcome> = batch
            .0
            .iter()
            .map(|write| set_field(&mut item, &set(write)).map(|(outcome, _)| outcome))
            .collect::<Result<_, _>>()?;
        assert_eq!(
            outcomes,
            [WriteOutcome::Set, WriteOutcome::Added, WriteOutcome::Added]
        );
        assert_eq!(
            item["fields"][0],
            json!({ "id": "password", "label": "password", "type": "CONCEALED",
                    "purpose": "PASSWORD", "value": "new-password" })
        );
        assert_eq!(
            item["sections"],
            json!([{ "id": "OAuth", "label": "OAuth" }])
        );
        assert_eq!(
            item["fields"][1],
            json!({ "id": "refresh_token", "label": "refresh_token", "type": "CONCEALED",
                    "value": "new-refresh", "section": { "id": "OAuth" } })
        );

        // running the same batch again changes nothing more
        let again = item.clone();
        for write in &batch.0 {
            assert_eq!(
                set_field(&mut item, &set(write)).map(|(outcome, _)| outcome),
                Ok(WriteOutcome::Set)
            );
        }
        assert_eq!(item, again);

        Ok(())
    }

    #[test]
    fn two_spellings_of_one_field_find_the_same_index() -> Result<(), String> {
        // a batch refuses this pair, so each comes from a batch of its own
        let batch: Vec<FieldWrite> = [("op://V/I/token", "a"), ("op://V/I/OAuth/token", "b")]
            .into_iter()
            .map(|pair| writes(&[pair]).map(|one| one.0[0].clone()))
            .collect::<Result<_, _>>()?;
        let mut item = json!({
            "sections": [{ "id": "oauth", "label": "OAuth" }],
            "fields": [
                { "id": "token", "label": "token", "type": "CONCEALED", "value": "old",
                  "section": { "id": "oauth" } },
            ],
        });
        let indexes: Vec<usize> = batch
            .iter()
            .map(|write| set_field(&mut item, &set(write)).map(|(_, index)| index))
            .collect::<Result<_, _>>()?;
        assert_eq!(indexes, [0, 0]);

        Ok(())
    }

    #[test]
    fn items_with_passkeys_are_refused_whether_or_not_they_have_files() {
        let refused = |item: Value| unsafe_to_edit(&item).map(|reason| reason.split(',').next());
        assert_eq!(
            refused(json!({ "fields": [{ "type": "PASSKEY" }] })),
            Some(Some("holds a passkey"))
        );
        assert_eq!(
            refused(json!({ "passkey": { "rpId": "x.com" } })),
            Some(Some("holds a passkey"))
        );
        // a Login is refused even when its JSON shows no passkey
        assert_eq!(
            refused(json!({ "category": "LOGIN", "fields": [] })),
            Some(Some("is a Login or Passkey item"))
        );
        let files = json!([{ "id": "f1", "name": "cert.p12", "size": 5 }]);
        assert_eq!(
            refused(json!({ "category": "LOGIN", "files": files })),
            Some(Some("is a Login or Passkey item"))
        );
        assert_eq!(
            unsafe_to_edit(&json!({ "category": "API_CREDENTIAL", "files": files })),
            None
        );
    }
}
