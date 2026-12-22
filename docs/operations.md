# Operating codemode-mcp

Commands below assume the binary is on `PATH` (`~/.local/bin/codemode-mcp` after install). `cmcp` is the same
binary under a shorter name. Times in logs are UTC.

## Install

1. Build and fetch the worker in the repository: `cargo build --release`, with the Monty worker at
   `.tools/bin/monty`.
2. Write the starter config, then edit it:

   ```sh
   codemode-mcp config init            # ~/.config/codemode-mcp/config.toml; refuses to overwrite
   codemode-mcp config init --print    # or look first
   ```

   It configures 1Password, the OpenAI docs, Calendar, Reminders, Superalert and Xcode. Approval notifications use the
   `[notify.ntfy]` section of `~/.config/homebased/config.toml` unless you add one here.
3. Preview, then install the LaunchAgent from the repository root:

   ```sh
   ./target/release/codemode-mcp service install --dry-run
   ./target/release/codemode-mcp service install
   ```

   This copies the binary to `~/.local/bin/codemode-mcp`, links `~/.local/bin/cmcp` to it, copies the worker to
   `~/.local/share/codemode-mcp/monty`, writes `~/Library/LaunchAgents/dev.praveen.codemode-mcp.plist` and loads
   it. Run it again after every rebuild; it replaces both files and reloads the service. If something else is
   already at `~/.local/bin/cmcp`, the install leaves it alone and logs a warning.

   Both binaries are signed with the InfraOps LLC Developer ID, the one homebased releases use, as
   `com.avencera.codemode-mcp` and `com.avencera.monty`. macOS and the 1Password app tie their approvals to an
   ad-hoc binary's hash, so without the certificate every rebuild would prompt again. The install refuses to
   run when the identity is not in the keychain. To set it up once, import the .p12:

   ```sh
   security import InfraOps.p12 -k ~/Library/Keychains/login.keychain-db -T /usr/bin/codesign
   ```

   The first signing may ask whether codesign can use the key; choose Always Allow. Check an installed binary
   with `codesign -dv ~/.local/bin/codemode-mcp`, which should show `TeamIdentifier=Q8UP8C53Y8` and `flags=0x10000(runtime)`.

4. Check it: `codemode-mcp service status` (plist, launchd state, `/healthz`).
5. Expose the approval pages to the phone: `tailscale serve --bg --https=8443 http://127.0.0.1:7681`.
   Set `public_origin` in the config to that address, such as `https://mac.tailnet-name.ts.net:8443`
   (`tailscale status --json | jq -r .Self.DNSName` prints the name). Unset, links point at
   `http://localhost:7681` and open only on the Mac. Its host is the passkeys' relying party id, so changing it
   later means enrolling them again.

## Releases

Bump `version` in `Cargo.toml`, then push a matching `v*` tag. `.github/workflows/release.yml` builds
`aarch64-apple-darwin` and installs the `monty-runtime` worker matching the `monty-pool` version in `Cargo.lock`.
It signs both with the same identity and identifiers as a local install and attaches
`codemode-mcp-<tag>-aarch64-apple-darwin.tar.gz` (holding `codemode-mcp` and `monty`), its `.sha256` and
`install.sh`. It
reads the `MACOS_SIGNING_P12_BASE64` and `MACOS_SIGNING_P12_PASSWORD` secrets and the `MACOS_SIGNING_IDENTITY`
variable, the same names homebased uses, and fails rather than ship unsigned. A parallel job builds
`x86_64-unknown-linux-gnu` on Ubuntu 24.04 (so it needs glibc 2.39 or newer) and attaches
`codemode-mcp-<tag>-x86_64-unknown-linux-gnu.tar.gz` and its `.sha256`, unsigned, for Linux spokes. The release is
published only once both archives are attached.

## Update

```sh
codemode-mcp update --dry-run   # which release would replace what
codemode-mcp update             # latest release; --tag v0.2.0 for another
```

This downloads the release archive and checks it against the published checksum. It also requires both
executables to be signed by team `Q8UP8C53Y8` as `com.avencera.codemode-mcp` and `com.avencera.monty`. Only then
does it replace `~/.local/bin/codemode-mcp` and `~/.local/share/codemode-mcp/monty`, worker first, and restart the
service if its LaunchAgent is installed. The release signatures are kept as they are, so updating needs no
certificate in the keychain and the 1Password and EventKit grants carry over. Nothing happens when the
installed binary already reports the tag, or reports a newer version than the latest release, as a local build
can; `--force` reinstalls anyway. To roll back, pass the previous release with `--tag`. `cmd fleet update` runs
it on the Mac.

On x86_64 Linux, `update` installs the Linux archive and restarts the systemd unit. Linux has no codesign and the
Linux archive is unsigned, so there the published checksum is the only check.

The LaunchAgent plist is not rewritten. When a release changes it, run `codemode-mcp service install` once.

## Enroll a passkey

```sh
codemode-mcp passkey enroll --label iPhone
```

- First passkey: open the printed link on the phone (10 minutes, one use) and create the passkey. The phone
  gets a notification that a first passkey is being enrolled.
- Later passkeys: the command prints a confirmation code and two links. Approve the first one with an
  existing passkey after checking that the page shows the same code, then open the second one on the new
  device. A denied or expired approval kills the enrollment link.
- `codemode-mcp passkey list` shows passkeys. `codemode-mcp passkey remove <id>` prints an approval link; the
  passkey is removed only after an existing passkey approves it. The last passkey can't be removed: enroll a
  replacement first, then remove the old one. If you lose your only device, stop the service and delete the
  row from the `passkeys` table in `~/.local/state/codemode-mcp/codemode.sqlite`.
- Every enrollment or removal request notifies the phone. One you did not start means something on the Mac
  is running the CLI: deny it and look.

## Approve at the Mac

While you are at the Mac (screen unlocked, input in the last 5 minutes), a tool call waiting for approval shows
a Touch ID prompt there instead of buzzing the phone. It names the tool, what a touch grants, the client, and
the thread title and reason the agent passed to `execute`; those two are the agent's own words, shown in quotes.

- Touch the sensor to approve the call and every tool of that server whose grant is not `per_call` for 60
  minutes in the agent's session. Mark writes you want asked every time, such as calendar deletes,
  `per_call`, under the server's exact name for the tool, which `codemode-mcp tools` shows as `(tools.<name>)`
  after each function name. A tool with
  `grant = "per_call"`, such as a
  1Password write, is approved for that one call only, and the prompt says `once`. When a script starts
  several such calls together, such as a set of deletes under `asyncio.gather`, one prompt names them all
  (`calendar.delete_event ×5 once`) and one touch approves the set. The phone push and the page cover the
  same set, and the page lists every call's arguments.
- Press **Open Page** to open the approval page in the browser, for a single call, 15 minutes, or to deny. The
  page takes your passkey.
- Leave it, and after 60 seconds the phone is told too (60 seconds after **Open Page** if you opened the page).
  Locking the screen or walking away (no input for 5 minutes) sends it to the phone within a couple of seconds.

Passkey enrollment and removal requests never offer Touch ID: they show a Mac notification and notify the
phone at once. Normal Mac prompts ask for Touch ID or Apple Watch (without a password button); when Touch ID
is locked out or unavailable (such as a Mac without a Touch ID keyboard or a MacBook in clamshell mode) and
no Apple Watch is nearby, macOS falls back to your Mac password, which also clears Touch ID lockout. When
`notify.mac.touch_id = false` (or macOS authentication is unavailable), the prompt is replaced by a
notification that opens the page, which needs `terminal-notifier` (`brew install terminal-notifier`); allow
its notifications the first time macOS asks.
On the phone nothing changes: the page shows everything, and you choose and confirm with the passkey.

```toml
[notify.mac]
enabled = true              # false: phone only
idle_secs = 300             # no input for this long counts as away
escalate_after_secs = 60    # then the phone is told as well
touch_id = true             # false: a notification instead of the prompt
```

## Warm up 1Password

```sh
codemode-mcp op warm
```

Runs the configured warm calls on the daemon so the 1Password app's prompts appear on the Mac now. Accept them
there; agent calls then only need the phone approval. Results are never printed.

## Give 1Password values to a program on this Mac

`codemode-mcp op read`, `op inject` and `op run` work like the 1Password CLI commands of the same names. The
difference is who approves: `op` on the gateway Mac waits for its 1Password prompt there, but these commands ask
wherever you are.

- At the gateway Mac, its own Touch ID prompt names every value and the reason the program gave, and then this
  Mac's `op` reads them. A 1Password prompt may follow while `op` is signed out.
- On the phone, Companion shows the same list. Values it holds a sealed copy of open with one Face ID, and you
  fill in the others with AutoFill or Paste. An item it has no copy of, or a described item, can also take a
  file such as a `.p12`: tap Attach a file from 1Password, then in 1Password open the item, tap the file, tap
  Share and choose CMCP Companion, and come back. Phones keep no copy of a file, so a file read by reference
  always takes it this way on the phone.
- On a companion Mac, its own Touch ID prompt names every value, and its `op` reads them.

While you are at the gateway Mac it asks first, and the phone and companion Macs are asked 5 seconds later. While
you are away they are all asked at once. The first approval sends every value, and the other prompts are taken
down. A Deny takes only that device's prompt down, so you can turn the request down on one device and approve it
on another; it is denied once every device has said no or timed out. Every prompt names the file the values go to,
or the command whose environment gets them, always in full: `op run` refuses a command line longer than 200
characters or spanning lines (put a long script in a file), and a file path that starts or ends with a space is refused. Nothing is reused unless you ask: every command asks again, and the daemon keeps no value.
A phone keeps a copy of each value sealed to its Face ID, as for config reads.

When the next few commands need the same values, add `--keep 15m` to the first. Its prompt says the values will
be handed out again without asking for that long, at most 60 minutes, and later requests for only those
references going to the same file, or the same command's environment, are answered from memory until then.
A request going anywhere else asks again. `codemode-mcp service restart --fresh` or
`POST /admin/secrets/forget` drops them early, and a restart never carries them over.

Write a secrets file, the usual case:

```sh
cat > superalert.env.tpl <<'TEMPLATE'
PUSHOVER_USER_KEY={{ op://Personal/Pushover/user key }}
PUSHOVER_APP_TOKEN={{ op://Personal/Pushover/app token }}
TEMPLATE
codemode-mcp op inject -i superalert.env.tpl -o superalert.secrets.env --reason "freezerwatch alerts"
```

All the template's values are asked for in one approval. The file is written with mode 0600 (`--file-mode`
changes it). An existing file is replaced only with `--force`, which is checked before anyone is asked. Without
`-i` the template comes from standard input, and without `-o` the filled text goes to standard output.

For a high-severity secret that should never be in a file, keep only the references and run the command with
the values in its environment:

```sh
echo 'API_TOKEN=op://Personal/Deploy/token' > deploy.env
codemode-mcp op run --env-file deploy.env --reason "deploy" -- ./scripts/deploy lookout
```

A line's value can be a whole `op://` reference or text holding `{{ op://… }}` references, and variables already
set to an `op://` reference are read too. Any value of 3 or more characters that the command prints, and each line
of a multi-line value such as a PEM key, is replaced with `[redacted]` as the output arrives; `--no-masking` turns
that off. A program that wants to leak a value still can, for example by encoding it; masking catches accidents.
Interrupt, terminate and hang-up signals are passed to the command, and its exit code is passed back.

Read one value with `codemode-mcp op read "op://Personal/Pushover/app token"`. It prints the value, so whatever
reads the output sees it, such as an agent's context; `--out-file` writes it to a file instead. Several
references print a JSON object of each reference and its value, after one approval. A program that
does not know the item can describe it, as in `codemode-mcp op read --describe "Pushover app token" -o token.txt`.
The description goes to every device at once, the phone after the usual 5 seconds while you are at this Mac, and
the first you approve answers:

- On a Mac (this one while you are there, or a companion), it is searched for as `op find` would, and nothing is
  read: the matches are printed on standard error and the command exits with code 3, so the program picks the
  exact reference and runs again with it, which asks again naming that item. A search that matches nothing
  leaves the phone to answer.
- On the phone, you pick the item yourself, with AutoFill or by sharing a file from 1Password, and the value is
  written where the command said. A file of up to 44 KiB can be sent this way.

`write_env` takes the same as `describe = {"VAR": "Pushover app token"}`, for one variable at a time; when a Mac
searched it answers `found` with the matches and writes nothing.

A program that does not know the exact reference can look it up first:
`codemode-mcp op find apple signing --reason "sign the iOS build"` prints a JSON list of the matching items, each
with its fields' and attached files' references, labels and types, and never a value. Words are matched, ignoring
case, in item titles, vault names, tags and categories, and at most 10 items are listed, best first, with `more`
counting the rest. You approve the search with Touch ID on this Mac while you are there, or on a companion Mac;
the prompt quotes the words and the reason. Reading the reference picked afterwards asks again and names that
item. Scripts can do the same with the `secrets` server's `find_references(query, reason)`. A program that only
needs the value written is better off describing the item to `op read --describe` or `write_env`, which reaches
your phone too.

The phone cannot search 1Password, so a plain find is not sent to it, and a find that no Mac answers within 30
seconds fails with an error that points at the phone. A companion Mac is asked whether or not you are at it, so
this keeps a find from waiting the full 5 minutes while you are away. Give the find a destination and the phone is
asked as well: `codemode-mcp op find pushover token --out-file token.txt` (one query, no `--also`), or
`find_references` with `env_file` and `var`. A Mac that answers first prints the matches and writes nothing, as
before. On the phone you enter the value the words describe, or pick it with AutoFill, and it is written there;
`op find` then prints `{"written": PATH}` and `find_references` answers `written` with the path and variable and
no items. As with `op read`, text gets a trailing newline; pass `--no-newline` to keep a text file shared from
1Password byte for byte.

Finds with the same reason that arrive within 250 ms of each other, such as the
calls a script starts together under `asyncio.gather`, share one prompt that quotes every query, up to 8 of them;
each call still gets its own matches. One `op find` can do the same with `--also`:
`codemode-mcp op find apple signing --also pushover --reason "set up the release build"` asks once and prints a
JSON list with each query, its items and `more`. Once approved, the same query with the same reason is answered
again for 10 minutes without asking, so a program rerun after misreading the output does not prompt again; a
different query or reason asks, and `codemode-mcp service restart --fresh` forgets every kept answer.

A file attached to an item, such as a signing certificate's `.p12`, is binary. Write it with
`codemode-mcp op read "op://Personal/Signing/cert.p12" --out-file cert.p12`, which keeps its exact bytes and adds no
newline; it is not printed to a terminal. Templates, env files, `write_env`, `op run` and a JSON object of several
references take text only, so they name such a reference and refuse it after the approval. Phones are never sent a
sealed copy of a binary value, so on the phone you share the file from 1Password instead, whether the read names
its reference or describes the item.

Every request carries `--reason`, shown quoted as the program's claim. A request holds 1 to 20 values. Only the
user that runs the daemon can make one: the CLI proves it holds the owner token in the daemon's state directory.

### Writing values back

Some credentials change when they are used. X, for example, rotates the OAuth refresh token on every refresh, so a
program that refreshes with `op run` spends the stored token and must save the new one, or the next refresh fails.
`codemode-mcp op write` saves it without an agent or a file ever holding it: the program pipes the value to the
command, which asks you to approve and then writes it into the item.

Writing is off until you list the vaults it may change, on the gateway Mac and on each companion Mac that should
also be able to write:

```toml
[secrets]                    # the gateway Mac's own `op`
write_vaults = ["Private"]

[companion]                  # a companion Mac's own `op`; restart it with `codemode-mcp companion install`
write_vaults = ["Private"]
```

Each Mac refuses a vault it does not list before asking anything. Restart the daemon (`codemode-mcp service
restart`) after changing `[secrets]`. A spoke's own list is ignored: its writes go to the hub, whose lists apply.

From the program, hand over the value on stdin:

```python
import json
import subprocess

def save_tokens(access_token: str, refresh_token: str) -> None:
    # both fields in one approval; the values never appear in arguments
    subprocess.run(
        ["codemode-mcp", "op", "write", "--json", "--reason", "rotate X OAuth tokens"],
        input=json.dumps({
            "op://Private/XPost API Key/access_token": access_token,
            "op://Private/XPost API Key/refresh_token": refresh_token,
        }),
        text=True,
        check=True,
    )

def save_refresh_token(token: str) -> None:
    subprocess.run(
        ["codemode-mcp", "op", "write", "op://Private/XPost API Key/refresh_token",
         "--reason", "rotate X refresh token"],
        input=token,
        text=True,
        check=True,
    )
```

With one reference, stdin is its value, minus one trailing newline. With `--json`, stdin is a JSON object of
references to string values, up to 10 of them. `--reason` is required and every prompt quotes it. Values are text
of up to 32 KiB each once escaped for JSON (and about 60 KiB together); they are never taken from the arguments or
the environment. The command prints one line per reference, such as `set op://Private/XPost API Key/refresh_token`,
and never a value; errors name references only.

What a write does to each `op://vault/item/[section/]field`:

- A field the item has is overwritten and keeps its type (`set`). 1Password keeps the old value in the item's
  history, so an overwrite can be undone there.
- A field the item lacks is added as a concealed field, in the named section, which is created when missing
  (`added`).
- An item the vault lacks is created as an API credential holding the fields (`created`).
- Names match without regard to case, or an item's id exactly. Every part must be ASCII letters, digits, spaces,
  `-`, `_` or `.`, as for `companion create`, so the reference reads back exactly what was written. Without a
  section, a field in any section matches; when several do, name the section.
- An item title several items share, an item holding a passkey, and every Login and Passkey item are refused, with
  or without attached files, and nothing in the batch is written: every item is checked before any is changed.
  `op item edit` overwrites a passkey when it edits through a template, and how `op` shows a passkey in an item's
  JSON could not be confirmed, so Logins are refused whether or not one shows. Keep rotated tokens in an API
  Credential or another non-Login item.
- An item with attached files (a Document included) keeps them: only the fields you name change. 1Password does not
  document what such an edit does to files, so `op` first works it out in a dry run, and the batch is refused when
  the result would lose or change a file, another field, a section, the title, tags or websites, lacks a field you
  add, or has one nobody asked for. Once written, the item is read back and compared again; if something is wrong,
  the command says so as an unconfirmed write (exit 1), so check the item and its history in 1Password. Files are
  compared by id, name, size and section, not by downloading them. This needs an `op` with `item edit --dry-run`.
- An attached file cannot be written, replaced or renamed: a reference that names one, such as
  `op://Private/Signing Cert/cert.p12`, is refused. `op` (2.43) ignores a new name for a file, and every way it has
  to change one uploads it again under a new id. Do that in the 1Password app.
- A batch that names one item two ways, such as by its title and by its id, or one field name of an item twice,
  even in different sections such as `Item/token` and `Item/OAuth/token`, is refused. Name a vault by its name, not
  its id.
- An archived item is not written, and a title an archived item shares with another is ambiguous; restore or
  rename it in 1Password first. So is an item id the vault does not list, such as an archived
  item's: it is not taken as the title of a new item.
- After a write, the gateway forgets every value it held from a written item, and every field of the same name in
  that vault, however the item or field was named, so a copy read through an id or another spelling is not handed
  out again. The next read of those asks again.

Who approves: the gateway Mac while you are at it and its `write_vaults` list every vault in the batch, with its
own Touch ID prompt, and every companion Mac 5 seconds later (at once while you are away), as for reads. The
prompt names every reference and the reason, and says the values overwrite what is there; its other button says
Deny. `--companion NAME` asks only that companion. Phones are never asked, since 1Password on iOS cannot write.
While you are away from the gateway Mac and no companion is paired, the write fails at once without asking anyone.
Every write asks; there is no `--keep`.

Once a Mac's Touch ID approves, its write runs to the end even if another Mac answered first, so two Macs can both
write the batch. Setting the same values again only adds a history entry. That also makes a retry safe: when the
command says the values may have been written (an answer was lost or `op` timed out), check the item, or run the
same write again. A batch that failed partway names the references already written and is reported the same way,
even when another Mac's prompt was denied.

`op` writes to the 1Password account it was last signed in to. If you use several accounts that each have a vault
with a name in `write_vaults`, keep `op` signed in to the one you mean.

On a spoke, the write goes to the hub only at a Tailscale or loopback address. If the hub's name resolves to
anything else, such as a LAN address while Tailscale is down, nothing is sent.

After a write, the daemon forgets what it held for those references: values read for servers' config (which the
next restart would otherwise carry over), values kept for programs with `--keep`, and the copies sealed to your
phones. The next read asks 1Password again. A server already running keeps the old value until it reconnects. On a
spoke, `op write` goes to the hub, which asks and writes as above and quotes the reason after the spoke's name, and
the spoke forgets its own copies too. Other spokes keep theirs, even across an ordinary restart, which carries
cached values over; run `codemode-mcp service restart --fresh` on them to drop those.

### Adding to an item's notes

`op write` replaces a field. To keep what is there and add to it, use `op append`; an item's built-in notes are its
`notesPlain` field:

```sh
printf %s "Renewed on 2026-12-21" |
  codemode-mcp op append "op://Agents/Signing Cert/notesPlain" --reason "note the renewal"
```

The text comes from stdin, minus one trailing newline, and may hold several lines. It goes on a new line below what
the field holds; start it with an empty line to leave a gap. Only text fields can be appended to, and only on an
item that exists. An item that has no notes yet gets them.

Run it on the gateway Mac, with the item's vault in `[secrets] write_vaults`. Touch ID on that Mac approves it, in a
prompt that names the reference and the reason but not the text. No companion Mac or phone is asked, since two Macs
could each add the text, and a spoke refuses the command: run it on the hub.

Everything else on the item is kept and checked as for `op write`, attached files included, and on an item with
attached files the old text of the field is checked to be there too. Logins and Passkey items are refused the same
way. A field that already ends with the text is left alone and the command says so, so an append whose answer was
lost can be run again. If something else may have been added since, check the field first: the text no longer ends
it, so it would be added a second time.

### Let agents write env files

The `secrets` builtin server lets an agent's script write values into an env file without ever seeing them:

```toml
[servers.secrets]
builtin = "secrets"
```

```python
await secrets_write_env(
    path="/Users/me/code/homelab/stacks/lookout/superalert.secrets.env",
    vars={"PUSHOVER_USER_KEY": "op://Personal/Pushover/user key",
          "PUSHOVER_APP_TOKEN": "op://Personal/Pushover/app token"},
    reason="freezerwatch alerts",
)
```

It is approved like `op inject`, with one prompt naming the file. The file must be an absolute path named `.env`,
`.env.<name>` or `<name>.env` in a directory that exists, and not an example or template such as `.env.example`;
a link is followed to its file. Each variable maps to one whole `op://` reference: anything else would put text
in the file that the prompt never showed, so write it yourself or use `op inject`. The lines of the variables
named are replaced, including the rest of a multi-line quoted value, new ones are added at the end, and every
other line is kept. Values that need it are single-quoted; a value with a line break or a single quote is
refused, so use `op inject` with a template for those. A new file gets mode 0600, and so does one that others could
read; one already closed to others, owned by the daemon's user and in a group other than `staff`, `everyone` or
`users` keeps its group and group bits, so a service's group can still read it; if the new file cannot be put
in that group, it gets 0600. The file is replaced by a new one, so a container that
bind-mounts the single file sees the change only after it restarts. The answer names the variables written and the device that approved,
never a value, and values of 6 or more characters are redacted from every later result; a shorter one, such
as a PIN, is not. A caller that cancels the call takes the prompts down, and nothing is written after a late
approval. `keep_minutes` works like `--keep`.

That prompt is the approval, so the gateway runs the call without asking first; a `policy = "ask"` on
`write_env` is refused at startup. The server's instructions tell agents to name a file and use this tool rather
than ask for a value.

### 1Password Environments

1Password's Environments server only works through the 1Password app on the gateway Mac. Mark it so its calls
are refused at once while you are away, instead of being approved on the phone and then waiting for a prompt
nobody can answer:

```toml
[servers.onepassword]
needs_owner_here = true
```

## Read 1Password references from another Mac

When you work from another Mac, such as a MacBook Air, the gateway Mac's 1Password prompt for `{{ op://… }}`
references cannot be answered, even over remote desktop, because Touch ID is on the gateway Mac. A companion
fixes that: the same `codemode-mcp` binary on the other Mac reads the reference through that Mac's own
1Password and `op`, after a Touch ID prompt there that names the reference, and sends the value back over iroh.
The 1Password Environments server is not covered; it only signs in through the gateway Mac's app.

1. On the gateway Mac, with the daemon running:

   ```sh
   codemode-mcp companion invite
   ```

   It first asks Touch ID on the gateway Mac ("Let a new phone or Mac pair with codemode-mcp"); approve it. It is
   refused at once while you are not at the gateway Mac, and when the prompt is denied or taken down, since the
   device that registers is trusted (see [Trusted devices](#trusted-devices)). Then it prints a command for the
   other Mac, also as a QR code, and waits until that Mac is done. The command holds
   a single-use invite that expires after ten minutes (`--valid-for <seconds>` shortens it). Until it is used,
   treat it like a password: whoever runs it first is registered, so check that the name and id `invite` prints
   are the other Mac's. Stopping `invite` with Ctrl-C does not cancel the invite; it stays valid until it is
   used or expires. Only the user that runs the daemon can open an invite: it takes the token in `admin.token`
   in the daemon's state directory (mode 0600), which other accounts on the Mac cannot read. The token is
   never sent; the CLI and the daemon each prove they hold it, so a program that took the admin port while the
   daemon was down can neither learn it nor hand out its own ticket. Once a Mac has used it, it is spent even if that Mac's setup then fails; run `invite` again,
   and the Mac keeps its existing entry.
2. Paste the command into a terminal on the other Mac. To get it there, scan the QR code with a phone's camera,
   copy the text it shows, and paste it on the Mac through Universal Clipboard. The command installs the signed
   release through `install.sh`. A release install needs no InfraOps .p12: since 0.2.1 the install keeps the
   release's own signatures. Then it runs `codemode-mcp companion pair`, which:
   - registers the Mac with the gateway over iroh. The gateway appends a `[[secrets.companions]]` entry to the
     end of its config. The running daemon starts reading through it once the check below reaches it, with
     no restart, so a Mac whose setup fails is never asked in place of the gateway's own `op`; `invite` then
     says so and exits with an error.
   - writes a `[companion]` section to this Mac's config.
   - installs and starts the companion's LaunchAgent, as `codemode-mcp companion install` does.
   - asks the gateway to read one of those references through this Mac. Approve the companion's Touch ID prompt,
     which names the reference; while `op` on that Mac is signed out, 1Password asks too. Both Macs print the value's
     length, never the value.

   On a Mac that already has codemode-mcp, the second command `invite` prints, `codemode-mcp companion pair
   <ticket>`, does the same without reinstalling. Run it with the installed binary
   (`~/.local/bin/codemode-mcp`), so the key it creates belongs to the signed copy.
3. Check it again later from the gateway Mac; approve the Touch ID prompt on the other Mac:

   ```sh
   codemode-mcp companion check op://Dev/Context7/credential
   ```

   It asks every companion and phone at once, waits for each, and prints each one's answer and the value's length,
   never the value. A device you do not touch keeps its prompt up until the 300-second limit, so to test one,
   name it, and nothing else is asked:

   ```sh
   codemode-mcp companion check op://Dev/Context7/credential --companion mba
   ```

   `--companion` takes a name from `[[secrets.companions]]` or `[[secrets.phones]]` and returns as soon as that
   device answers. An unknown name is refused with the list of configured ones. A daemon that predates
   `--companion` refuses it too, asking nobody, until `codemode-mcp service restart` runs the new binary.

If the other Mac cannot reach the gateway, pair by hand. `codemode-mcp companion invite --manual` prints a ticket
holding the gateway's id and references. `codemode-mcp companion pair <ticket>` on the other Mac writes its
`[companion]` section, starts the agent and prints a `[[secrets.companions]]` block. Append that block to the end
of the gateway Mac's config, then run `codemode-mcp companion trust <name>` there, which asks Touch ID and starts
using the Mac without a restart. The block is printed before the
agent is installed; if the install fails, fix the cause and run the same `pair` command again, which installs
again and prints the block again.

A companion built from a checkout instead of a release is signed by `companion install`, which needs the InfraOps
signing identity as in [Install](#install).

Creating items through a companion. An agent on the gateway Mac sometimes needs to save a new secret, and
`op item create` there would show 1Password's approval prompt on a screen nobody is at. Instead, the gateway can ask
a companion Mac to create the item. Creating is off until you opt in: list the vaults the companion may create items
in under `[companion]` in its config (the default is empty), then run `codemode-mcp companion install` again to
restart it:

```toml
[companion]
create_vaults = ["Personal"]
```

Then, on the gateway Mac, pipe the secret in:

```sh
pbpaste | codemode-mcp companion create --vault Personal --title "Zoho MCP infraops"
```

Options: `--category` (default `API_CREDENTIAL`), `--field` (the label of the field that holds the secret, default
`credential`) and `--companion <name>`, which is needed only when several companions are listed. The secret is read
from stdin, minus one trailing newline. Empty input is refused, and so is a value over 32 KiB once escaped for JSON
(quotes, backslashes and control characters count double or more); the command stops reading stdin past that. The command waits for the Touch ID answer on the
companion Mac (up to five minutes) and prints the new item's id and its `op://vault/title/field` reference, never the
value. Every create asks Touch ID on the companion, naming the vault first, as in `create in Personal: "Zoho MCP infraops"`,
and no approval is reused. Details:

- `companion create` only creates: it is refused when the vault already holds an item with that title (compared
  without regard to case), so it never overwrites a secret. Changing an existing item is `op write`'s job (see
  [Writing values back](#writing-values-back)), which a companion allows only for the vaults in its own `write_vaults`.
  Nothing deletes an item.
- The vault, title and field label must be ASCII letters, digits, spaces, `-`, `_` or `.` (no leading `-`, no leading or
  trailing space) and are refused before any prompt otherwise, so the returned `op://` reference is always valid and
  cannot address another item (`?` and `$` mean something to `op`); rename the item in 1Password afterwards if you
  want more. The duplicate check includes archived items.
- If the command times out or loses the connection after the request went out, or `op` on the companion is killed,
  loses its answer or answers without an item id once it has the item, it says the item may have been created.
  Check the vault before trying again: once Touch ID approved, the companion finishes the create even if the gateway
  hung up.
- The command says why nothing was created: the vault is not in `create_vaults`, the title already exists, Touch ID
  was not approved, `op` failed, or the companion is too old to create items (update codemode-mcp on that Mac).
- The companion runs `op item list --vault <vault> --include-archive --format json` to look for the title, then
  `op item create --vault <vault> --format json -` with the item as a JSON template on stdin. The value is in neither
  `op`'s arguments nor its environment, and no file holds it. Only the new item's id is taken from `op`'s answer, and
  an error line from `op` is shown with the value removed.

How reads work with a companion configured:

- The gateway runs its own `op read` only while you are at the gateway Mac (input within `notify.mac.idle_secs`),
  and asks every companion at the same time. The first value wins and the other reads are cancelled, so working
  over remote desktop, which makes the gateway Mac look in use, still reaches the companion.
- A companion answers only the gateway it was paired with, and every read waits for your fingerprint on its own
  Touch ID prompt, which names the reference. While `op` on that Mac is signed out, 1Password asks too. Its
  prompt names no item and one approval lets `op` read anything for about ten minutes, so it never replaces the
  companion's own.
- The gateway accepts nothing over iroh unless a peer is listed and trusted, or an invite is open. While an invite
  is open it accepts pairing; while a trusted phone is listed under `[[secrets.phones]]` it accepts that phone's
  id, and refuses every other id. The rest of the time it only dials its companions. An invite lets one Mac register, once. Pairing the same Mac again
  keeps its existing entry, and a different Mac with a name that is already taken is listed as `name-2`.
- Each Mac's iroh key is created on first use and kept in its login keychain. The binary that creates it reads it
  without a prompt, and so does any build signed with the same identity; any other program gets a keychain
  prompt. That is why pairing and the gateway's first `invite` should run from the installed, signed binary. A
  keychain prompt asking for `dev.praveen.codemode-mcp.iroh` from any other program is worth denying.
- By default both sides use n0's relays and DNS discovery to find each other, which publishes each Mac's
  endpoint id and current addresses to n0's DNS. Traffic stays end-to-end encrypted. To keep it and the
  addresses on your network, set `discovery = false` under `[secrets]` on the gateway before inviting. The
  invite then carries the gateway's current addresses. Pairing gives the companion `discovery = false` and
  `listen = "0.0.0.0:7678"`, and lists that Mac's IPv4 addresses in its `[[secrets.companions]]` entry, so
  the two Macs must reach each other directly over IPv4, for example over the tailnet.

### Use a private relay

With discovery on, a gateway and its companions can also use a relay of your own that admits only endpoints
presenting its bearer token, such as an iroh relay behind `Authorization: Bearer`. Put the token alone in a file
only you can read (mode 0600), and name it on the gateway Mac and on every one of its companion Macs:

```toml
[relay]
url = "https://relay.example.com"
token_file = "~/.config/codemode-mcp/relay-token"
# optional: the server that answers QUIC address discovery for this relay
# qad_host = "use1-1.relay.n0.iroh.link"
```

Restart the daemon and each `companion serve` agent; the token is read when they start. The relay is added beside
n0's relays, which keep DNS lookup and the fallback. Without `[relay]`, or with `discovery = false`, nothing
changes. The token is never logged, printed in errors or put in invites.

A relay that cannot serve QUIC address discovery (QAD), such as one on Cloudflare Workers, which have no UDP,
borrows another server's: `qad_host` names it, and n0's NA east relay (`use1-1.relay.n0.iroh.link`) answers when it
is unset, as n0's relays answer QAD for any client. QAD tells a Mac its public address and port, which a direct
connection across networks needs. Pick a QAD host near the Mac: its round trip counts as the private relay's
latency. codemode-mcp builds iroh from a fork (`avencera/iroh`) that adds this setting.

iroh keeps one home relay per endpoint, picked by latency. Every 5 minutes it times every relay over HTTPS; between
those checks it times only the relays with QAD and moves the home to one of them. So how a Mac uses the private
relay depends on who dials it:

- A companion makes the private relay its home, since only its gateway dials it. The private relay is the only
  entry in its map with QAD, run against the QAD host, so the checks between the 5-minute ones time it alone and
  keep it home, and the companion still learns its public address. Each check also asks the private relay itself
  over HTTPS; when it does not answer, the companion moves its home to one of n0's relays within about a minute,
  and back once it answers again. A peer without the token is refused by the relay and cannot reach a companion
  homed there, so give every gateway of that companion the token too.
- A gateway only dials through the private relay and keeps its home on n0's relays, which keep QAD, because
  phones and Macs joining with an invite dial it, and they do not hold the token. It skips HTTPS timing, so the
  private relay never wins, and on a network that blocks QUIC it gets no home relay (dialing out still works).
- Spokes' takeover endpoints, `companion join` and the iPhone app use n0's relays only.
- When the private relay refuses the token of a companion homed there (a 401 or 403 on its relay path, or a
  denial inside the relay handshake), the companion drops it, logs a warning naming `relay.token_file` and moves its
  home to n0's relays until it restarts. Until then it has no QAD, since n0's entries have it off, so it no longer
  learns its public address. A missing, unreadable, malformed or group-readable token file, or a path that is not
  a regular file, is logged at startup and leaves n0's relays only, so a bad token never takes a Mac offline.

To rotate the token, add the new one to the relay's admitted list, replace the token file on every Mac with
the new token (keeping mode 0600), restart the daemon and companion agents, and only then remove the old token
from the relay. A Mac still on the old token after that falls back to n0's relays as above. A gateway still on
the old token cannot reach companions homed on the private relay with the new one, which is why the old token
stays admitted until every Mac has restarted with the new one.

## Approve from an iPhone

The Companion app answers `{{ op://… }}` reads from an iPhone. The phone does not read 1Password itself: each
time a reference is read, the gateway seals the value to a key in the phone's Secure Enclave and keeps only that
sealed copy. The phone answers by opening the copy, which takes Face ID. So:

- The first time a reference is asked for, the phone has no copy. Paste the value into the read, or fill it in
  with AutoFill from 1Password or Passwords, and send it. The gateway seals whatever value wins, so the next
  read opens with Face ID. Pairing seals what the daemon has already read since its last start.
- The copy holds the value from the last time the reference was read. After rotating a secret, tap Enter a
  different value on the phone's next read, or read it once at the gateway Mac or a companion Mac and deny it
  on the phone: approving the old copy there first wins the race, and the daemon keeps that value until it
  restarts.
- Changing Face ID's enrolled faces voids the phone's key, and opening a copy then fails; pair again.

Install the app from TestFlight, or build it onto a connected iPhone with `just ios-run` (needs Xcode, xcodegen,
and the phone's UDID in `IOS_DEVICE_UDID`). The app's version is the codemode-mcp release it was built from, and a
TestFlight build's number is its upload time in UTC; both show at the bottom of the gateway screen as, for example,
`0.10.0 (202610182031)`.

1. To wake the phone when a read comes in, give the gateway an APNs key (Certificates, IDs & Profiles, Keys,
   with Apple Push Notifications service enabled) under `[secrets]`:

   ```toml
   [secrets.apns]
   key_file = "/Users/you/.config/codemode-mcp/apns/AuthKey_ABC123DEFG.p8"
   key_id = "ABC123DEFG"
   team_id = "Q8UP8C53Y8"
   ```

   Without it, the phone answers only while Companion is open on screen. The push goes through Apple and
   names the reference and the gateway Mac, never the value. It is marked time-sensitive, so it can break
   through a Focus that allows time-sensitive notifications.
2. With the daemon running, run `codemode-mcp companion invite` on the gateway Mac and approve its Touch ID
   prompt there. Open Companion and point it at the QR code, or copy the command and tap Paste invite. The phone registers, the gateway
   appends a `[[secrets.phones]]` entry to the end of its config, and the gateway reads one reference through
   the phone: approve it with Face ID. If nothing has been read since the daemon started, there is nothing
   sealed to check yet, and pairing says so. A phone must register the iroh id it connects with, so a leaked invite
   cannot list a phone for another device's id.
3. Check it later from the gateway Mac with `codemode-mcp companion check <reference> --companion <phone name>`;
   the phone shows the read, and no other device is asked.

How reads work with a phone paired:

- Every listed phone is asked alongside the gateway's own `op` and the companion Macs, and the first value
  wins. While you are at the gateway Mac, the phones are asked 5 seconds later, so a read you answer there
  within 5 seconds never pushes to the phone. When another source answers first, the phone's prompt is taken
  down; when the phone answers first, the other prompts are.
- The phone dials the gateway, since iOS does not let a suspended app accept connections. The gateway sends
  each read over that connection and waits up to 300 seconds, long enough to fetch a file from 1Password; the
  phone shows a countdown and marks the read
  expired when the gateway stops waiting.
- The phone shows one read at a time, naming the reference, and one Face ID or one entered value answers it. The
  values it opens or is given never leave its memory except in the answer, which is at most 64 KiB.
- The phone keeps its iroh key and the gateway's address in its Keychain, readable only while it is unlocked.
  Deleting the app forgets the pairing.
- With `discovery = false`, set `listen` under `[secrets]` to a fixed address such as `"0.0.0.0:7679"`, so the
  address the invite gives the phone stays valid across restarts. The phone must then reach that address
  directly, for example over the tailnet.

To unpair, tap Unpair in Companion. The gateway forgets the phone's sealed copies, push token and trust record
and stops accepting it, and the phone forgets its keys. Remove its `[[secrets.phones]]` entry from the gateway's
config by hand; until then a restarted daemon lists it as untrusted.

## Trusted devices

Any program running as your user can edit the gateway's config, so a listed companion or phone is used only with a
trust record the daemon wrote after you approved it with Touch ID at the gateway Mac: when you opened the invite it
paired with, or with `codemode-mcp companion trust <name>`. Devices listed when the daemon first set trust up, on
the upgrade to this version, were trusted then.

A listed device without a record is untrusted: the gateway never asks it, never seals a value to it, and refuses
its connections. The daemon logs a warning naming it, `/healthz` lists it under `untrusted_devices`, and
`codemode-mcp companion list` marks it:

```sh
codemode-mcp companion list
codemode-mcp companion trust mba
```

`companion trust` reads the config again, so a block appended since the daemon started is found too. It asks Touch
ID on the gateway Mac naming the device and its fingerprint, six words ("Trust the Mac “mba” (legal winner thank year
wave sausage) to answer and receive codemode-mcp secrets"); check it against the fingerprint `companion list` shows. It is refused at once while you
are not there, and when two listed devices share the name. Once approved, the daemon uses the device without a restart; a phone gets copies
of what was read since the daemon started, as at pairing. An unexpected device in the list, or a pairing or trust
prompt you did not ask for, means another program edited the config or holds the admin token; deny it and remove
the entry. If the trust key goes missing while its records remain, the daemon trusts no device until you run
`companion trust` for each again, rather than trusting whatever the config then lists.

## Superalert notifications and alarms

The Superalert adapter sends regular phone notifications through ntfy on the existing Superalert topic.
These use normal priority (3) and do not sound the full-device alarm. Full Superalert alarms use the
dashboard's `/api/alert` endpoint. They sound on all devices, replace any current alarm, and repeat until
acknowledged or the server's alarm timeout ends.

The starter config includes this server. To add it to an existing config:

```toml
[servers.superalert]
command = "/Users/me/.local/bin/codemode-mcp"
args = ["adapter", "superalert"]
sensitive = false
```

The adapter reads the Mac app's `~/Library/Application Support/superalert/mac.toml`. It uses
`superalert_url`, `ntfy_server`, and `ntfy_topic`; it never returns the topic in a tool result. The
environment variables `SUPERALERT_URL`, `SUPERALERT_NTFY_SERVER`, and `SUPERALERT_NTFY_TOPIC` override
those settings. `adapter superalert --url <dashboard-base-url>` overrides the dashboard URL only. Without
Mac settings, the dashboard defaults to `https://lookout.camel-scylla.ts.net/alert/` and ntfy to
`https://ntfy.sh`. Regular alerts need a topic; full alarms do not. These are separate from the gateway's
approval notification settings.

For a host without the Mac app, use the server's `env` config to supply the topic from 1Password, without
putting the value in a script or command argument:

```toml
[servers.superalert.env]
SUPERALERT_NTFY_TOPIC = "{{ op://Personal/Superalert/ntfy_topic }}"
```

Restart with `codemode-mcp service restart` after adding the server. The tools are:

- `superalert_alert`: send a regular phone notification now
- `superalert_super_alert`: sound the full alarm now
- `superalert_schedule_alert`: send either kind at a future RFC 3339 time with an explicit UTC offset
- `superalert_delay_alert`: send either kind after a positive number of seconds
- `superalert_cancel_alert`: cancel with the `kind` and `id` from the scheduling result
- `superalert_status`: read the alarm, pending super alerts, doorbell state, and device readiness
- `superalert_acknowledge`: silence the current alarm, as **Got it** does
- `superalert_arm`, `superalert_disarm`, `superalert_reset`: control doorbell alerts and current alarms
- `superalert_set_critical`: enable or disable Pushover escalation, if configured on the server
- `superalert_set_trigger`: enable or disable `chime` or `person` as a doorbell alarm trigger

For a regular reminder before a meeting and a full alarm at the meeting time:

```python
reminder = await superalert_schedule_alert(
    kind="regular", title="Meeting in 30 minutes", body="Review the agenda",
    deliver_at="2026-10-22T10:00:00-05:00",
)
alarm = await superalert_schedule_alert(
    kind="super", title="Meeting starts now", body="Join the meeting", source="calendar",
    deliver_at="2026-10-22T10:30:00-05:00",
)
[reminder, alarm]
```

Both example times are Central Daylight Time. Scheduling runs on ntfy or Superalert, so the MCP process
does not need to stay connected. Receipt times use `America/Chicago`. Times already in the past when the
adapter checks them are refused. If a time passes while the request is in transit, Superalert can sound
the alarm immediately; the receipt then reports `scheduled = false`. Full alarms can be scheduled up to 366 days ahead and
survive Superalert restarts. Regular notifications use [ntfy's scheduling limits](https://docs.ntfy.sh/publish/#scheduled-delivery),
normally 10 seconds to 3 days; the server can set different limits. The server's refusal is returned as
a tool error. `status` does not list regular notifications scheduled in ntfy. Regular notifications on
the alarm topic reach phones and show as normal Mac notifications; they do not start the full alarm.

Cancel a pending alert with `superalert_cancel_alert(kind="super", id=alarm["id"])` or the regular
receipt's kind and id. Regular cancellation uses ntfy's delete API and requires a server version that
supports it. A full alarm that has already started must be acknowledged instead. Reset does not cancel
pending alerts. If a send times out, delivery is unknown; check the service before retrying.

## Calendar and Reminders access

The `calendar` and `reminders` servers read the Mac's Calendar and Reminders apps through EventKit, across every
account those apps show. The first time the daemon starts each adapter, macOS asks on the Mac whether
"codemode-mcp" may use your calendars, then your reminders; click Allow on both. Until then their tools answer
with what to do instead of data.

- The grant belongs to the signed binary (`com.avencera.codemode-mcp`), so reinstalling a rebuild keeps it. A
  binary signed with another identity, or not signed, is asked again or refused.
- Denied by mistake: turn codemode-mcp on in System Settings > Privacy & Security > Calendars (or Reminders);
  no restart is needed.
- No prompt appeared: the adapter asks again 30 seconds after an unanswered request, on the next tool call.
  `codemode-mcp service restart` asks at once.

Run by hand from a terminal (`codemode-mcp adapter calendar`), the request is attributed to the terminal app
instead, so test through the daemon.

## Xcode access

The `xcode` server runs Xcode's own bridge, `xcrun mcpbridge` (Xcode 26.3 or later), against the Xcode that
`xcode-select` picks. Xcode approves agents itself, and through the gateway the daemon is that agent for every
client. Until it is approved every tool fails with "This agent isn't approved to use Xcode's tools yet".

- Approve: have an agent call `XcodeOpenWorkspace` with a project path (or `XcodeNewProject`). Xcode asks on the
  Mac to approve the agent and that project's folder; accept both. Each new folder asks again.
- Check: `xcrun mcp-server status` shows whether Xcode's tool service is running and which workspaces are open.
  In headless mode, `sudo xcrun mcp-server approve <id>` approves a pending request by the id `status` shows.
- Revoke: `sudo xcrun mcp-server clear-permissions` removes every agent and folder grant.

## Sign in to websites from an agent

An agent that drives this Mac's screen, such as Codex with computer use, can sign in to a website with a
1Password login without the tool ever handing it the username, password or one-time password seed. The
`logins` server types the value into the field that has keyboard focus, after checking the browser, the field
and the page itself; the agent only learns which host took it. A password stays hidden behind bullets; a
username or one-time code is typed into a plain field, where the agent can see it on screen (see Limits).

1. Add the server:

   ```toml
   [servers.logins]
   builtin = "logins"
   policy = "ask"
   tools.fill.grant = "per_call"
   ```

   There is no list of logins to keep. A fill uses the 1Password Login item saved for the page's site, as
   1Password's own autofill does: an item whose website is `appleid.apple.com` fills on `idmsa.apple.com`,
   since both are `apple.com`. Sites are told apart by the public suffix list, so a login for `me.github.io`
   never fills on `you.github.io`. The `logins` server must ask on every call; the config is refused unless
   `fill` is `ask` with `grant = "per_call"`.
   A config from before this, with `[logins.<name>]` tables or `tools.list` under `[servers.logins]`, no
   longer loads: delete those lines.
2. Restart the daemon (`codemode-mcp service restart`). The first fill asks macOS to let codemode-mcp use
   Accessibility; turn it on in System Settings > Privacy & Security > Accessibility and fill again. The grant
   belongs to the signed binary, so updates keep it.

What a fill checks, from Accessibility and the browser's code signature rather than the agent's words:

- The field belongs to Safari, Safari Technology Preview, Chrome (any channel), Firefox, Microsoft Edge,
  Brave or Arc, identified by the running app's code signature, not its name. Fields in any other app are
  refused, including one an agent built to look like a browser.
- The browser cannot be scripted by other programs: a Chromium browser or Firefox started with
  `--remote-debugging-port`, `--remote-debugging-pipe` or Marionette is refused, so is Safari while
  `safaridriver` runs (a WebDriver session needs it), and so is a browser with
  Allow JavaScript from Apple Events turned on in its saved preferences. A saved "off" is not proof, since a
  browser writes a change out only seconds later, and Safari's file needs Full Disk Access to read at all, so
  the Touch ID prompt says the setting could not be confirmed off; look at the browser's Develop menu before
  you approve. Chrome, Edge, Brave and Arc keep it in each profile's `Preferences`.
- A password goes only into a password field, the kind that shows bullets. A username or a one-time code goes
  only into a one-line text field.
- The field's page must be `https` on port 443. A field inside a frame is checked against the frame and every
  page around it, and each of them must be on a site the login is saved for, so a site's sign-in frame inside
  another site's page finds no login. This relies on the browser exposing each frame's address to
  Accessibility; a frame it does not expose goes unchecked.
- Focus and the page are checked again before each character, and typing stops once either has changed. Keys
  already sent may still land, so a few characters can reach a field in the same app that took focus; keys never
  go to another app. The answer then says to clear the field and fill again.

Which login a fill uses:

- While you are at the Mac, the daemon looks up the Login items saved for the page's site. With exactly one,
  that one is used. With several, such as a personal and a work account, or none, nothing is asked and the
  agent is told to pass `item`, an `op://vault/item` reference; with several, the refusal names them.
- An `item` saved for the page is used like a match. One that is not is still allowed, but the prompt says
  so, such as `password into login.example.com in Safari from GitHub (Personal); this item is NOT saved for
  example.com`. Deny it unless you meant that login for that site; a page that asks for another site's
  password is the usual sign of phishing.
- While you are away from the Mac, its 1Password is not searched. Without `item`, the companion app on your
  phone asks for, say, `password for github.com`, and you pick the login there with 1Password's AutoFill or
  paste it. You can enter a one-time code itself rather than its seed. With `item`, the item's `username`,
  `password` or `one-time password` field is read as any reference is, and the prompt says its websites
  were not checked.

These checks run before you are asked, so a fill into the wrong place is refused without a prompt. Each fill
is then approved like any `per_call` tool: Touch ID while you are at the Mac, otherwise a passkey on the phone.
The Touch ID prompt and the Mac's notification say what goes where, such as `password into github.com in
Safari from GitHub (Personal)`, followed by any warning or setting that could not be checked, and the approval
page shows the same above the call's arguments, with any warning also under `checked`. The phone's notification names only the tool, as for every call. After
you approve, the field is checked again and must still be on the host you approved; if the page moved to
another host, even one of the same site, nothing is read or typed and the agent must fill again.

The value is then read like a server secret, through `op` while you are at the Mac, or a companion Mac or phone
when you are not, and kept in the daemon's memory until it restarts. After changing a password in 1Password,
restart the daemon so the next fill reads the new one. A one-time password's seed stays valid, so its codes
keep working from the cached read. A value picked on the phone is not cached or sealed to the phone for the
next fill; a password picked there is only remembered so later tool results never show it.

Limits:

- Web pages only, in one of the browsers above. Native app fields have no page address and are refused.
- One-time codes from an authenticator seed (TOTP) only, typed into a single text field; a page that splits
  the code across six boxes needs it typed by hand. SMS codes and push approvals, such as Apple's codes sent
  to your devices, stay with you.
- A username or one-time code lands in a plain text field, so the agent sees it on screen like any typed
  text. A password shows as bullets, until something clicks the page's show-password button; then the agent
  can read it too.
- The agent never gets the value from the tool, but anything that can run script in the page could read the
  field once it is filled. The daemon refuses the switches it can see, but a browser extension or a program
  you allowed to control the browser through Apple Events still could: when macOS asks whether the agent's
  app may control Safari or Chrome, choose Don't Allow.

## Sign in to websites in agent-browser sessions

The `browser` server does for an [agent-browser](https://github.com/vercel-labs/agent-browser) session what
`logins` does for the screen: it fills a 1Password username, password or one-time code into the focused field
of the session's page, and the agent gets back only `{filled, url}`. It reaches the session's browser over the
Chrome DevTools Protocol, found with `agent-browser --session NAME get cdp-url`, which never starts a browser;
the value goes straight into the page with `Input.insertText` and never through an agent-browser command, a
file, a command line or a log. When a step needs you, such as a passkey, a captcha or a consent screen, the
agent hands the session to your phone instead.

1. Add the server:

   ```toml
   [servers.browser]
   builtin = "browser"
   policy = "ask"
   tools.fill.grant = "per_call"
   tools.handoff.policy = "allow"
   ```

   `fill` must ask on every call; the config is refused unless it is `ask` with `grant = "per_call"`. A
   handoff asks you on your phone anyway, so it can be `allow`. agent-browser is found on the daemon's `PATH`,
   then in `/opt/homebrew/bin`, `/usr/local/bin` and `~/.local/bin`; set `agent_browser_path` at the top of
   the config for another place. A session started from the phone keeps its Chrome profile, and so its
   sign-ins, in `~/.agent-browser/<session>`; set `browser_profiles` at the top of the config for another
   directory. A session removed from the phone moves its profile to `~/.Trash`, or to `browser_trash`.
   On a spoke, the server runs that machine's own sessions; see "Browser sessions on a spoke" below.
2. If the Mac's display may be asleep while agents use the browser, as on a Mac mini left alone, tell
   agent-browser's Chrome to keep drawing pages then. Headless Chrome on macOS paces its frames by the display,
   so while it sleeps (about 30 seconds after the screen locks) `agent-browser screenshot` and anything else
   that waits for the page to be drawn hang. A takeover from your phone turns the display on while it lasts,
   so it works without this. Put this in `~/.agent-browser/config.json`:

   ```json
   {
     "args": "--disable-features=Translate,CADisplayLinkInBrowser,CADisplayLinkinGpu"
   }
   ```

   Chrome then falls back to a 60 frames-a-second timer that runs while the display sleeps, at a few
   percent of a core on an animated page. `--disable-frame-rate-limit` also works but has no cap, and costs
   two to three cores. `Translate` stays listed because Chrome keeps only the last `--disable-features` it is
   given, and agent-browser passes `--disable-features=Translate` before these args. A browser already running
   keeps its old flags until it is started again.
3. Restart the daemon. The agent opens the page in its session, clicks the field, and calls
   `browser_fill(session="github", kind="password", site="github.com", submit=True)`.

What a fill checks before you are asked, from the page itself:

- The session's active tab is `https` on the `site` the agent names, by registrable domain as for `logins`,
  with no port.
- The focused element is that kind of field: a password goes only into `input type=password`; a username
  into a field marked `autocomplete=username` or `email`, an email field, or one named like a login; a code
  into a field marked `autocomplete=one-time-code`, or a short numeric field named like a code.
- No frame around the field, nor the field's own frame, is on another site.
- The browser is on this Mac: a session pointed at a remote browser is refused.

Which value a fill uses:

- While you are at the Mac, the login saved in 1Password for the page's host is found as for `logins` (pass
  `item` when there are several), and the field is read by reference. A one-time code is computed from the
  seed right before it is typed. The site's item, account and field references are remembered in the
  daemon's database, as references only, for when you are away.
- While you are away, your phone is asked at once, for the whole sign-in: the first fill of a site asks for
  the username and password together, plus the one-time code's seed when the phone holds a sealed copy of it,
  and the request reads `github.com · praveenperera` with the browser session. One Face ID or one AutoFill
  answers it. The values wait in the daemon's memory for up to 5 minutes, each wiped once it is filled. A code
  without a sealed seed is asked for on its own, right before it is filled, so it has not expired.
- Each fill is still approved like any `per_call` call, showing what goes where, such as `password into
  github.com (browser session github) from GitHub (Personal)`. After you approve, the page is read again and
  must still be on the host you approved. The page's address and its focused field are read from the same
  document, and the value is typed only after the checked field itself is focused; if focus leaves it during
  the fill, the agent is told to check the page, since part of the value may have gone elsewhere on it.
- A one-time code you enter on the phone is used once and never kept as the item's seed.

### Take over a browser session from your iPhone

`browser_handoff(session="github", reason="approve the passkey prompt")` pushes to your phone and waits, up to
30 minutes by default and at most 120, without using the script's time limit. Tapping the notification opens
the session live in the Companion app:

- The page is laid out as a phone at your screen's size while you have it, and put back as the agent had it
  when you finish. You see it as live images, each sent only after the last was drawn.
- The Mac's display is turned on and kept on while you have the page, since the browser draws nothing while
  the display sleeps; it may sleep again once you finish.
- Tap to click, drag to scroll, long-press for a right click, and pinch to zoom the picture on the phone. In a
  focused text field, long-press offers Paste, which types what is on the phone's clipboard. A focused text
  field brings up the keyboard, with AutoFill for usernames, passwords and one-time codes; a value AutoFill gives
  goes only into the kind of field it was offered for, so if the page's focus moved on meanwhile it is refused
  and you pick it again. The key bar adds the page's Back and Reload, Esc, Tab, Paste into the focused field, Backspace and Enter.
- Tap the address at the top to go somewhere else: type an address, such as `github.com/settings`, and tap Go.
  Only `https` addresses open; if the site does not load, the reason shows under the page.
- **Fill from 1Password** shows for a focused username, password or code field. It fills the field from a copy
  sealed to the phone, after Face ID, whose prompt names the session and the machine it runs on, such as
  `Fill op://… into github on ai5090`, checked as an agent's fill is, and only while the page is still on the
  site the copy is saved for; if the page moved while Face ID was up, nothing is filled. Without a sealed copy
  it opens a sheet with one field of that kind: pick the login from the AutoFill bar (or its key icon) and tap
  Fill, and the value is filled into the page's focused field if it is still that kind. In the code sheet you
  can enter the code or paste its seed or `otpauth://` address; the phone sends the page only the current
  code, and refuses anything else.
- The page is drawn at the phone's own scale (3x on most iPhones), so text stays sharp. When a takeover ends,
  the gateway's log line `takeover ended` gives the images sent, their size in `kb`, `first_ms` until the
  first, `per_sec`, and whether the link was `direct` or through a `relay` with its `rtt_ms`, which tells a
  slow link from a slow page.
- For a handoff, **Done** or **Cancel** ends it and the agent's call returns `done` or `cancelled`. **Sessions**
  leaves without answering, for the session list, where you can take it over again.

The app's home screen lists the browser sessions on the gateway Mac under **Browser sessions**, and each spoke's
under **Browser on <name>** (see "Browser sessions on a spoke"): handoffs waiting on you first, with the agent's
reason, then each running session with its page, then the saved sessions that are not running. Tap one to take it
over; a takeover without a handoff has no Done or Cancel to answer, and the agent keeps the session after you
leave. **Sessions** on a handoff's card puts it aside for this list, until a new handoff or request comes. Swipe a
running session left, or long-press it, to **Close** it: its browser quits, after you confirm, and an agent using
it loses the page, but its saved profile stays, so it lists as saved and starts again signed in. Swipe or
long-press a saved session to **Remove** it: its profile, with its sign-ins, moves to the Trash of the machine it
runs on (a spoke's `browser_trash`) as `agent-browser <session> <time>`, where Finder can put it back on a Mac
(rename it to the session's name in `~/.agent-browser`). A running session is closed first.

**New session** asks for a name (letters, digits, `-` and `_`; any other character typed becomes `-`, so
`github.com` becomes `github-com`) and an address, which must be `https` (`github.com/login` is read as
`https://github.com/login`), and, when the gateway lists spokes with a browser, which machine it runs on. A session that is not running launches with its saved profile, so a site it was
signed in to still is. A running session loads the address instead. Agents use a session you start like any
other, by its name.

Tapping a saved session starts it at the page it was last on, which the gateway reads from agent-browser's
`<session>.target` (in `$AGENT_BROWSER_SOCKET_DIR`, `$XDG_RUNTIME_DIR/agent-browser` or `~/.agent-browser`, or
`agent_browser_state` at the top of the config), when that page is `https`. Without one, or with **Start at
Another Address** from its long-press menu, it asks for an address with the name filled in.

A takeover runs over its own iroh connection from a paired, trusted phone, and only while the app is open. A
phone can also open one with a `codemode-companion://takeover?session=NAME` link, without a handoff; add
`&machine=ID` for a session on a spoke, with the id the spoke logs as it starts (`Serving takeovers of this
spoke's browser sessions id=…`), since two spokes may share a name.

Limits:

- Anything that can drive the browser, the agent included, could read a field once it is filled, or script the
  page before a fill. That is the same-user boundary the design leaves out of scope (see `docs/design.md`); the
  fill only keeps the value out of the agent's context, transcript, commands and logs.
- The daemon and the app wipe their own copies of a value after use, including the frames that carry it and
  values a sign-in did not use once its 5 minutes are up, but not the copies inside the WebSocket, QUIC and
  JSON libraries' buffers on the way to the browser.

## OAuth sign-in

```sh
codemode-mcp oauth login <server>    # prints the link and opens the browser
codemode-mcp oauth status            # logged in, expiry, refresh token, scopes, connection state
codemode-mcp oauth logout <server>   # forget the tokens; the server reconnects anonymously
```

For a `url` server with `oauth = true`. With an https `public_origin`, a client registered dynamically sends the
browser back to `<public_origin>/oauth/callback/<server>`, so the sign-in can finish on the phone or any device on
the tailnet, and `<public_origin>/oauth/login/<server>` starts one from there: Continue with passkey asks for an
enrolled passkey, since whoever starts a sign-in picks the account the tokens belong to, then opens the server's
sign-in. Without such a `public_origin`, and for a client registered ahead of time (`client_id`), the browser
returns to `http://127.0.0.1:7682/oauth/callback/<server>` on the admin listener, so sign in from a browser on
this Mac. Tokens refresh automatically. A server that refuses anonymous clients shows
`needs_login` in `/healthz` and `codemode-mcp tools` until you sign in, and an agent whose `search_tools` query
names it, by its name or an alias, gets a note with the sign-in page to pass on.

An authorization server without dynamic client registration needs a client you create there yourself: set
`client_id`, and `client_secret` for a confidential client. The secret can be an `op://` reference; it is read
at login and stored with the tokens. `authorization_params` adds query parameters to the sign-in URL.

### Gmail

Google's Gmail MCP server (developer preview) takes a client from your own Google Cloud project:

1. In a Google Cloud project, enable the Gmail API and `gmailmcp.googleapis.com`.
2. Under Google Auth Platform, set up the consent screen (audience Internal for a Workspace account; External
   needs you added as a test user).
3. Create an OAuth client of type Web application, tick "Use this client for an AI-powered agent", and add the
   redirect URI `http://127.0.0.1:7682/oauth/callback/gmail`.
4. Save the client secret in 1Password, add the tables below, restart, and run `codemode-mcp oauth login gmail`.

```toml
# every Gmail call asks on the phone; reads accept a 15 or 60 minute session
# grant, and every change asks each time. There is no send tool: drafts are
# as far as it goes
[servers.gmail]
url = "https://gmailmcp.googleapis.com/mcp/v1"
oauth = true
client_id = "<id>.apps.googleusercontent.com"
client_secret = "{{ op://Private/Google Workspace MCP/credential }}"
# without these Google issues no refresh token and the login lasts an hour
authorization_params = { access_type = "offline", prompt = "consent" }
scopes = [
  "https://www.googleapis.com/auth/gmail.readonly",
  "https://www.googleapis.com/auth/gmail.compose",
  "https://www.googleapis.com/auth/gmail.modify",
  "https://www.googleapis.com/auth/gmail.labels",
]
policy = "ask"
aliases = ["email", "mail"]

[servers.gmail.tools.create_draft]
grant = "per_call"
# ...and the same for every other tool that is not a read
```

The server lists its tools without a login, so they appear in the catalog at once; calls fail until you sign
in.

Google's Calendar MCP server (`calendarmcp.googleapis.com`) refuses every tool call unless the Google Cloud
project is enrolled in the Workspace Developer Preview Program. For Google Calendar, add the account to the
Mac's Calendar app and use the `calendar` server instead (see
[Calendar and Reminders access](#calendar-and-reminders-access)).

## Add a server

Add a table under `servers` and restart (`codemode-mcp service restart`):

```toml
[servers.docs]                 # remote, Streamable HTTP
url = "https://example.com/mcp"

[servers.mytool]               # local, stdio
command = "/opt/homebrew/bin/mytool-mcp"
args = ["--stdio"]
policy = "ask"                 # every call needs a phone approval; logs keep tool names only

[servers.mytool.tools.delete_everything]
policy = "deny"
```

- `oauth = true` on a `url` server enables `oauth login` (optional `scopes`, `client_name`, or `client_id` and `client_secret` for a client registered ahead of time, and `authorization_params`).
- Rarely used stdio servers: `lazy = true` starts the process on the first call and stops it after `idle_secs` (default 600) without calls; `/healthz` shows it as `idle` meanwhile and its tools stay searchable. A failed start fails that call only, and the next call tries again.
- Parallel calls: the gateway sends a server at most `max_concurrent` calls at once (default 8), and the rest of a script's `asyncio.gather` waits its turn, so a burst of calls does not trip the server's rate limit. A call that gets no turn within `tool_timeout_secs` fails with a `TimeoutError` without being sent, and nothing is retried. A spoke calling one of the hub's servers waits out the hub's queue too, using the longer of its own `tool_timeout_secs` and the hub's. The setting takes 1 to 4096. When a tool's error reads as a rate limit (`rate limit`, `ratelimit` or `too many requests`), the script's error names this setting and the file to change it in, which is the included file for a server kept in one, so the agent can ask for it to be lowered, e.g. `max_concurrent = 4` under `[servers.linear]`. Builtin servers, such as `secrets`, answer inside the daemon and are not capped, so a script's finds still reach the owner as one prompt.
- Keys stay in 1Password: a `headers`, `env` or `url` value can hold `{{ op://vault/item/field }}` references, as in `op inject`, e.g. `headers = { authorization = "Bearer {{ op://Dev/Context7/credential }}" }`. The daemon runs `op read` the first time the server connects and keeps the value in memory until it exits. A clean stop (`service restart`, `update`, a reboot) hands the values to the next daemon sealed, so it asks nothing again; to pick up a rotated key, run `codemode-mcp service restart --fresh`. With the 1Password app integration the Mac asks once when the daemon starts (a locked or unanswered prompt shows `secret_unavailable` in `/healthz` and retries every 10 minutes). `[secrets] op` names the `op` binary (default `op` on `PATH`). A `url` that carries the key, as Zoho's MCP URLs do, should embed the reference where the key sits: `url = "https://<server>-<id>.zohomcp.com/mcp/{{ op://Personal/Zoho MCP - InfraOps/key }}/message"`. References in a `url` may sit only in path segments and query names or values, never in the scheme, credentials, host, port or fragment, and the `url` needs a literal host; anything else is refused when the config loads. A key embedded in a `url` may hold only ASCII letters, digits and `- . _ ~ + / = : @ ! * , ;` (at least 16 bytes), which covers hex, base64, base64url, JWT-like and colon-separated keys; any other character, such as `\`, quotes, `<`, `>`, `^`, `{`, `}`, `|`, `[`, `]`, `#`, `?`, `%`, `&`, `$`, `(`, `)` or a space, refuses the server with a configuration error. It is encoded as data where it sits, so `/` or `+` in a key stays part of that one segment or query value. The secrets are exactly the values 1Password returns, in the encodings libraries print them in (percent-encoded in either case, JSON-escaped, HTML character references such as `&#43;` or `&plus;`, `+` read as a space), matched ignoring ASCII case, and any run of 8 or more of its bytes is redacted too, since rmcp cuts invalid responses to 256 bytes and can leave only part of a key; nothing else in the URL is guessed to be a key. A value read for an embedded reference that is itself an `http(s)` URL is refused with a configuration error naming the reference, and dropped here and from the phones' copies, so the next attempt asks again instead of replaying it. A `url` that is one whole reference (`url = "{{ op://Personal/Zoho MCP infraops/credential }}"`) is refused when the config loads, with or without OAuth, because codemode cannot tell which part of such a URL is the key; embed the reference instead, e.g. `url = "https://host/mcp/{{ op://Vault/Item/key }}"`. Log text is matched through nested escape layers (a client's `Debug` output escapes the JSON escapes of a response body), up to 4 passes. Only the configured template is ever shown (companion prompts name the reference, never the value), and the resolved URL is redacted from errors, `/healthz` and the daemon's logs. Whatever OAuth would store (credentials, pending state, the client registration) or print (the authorization link) is refused when it holds a key, and the link's `resource` parameter is left out only when it holds the key.
- Per tool: `policy` (`allow`, `ask`, `deny`) and, for `ask`, `grant` (`session` or `per_call`). A `session` grant is given to the calling client, not to one MCP session: it covers every running session of that client name for 15 or 60 minutes. Both have a server-level default: `policy` and `grant` under `[servers.<name>]` (the `grant` default is `session`).
- Servers that rename or add tools: set `grant = "per_call"` on the server and mark only the reads `grant = "session"`. A tool the server renames or adds then asks on every call instead of slipping under a session grant, and a renamed read keeps the server up: its setting is dropped, the daemon logs a warning, `/healthz` shows `unlisted_tools` with a count, and `codemode-mcp tools` names it. A setting that makes a tool stricter than the server defaults (`policy = "deny"`, or `per_call` under a `session` server grant) still refuses the whole server when the server stops listing that tool, since serving the renamed tool would drop the protection.
- The server is session-less: it issues no `mcp-session-id`, for any protocol version. Clients are told apart by the client name in the request `_meta`, the `initialize` handshake or the `user-agent` header. While `execute` or `wait` is waiting, it sends progress notifications every `limits.progress_interval_ms` (15000) to clients that sent a `progressToken`.
- Result types. A tool that declares no output schema returns a `JsonValue` that scripts read with the `json_*` accessors. Give it a type in the tool's table: `output = "text"` for prose or markdown (the script gets a `str`, never parsed), or `output_schema` with an inline JSON Schema table for JSON, e.g. `output_schema = { type = "object", required = ["id"], properties = { id = { type = "string" } } }`. An upstream-declared schema wins over `output_schema` unless the table also sets `force_output_schema = true`. Every result is checked against the schema, so write only fields the tool really returns and mark optional ones with a `required` list or a `["string", "null"]` type. Probe it first: `codemode-mcp exec` a script that prints `json.dumps(await server_tool(...))`.
- Check the result with `codemode-mcp tools` (connects, lists every tool with its status).

### Keep servers in a shared file

To keep the servers in a file you can share, such as one in a public dotfiles repository, list it in `include`
at the top of `config.toml`, before any table. The values only this Mac should have, such as `public_origin`,
`[secrets]` peers and personal `env` values, stay in `config.toml`:

```toml
include = ["~/code/dotfiles/config/codemode-mcp/servers.toml"]
public_origin = "https://mac.example.ts.net"

[servers.gmail.env]            # added to the shared server's env
USER_GOOGLE_EMAIL = "you@example.com"
```

- Paths start with `~/` or are relative to the directory `config.toml` sits in. When `config.toml` is a symlink,
  that is the link's directory, not its target's.
- An included file may hold only `[servers]`, and cannot include others. A file kept somewhere shared cannot add
  a companion, a phone, a `[companion]` section or any other setting. Its servers still run commands on this Mac,
  so include only files you control.
- Tables merge key by key, so `config.toml` can add keys to a server the shared file defines. A value set in both
  files refuses the config and names both files.
- Pairing and invites still append to `config.toml`, never to an included file.
- Included files are read when the config loads, so restart after editing one.

## Spokes: use the hub from other machines

The Mac you installed above is the hub. Another machine, a Linux box or another Mac, runs codemode-mcp as a
spoke: agents there connect to their own `http://127.0.0.1:7681/mcp`, see the hub's servers next to the
machine's own, and every approval and 1Password value is decided on the hub, with Touch ID at the hub Mac or a
passkey on the phone. Sign-ins and tokens stay on the hub.

Both machines must be on the same tailnet. The spoke reaches the hub at its MagicDNS name or tailnet IP on port
7681, not at the `tailscale serve` HTTPS address, which the hub refuses for these routes.

1. Install on the spoke. On x86_64 Linux, use the release, as on the Mac:

   ```sh
   curl -LSfs https://github.com/avencera/codemode-mcp/releases/latest/download/install.sh | sh
   ```

   On other Linux machines, which have no release, build from source:

   ```sh
   cargo build --release
   cargo install monty-runtime --version =1.1.0 --locked --root .tools
   ```

2. Write the spoke's config, naming the hub once:

   ```sh
   codemode-mcp config init --hub mac-mini     # or mac-mini:7681, or the tailnet IP
   ```

   Under `[hub]`, `servers = [...]` keeps only those hub servers and `exclude = [...]` leaves some out. Add the
   machine's own servers under `[servers.*]` as on the hub. A name a hub server already uses stops the daemon
   at startup with the name in the error; rename yours or exclude the hub's. The starter config also adds the
   `secrets` server, so agents on the spoke can write env files there.
3. Install the service: `codemode-mcp service install`, or `./target/release/codemode-mcp service install` after
   a source build. On Linux this writes the systemd user
   unit `~/.config/systemd/user/codemode-mcp.service` and starts it; logs go to
   `~/.local/state/codemode-mcp/logs/`. Enable lingering, or the service stops when you log out
   (`service install` warns when it is off):

   ```sh
   sudo loginctl enable-linger $USER
   ```

4. Trust it on the hub. The spoke's first start asks the hub, and the hub asks you: "Trust “ai5090” at
   100.x.y.z as a spoke?" by Touch ID at the Mac, or on the phone. The answer is kept: restarts and rebuilds
   that keep `~/.local/state/codemode-mcp/spoke.id` are not asked again. Until you answer, the spoke's log
   shows the request's link and confirmation code, and the spoke has only its own servers.
5. Connect the spoke's agents to `http://127.0.0.1:7681/mcp`, as on the hub.

What runs where:

- A hub server's tool runs on the hub, under the hub's policy; an `ask` call is approved there like a local
  one. The spoke never holds the hub's tokens.
- The spoke's own `ask` tools are approved on the hub too. Prompts read `ai5090 · <client> · <thread>` and
  name the tool as `ai5090:<server>.<tool>`, and client and session grants apply to that spoke only. A script waiting on one survives a restart of either
  machine.
- `write_env`, `find_references` and `codemode-mcp op inject`/`run`/`read` on the spoke put the values on the
  spoke; the hub reads and approves them, and its prompt shows where they go as `ai5090:<path>`.
- `{{ op://... }}` in a spoke server's own `env`, `headers` or `url` is approved once on the hub per server,
  and asked again when the server's command or destination changes. A server that starts before the spoke is
  trusted waits for the trust.
- Calendar, Reminders, Xcode and website sign-in stay on the hub Mac and reach spokes as hub tools, the
  `browser` server's `fill` and `handoff` included: a spoke's fill is checked against the hub's page and
  approved there like one made on the hub, and its script's time stops counting while a handoff waits on you.
  A spoke can also run browser sessions of its own; see "Browser sessions on a spoke" below.
- A browser session on the hub reaches spokes through agent-browser's own MCP server, one server per logged-in
  session, so an agent there drives only that profile:

  ```toml
  [servers.agent_browser_github]
  command = "/opt/homebrew/bin/agent-browser"
  args = ["mcp"]
  policy = "deny"
  env = { AGENT_BROWSER_SESSION = "github", AGENT_BROWSER_PROFILE = "/Users/you/.agent-browser/github" }

  [servers.agent_browser_github.arguments]
  session = "github"
  extraArgs = ["--engine", "chrome"]
  restore = false
  all = false
  path = "/Users/you/.agent-browser/screenshots/github.png"

  [servers.agent_browser_github.tools]
  agent_browser_snapshot.policy = "allow"
  agent_browser_open = { policy = "ask", grant = "per_call" }
  agent_browser_click = { policy = "ask", grant = "per_call" }
  # and so on: reading the open page allowed; opening a URL and page actions asked; the rest denied
  ```

  `arguments` are set on every call that takes them and replace any a script passes, so the server cannot be
  pointed at another session, given other browser flags, made to save state or close every session, or write
  a screenshot elsewhere. With `policy = "deny"`, every tool not listed, such as `agent_browser_eval`, cookies,
  flows and new tabs, is refused. A shared server would take any `session`, including ones logged in to
  accounts no agent may drive.
- `agent_browser_open` and `agent_browser_read` ask on every call. The browser opens `file://` URLs, so an
  allowed `open` would let a spoke read any file on the hub through the page's text, and `read` fetches any
  http URL it is given from the hub, local network included. agent-browser's `allowedDomains` would narrow
  both but cannot be used with a profile.

### Browser sessions on a spoke

A spoke can run agent-browser sessions of its own, in full Chrome on that machine, and sign them in and hand
them to your phone through the hub. 1Password, the approvals and the phones stay on the hub; the phone dials
the spoke itself to list and take over its sessions, so screen images do not go through the hub.

1. Install agent-browser and a Chrome it can launch on the spoke. Without root:

   ```sh
   npm install -g --prefix ~/.local agent-browser     # puts agent-browser in ~/.local/bin
   agent-browser install            # downloads Chrome for Testing into ~/.agent-browser/browsers
   ```

   Chrome stops with `No usable sandbox!` when it cannot make the user namespaces its sandbox needs, as in an
   LXC container, where an AppArmor profile allowing `userns` does not help. Install Chrome's setuid sandbox
   helper, as root, next to the Chrome it serves; do it again after `agent-browser install` brings a new
   Chrome, since each version has its own directory:

   ```sh
   dir=$(ls -d ~/.agent-browser/browsers/chrome-* | sort -V | tail -1)
   sudo install -o root -g root -m 4755 "$dir/chrome_sandbox" "$dir/chrome-sandbox"
   ```

   Don't pass `--no-sandbox` instead, which turns Chrome's sandbox off for every page. A missing `.so` file
   when Chrome starts means system libraries are missing, which `agent-browser install --with-deps` installs,
   also as root. Then check that a session starts and close it:

   ```sh
   agent-browser --session check open https://example.com --engine chrome && agent-browser --session check close
   ```
2. Add a `browser` server to the spoke's config, under a name no hub server uses, since the hub's `browser`
   server reaches the spoke as `browser` already:

   ```toml
   agent_browser_path = "/home/you/.local/bin/agent-browser"
   # Linux has no ~/.Trash, where Remove from the phone moves a profile otherwise;
   # the directory is made on first use
   browser_trash = "/home/you/.local/share/codemode-mcp/browser-trash"

   [hub]
   host = "mac-mini"
   # optional: a fixed address for the phone to dial, such as the spoke's tailnet IP
   browser_listen = "100.x.y.z:7682"
   # optional: seconds between reports to the hub, 1 to 30 (default 30)
   # browser_report_secs = 10

   [servers.code_browser]
   builtin = "browser"
   policy = "ask"
   tools.fill.grant = "per_call"
   tools.handoff.policy = "allow"
   ```

   The top-level keys must come before `[hub]`. agent-browser is also found in `~/.local/bin` without
   `agent_browser_path`, as on the hub.
3. Restart the spoke's daemon. Once the hub trusts it, the spoke reports its browser to the hub every
   `browser_report_secs` (30 seconds by default), and the app shows its sessions under **Browser on <name>** on
   the next refresh.

What changes for a spoke's sessions:

- Fills: the spoke checks its own page, then the hub finds the 1Password login as for its own sessions, while
  you are at the Mac or from your phone while you are away. The approval is asked on the hub in the hub's
  words, naming the spoke, such as `password into github.com (browser session github on ai5090) from
  GitHub (Personal)`, and every fill asks, whatever the spoke's config says. Only after you approve does the
  hub send the value to the spoke, once, for that fill; a one-time code is computed on the hub, so the seed
  never leaves it.
- Handoffs: the push reads `Session github on ai5090`, and **Take over** dials the spoke.
- **Fill from 1Password** in a takeover offers the hub's sealed copies, as on the hub. For a one-time code,
  from 1Password or typed or pasted into the code sheet, the phone sends the spoke only the current code it
  computed, never a seed.
- The phone must reach the spoke: on the tailnet, at the address `browser_listen` fixes, or through n0's
  relays when `[secrets] discovery` is on. A spoke the phone cannot dial in 8 seconds shows as unreachable
  in its section, and the other machines still list.
- The spoke admits only the phones paired with the hub, which the hub tells it each time the spoke reports.
  A phone paired on the hub is let in within one report, and a phone unpaired there loses the takeovers it
  has open on the spoke within one report. When three reports in a row go unanswered, such as while the hub
  is down, the spoke ends every takeover and lets no phone in until the hub answers again.

Manage spokes on the hub:

```sh
codemode-mcp spokes list                # id, name, version, address, when trusted and last seen
codemode-mcp spokes remove ai5090       # by name or id, as the user the daemon runs as
```

Trust is tied to the address the spoke was trusted at. A spoke that comes back at another tailnet address
(Tailscale reinstalled, a new node) asks to be trusted again, and the prompt says where it was trusted before.
If you refuse, the spoke stops asking until it restarts.

## Restarts and in-flight work

`service install`, `service restart`, a crash and a reboot all restart the daemon. State is in
`<state_dir>/codemode.sqlite` (default `~/.local/state/codemode-mcp/`) and needs no import: the daemon opens the
file the previous build wrote, in place, and adds its new tables on first start. There is no
`codemode.sqlite.imported-*` file and the old file is not moved or copied, so back it up before installing if you
want a way back (a build older than the schema refuses to open it).

What a restart does:

- The values the daemon read from 1Password for its servers carry over a clean stop. The stopping daemon seals
  them with AES-256-GCM under a new random key, writes the ciphertext to `<state_dir>/secrets.handoff` (mode
  0600) and keeps the key in the login keychain, where only the installed, signed binary reads it without a
  prompt. The next daemon opens both once and deletes both, and ignores a handoff more than 10 minutes old. A
  crash leaves nothing, so that daemon asks once. `service restart --fresh` drops the values first, so the next
  daemon reads each again, as after rotating a key. A daemon run from anything but the installed binary, or
  with `secrets.identity_file` set, keeps the key in `<state_dir>/secrets.handoff.key` instead. Values a program
  asked for with `codemode-mcp op` are never kept or handed over.
- A config value goes only to a server you approved it for, as that server stands. A server that is new, or
  whose `command`, `args`, `cwd`, `env`, `url`, `headers`, `client_id` or `client_secret` changed, is asked for
  once, cached value or not, restart or crash; changing a policy or tool setting asks nothing. At the gateway
  Mac a Touch ID prompt names the server first ("Give op://… to the server “name”, new or changed since it was
  last approved"), even while 1Password would answer without one; the phone and companion Macs ask as for any
  read. A Deny keeps it unapproved. The approvals sit in `<state_dir>/secrets.approved`, each signed with a key
  derived from the device trust key. Upgrading approves every server the config lists at that moment.
- Finished results stay available to `wait` for 30 minutes (`limits.result_ttl_secs`).
- Pending approvals stay pending; the phone link keeps working and the timer continues from the original
  deadline. An ntfy that had failed is sent again at boot.
- Executions waiting only on an approval resume once it is approved, denied or expired. Calls they make after
  that use the tools the restarted daemon has.
- On a normal stop (SIGTERM, which `service restart` sends) the daemon stops taking new executions, waits up to
  `limits.drain_secs` (default 20) for running scripts, parks the ones waiting on approval, and flushes the usage
  log. The plist `ExitTimeOut` is set to the drain plus 30 seconds when you run `service install`, so rerun it
  after changing `drain_secs`; `serve` logs a warning at start when the installed plist allows less than the
  drain plus 10 seconds.
- A script still running after the drain, or running when the daemon died, ends as `interrupted`. `wait` says so
  and lists the upstream calls that finished. Writes may have happened: check before running it again.
- Anything that touched a sensitive server (1Password) is not written to disk. After a restart `wait` reports it
  as `interrupted`, its approval page shows the request as withdrawn, and the script has to be run again. Grants
  survive.
- Enrollment links and passkey removals waiting on approval survive too.
- Only one daemon can run on a state directory: a second `codemode-mcp serve` exits at once with "another
  daemon owns <dir>" and changes nothing. A CLI command (`exec`, `stats`, `review`, `passkey list`) works beside
  the running daemon.
- A kill with SIGKILL, or a power loss, also drops the last usage-log lines that were not yet flushed.

## Read the usage review

```sh
codemode-mcp stats --since 7d
codemode-mcp review --since 7d --out review.md
```

The review lists the most common error fingerprints with an example, the runs that struggled most (a run is an MCP session, or for session-less clients one client's calls with gaps under 10 minutes, so approximate),
hallucinated tool names, scripts that called tools they never described, type strictness, and approval timings.
Use it to fix the agent directions or the stubs. `/stats` on the main listener shows the same numbers as `stats`.

The "Type strictness" section ends with a verdict line:

- `Looks too loose` names the signal: probe executes, runtime errors typing should have caught, or scripts
  parsing JSON text. Look at the untyped-tool ranking in the section and add `output` / `output_schema` overrides for the
  top tools.
- `Looks too strict` names a rule whose errors the next execute did not fix, runs abandoned after a type error, or
  a tool whose results keep failing their schema (`output_mismatch`: loosen or fix that `output_schema`, or use
  `output = "text"`).
- `Mixed` means both; fix the schema mismatches first, since they hide the rest.
- Act on a signal that holds across two reviews; the thresholds are in `docs/design.md`.

## Troubleshoot

- Logs: `~/.local/state/codemode-mcp/logs/codemode-mcp.err.log` (set `RUST_LOG=debug` in the plist's
  environment for more).
- `service status` says not loaded: `service install` again; `launchctl print gui/$(id -u)/dev.praveen.codemode-mcp`
  shows launchd's view.
- An upstream is `unavailable`: `codemode-mcp tools` prints the local error. For stdio servers check the command
  path; launchd's PATH is `~/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`.
- `ask` calls are refused at once: no notifier (add `[notify.ntfy]`) or no passkey (enroll one).
- An approval link does not open on the phone: check `tailscale serve status` and `public_origin`.
- A server is `unavailable` with `configuration` and the log says `tools` tightens tools the server does not
  list: a setting that makes a tool stricter names a tool the server now lists under another name, as when Zoho
  renamed `ZohoMail_sendEmail` to `ZohoMail_send_mail`. Rename the setting and restart; until then none of its
  tools run. To stop a rename from taking the server down, set the server's `grant = "per_call"` and mark the
  reads `session` instead (see Add a server).
- `/healthz` shows `unlisted_tools` for a connected server: settings that only loosen a tool or set its output
  name tools the server no longer lists, so the tools it lists under the new names use the server defaults (they
  ask every call only when those are `ask` with `grant = "per_call"`). `codemode-mcp tools` names them; rename
  the settings.
- A Zoho (or other key-in-the-URL) server answers HTTP 400 or shows `configuration` with "is a whole URL": the
  value read for the key is the item's whole URL, usually pasted or AutoFilled on the phone, where AutoFill fills
  the item's password. The daemon drops it and asks again on the next attempt; paste only the key field.
- Requests go to the phone while you are at the Mac: the log says why (`macOS authentication policy is not available`,
  `Mac notification failed`). The daemon must run as a LaunchAgent in your login session to see the screen.
- Monty worker not found: `service install` again, or set `worker_path`.
- A spoke has only its own servers: its log says why. "waiting for the owner to trust this spoke" means the
  request is still open on the hub; "the hub answers only Tailscale peers" means `[hub] host` is not the hub's
  tailnet name or IP; "the hub refused to trust this spoke" means restart it to ask again. `spokes list` on the
  hub shows whether it is trusted, and from where.
- On Linux, `systemctl --user status codemode-mcp` shows systemd's view, and the service stopping at logout
  means lingering is off.
- A calendar or reminders tool says macOS denied access, or is asking: see Calendar and Reminders access.
- An Xcode tool says the agent isn't approved: see Xcode access.

## Uninstall

```sh
codemode-mcp service uninstall --dry-run
codemode-mcp service uninstall
```

This unloads the service and removes the plist. State (`~/.local/state/codemode-mcp`), the config and the
installed binary, the `cmcp` link and the worker stay; delete them by hand if wanted. Remove the agents' `codemode` MCP entries and
`tailscale serve --https=8443 off` as well.
