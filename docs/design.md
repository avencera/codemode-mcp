# codemode-mcp design

An always-on local daemon that aggregates upstream MCP servers behind a Code
Mode surface. Agents (Claude Code, Codex, OpenCode) connect to one MCP
endpoint, discover tools by search, and run short Python scripts that call
many tools in one round trip. Tool definitions never enter the agent's
context unless it asks for them

## Goals

- One MCP endpoint for every agent on this Mac, reachable over LAN and Tailscale
- The same servers, sign-ins and approvals on the owner's other machines, through this Mac as their hub
- Add upstream MCPs (including our own) without growing agent context
- Scripts are type-checked against tool signatures before they run
- Sensitive tool calls (1Password) pause for approval from a phone, protected by a passkey
- Survive agent-side MCP tool-call timeouts and daemon restarts during approvals

## Non-goals (v1)

- Authenticating agents to the endpoint: LAN and tailnet are the trust boundary. Machines are another matter:
  a spoke is trusted by the owner, once, at its tailnet address (see Hub and spokes)
- Running one machine's scripts on another: a spoke runs its own scripts in its own sandbox, and only single
  tool calls cross to the hub
- Waking agent sessions when an execution finishes (`homebased message send` is a later option)

## Components

```text
agents ──Streamable HTTP /mcp──▶ server (axum + rmcp)
                                   │
              ┌────────────────────┼─────────────────────┐
              ▼                    ▼                     ▼
          catalog             executor               approvals
   (index, search,      (monty-pool workers,    (policy, ntfy push,
    Python stubs)        type check, limits,      passkey web page,
              │           snapshots)              grants)
              ▼                    │
          upstreams ◀──────────────┘
   (rmcp clients: stdio, HTTP, HTTP+OAuth, HTTP with caller-token passthrough)
```

### Upstreams

rmcp 3.x clients, one long-lived connection per configured server

| Kind | Example | Notes |
|---|---|---|
| stdio | `1password-mcp`, `xcrun mcpbridge`, our own MCPs (`codemode-mcp adapter calendar`, `reminders`, `superalert`) | child process supervised by the daemon; restart with backoff |
| HTTP | `openaiDeveloperDocs` | plain Streamable HTTP |
| HTTP + OAuth | any `url` server with `oauth = true` | rmcp `AuthorizationManager` with SQLite-backed credential and state stores; the browser redirect lands on `/oauth/callback/<server>` on `public_origin` or the admin listener (see OAuth) |
| HTTP, caller auth | T3 Code (`127.0.0.1:3773/mcp`) | deferred; see T3 Code |

A stdio server with `lazy = true` is for tools used now and then (Blender, video, diagrams): no process runs
until a script calls one of its tools, and after `idle_secs` (default 600) with no call in flight the daemon
closes the connection, which kills the process, and shows it as `idle`. Its tools stay in the catalog from the
cached tool list, so search and describe work while it sleeps, and the approval check lets calls through. The
first call wakes it and waits up to 3 minutes for the connect (including any 1Password prompt); a failed start
fails that call, and the next call tries again, with no background retries. Without a cached tool list (the very
first boot) it connects at once to learn its tools, then idles like any other quiet spell. Instructions the
server sends are learned on its first connect of each daemon run. A lazy server runs in its own process group,
and when its connection ends the daemon kills the group, so children a launcher such as `uvx` or `npx` left
behind go too; other servers stay in the daemon's group, which launchd ends with it. The idle stop takes the
connection under the same lock calls use to register, so a call either keeps the server up or waits for a fresh
start, never a connection that is shutting down. If the daemon itself is killed, a lazy server's group is not
in launchd's reach and relies on stdin closing to exit

Upstream calls use `PeerRequestOptions::with_timeout` so a timeout sends
`notifications/cancelled`; an outer `tokio::time::timeout` would not.
Calls are never retried automatically, since upstream tools may not be
idempotent. `tools/list_changed` refreshes the catalog

### Catalog

- Tools are namespaced by server: `openai_docs.search_openai_docs`, `onepassword.list_environments`
- Each server becomes a Python host module with a generated `.pyi` stub:
  JSON Schema → `TypedDict` inputs and results, `async def` functions, docstrings from tool descriptions. No
  function returns `Any`: a tool with an output schema returns the generated type, any other returns `JsonValue`
  (see Type strictness). `describe_tools` declares each shared `TypedDict` once
- Search ranks over name, description and parameter names (BM25 is enough at this scale)

### Executor

- Language: typed Python restricted to simple constructs Monty supports, run by pydantic/monty (`monty-pool` worker subprocesses)
- Agent directions (server instructions, `execute` description, `describe_tools` header) share one text: annotate types, await tools with keyword arguments, use `asyncio.gather` for concurrency, stdlib subset only, no inheritance/generators/`match`/custom exceptions, last expression is the JSON result
- Type checking with the bundled `ty` against the generated stubs; type errors are returned to the agent as-is
- Limits per execution: memory, wall-clock budget excluding time spent waiting for approval, max suspensions
- Tool calls inside a script run concurrently through `asyncio.gather`
- Scripts that use `Any`, `cast`, `json.loads` or a `# type: ignore` / `# ty: ignore` comment are refused before `ty` runs (see Type strictness)
- Every session is fed the JSON accessors (`src/json_access.rs`) as its own snippet, type check skipped, before the
  script, so the script's line numbers stay its own. They are Python rather than host functions: a host call is a
  suspension and a worker round trip, and a loop over a few hundred rows would spend `max_suspensions` (1000). No
  tool may take an accessor's name; one that would is renamed like any other collision
- `from typing import JsonValue` is blanked before the check (`src/script_fixes.rs`): the name is predefined, and the
  import otherwise failed both the checker and the sandbox. Blanking keeps lines, columns and continuation
  backslashes, a statement left empty becomes `pass`, and approval pages and the log keep the agent's own text
- A tool result is validated against the tool's effective output schema before the script sees it; a mismatch
  raises `RuntimeError` naming the tool, the JSON path and the expected and actual type, and the upstream call is
  logged as `output_mismatch`
- Upstream results are measured (depth, element count, bytes; `limits.max_tool_result_bytes`, default 4 MiB) before they are converted into Python values; an oversized result raises `ValueError` at the call site
- The host parses scripts itself (bans, review heuristics), so a script is capped at `limits.max_script_bytes` (default 64 KiB) and parsed on a thread with a 256 MiB virtual stack: deep nesting such as `1+1+…` otherwise overflows a tokio worker stack and aborts the daemon. The output schema check visits at most 100,000 schema nodes per result, because self-referring `anyOf` branches multiply
- While an execution waits only on approvals, its session is dumped (`Checkout::dump`), sealed with HMAC-SHA256 under a per-install key (`<state_dir>/snapshot.key`, mode 0600), the worker and its slot are released, and on the decision the dump is verified and restored on a fresh worker (see Approvals)

### Approvals

- Policy per tool: `allow`, `ask`, or `deny`, with server-level defaults (1Password: `ask`)
- Grant mode per `ask` tool: `session` (default, name kept for existing configs) or `per_call`, with a
  server-level default (`grant` under `[servers.<s>]`). A server whose tools change without notice, such as Zoho,
  should default to `per_call` and list its reads as `session`, so a tool it renames or adds asks on every call
  instead of running under a session grant. A session grant
  (15 or 60 min) is keyed by (app session hash, server), see App sessions. It covers every `session`-grant tool
  of that server for later calls that carry the same session, and also answers that session's other pending
  requests for such tools. It is allowed for any caller, local or proxied, because the unguessable token is the
  credential. A client grant (15 or 60 min, keyed by client name and server) is the fallback for calls that did
  not pass a valid session: it covers every connection of the same client name (see Protocol versions) and needs
  a direct local caller: a request from a non-loopback peer, or carrying any proxy header, never matches a client
  grant and cannot create one. A caller that sent no client name cannot get a client grant. `per_call` tools ask
  on every call and refuse both kinds of grant
- Batches: a `per_call` request waits 250 ms before it is announced, and the `per_call` requests of the same
  execution made meanwhile (the calls of one `asyncio.gather`) join it. The batch is announced once: one push
  titled with every tool and its count (`fixture.add ×2, fixture.json_text`), one Touch ID prompt, one page.
  Approving once or denying answers every request in it; each keeps its own row, with the first request as
  `approved_by`. A batch closes when it is announced, its page renders or it is decided, so a decision never
  covers a call the owner was not shown; a later call starts a new batch. Calls awaited one after another ask
  one by one. Membership is stored in each request's payload, so restored requests still share one page, but
  batches are not reopened after a restart. Agents learn this from the docstring `describe_tools` shows for
  each `ask` tool: it says the tool needs approval, and for `per_call` tools, to start several calls together
  with `asyncio.gather`. The note stays out of search text. The server instructions say the same in general
- An `ask` call needs a notifier and at least one enrolled passkey; otherwise it is refused at once
  (`no passkey enrolled; run \`codemode-mcp passkey enroll --label NAME\``)
- On an `ask` call the gateway creates a pending request (random 128-bit id) and sends an ntfy notification:
  title `codemode: <client> wants <server>.<tool>`, high priority, click URL `<public_origin>/approve/<id>`.
  Arguments never go into the notification
- While the owner is at the Mac (screen unlocked, keyboard or mouse input within `notify.mac.idle_secs`, 300;
  read through CoreGraphics), a tool call is asked there first and the ntfy push waits
  `notify.mac.escalate_after_secs` (60), going out only if the request is still pending. Presence is checked
  again every 2 seconds while it waits, so a locked screen or an idle owner sends the push at once. The Mac
  shows a LocalAuthentication prompt — Touch ID or Apple Watch first (no password button while biometrics or a
  Watch work), then Apple Watch alone, falling back to the macOS password (`DeviceOwnerAuthentication`) when
  biometrics and Watch are locked out or unavailable (which also clears `BiometryLockout` and works on a Mac
  without a Touch ID sensor or in clamshell mode) — naming the call, what approving grants, the client, and the
  `thread` and `reason` the agent passed to `execute` (optional, cut at
  60 and 160 characters, persisted with the request but never logged). The approval grants the
  longest grant of the narrowest kind allowed: a 60 minute session grant, else a 60 minute client grant, else
  once, so `per_call` tools are approved once. Agent-chosen text (client name, thread, reason) is quoted with
  quotes escaped, and line breaks, Unicode line separators, invisible and direction-changing characters are
  replaced, so none of it can pass for the daemon's own wording; the tool and grant come from the daemon. The
  prompt's other button, "Open Page", opens the approval page in the default browser for other choices and
  starts the push delay over. A prompt the system takes down (the screen locked) sends the push at once, and
  one still up when the request is decided elsewhere is taken down. Prompts show one at a time, a second apart
  however the previous one ended, so a touch meant for one cannot land on the next. When Mac authentication is
  unavailable or `notify.mac.touch_id = false`, the Mac shows a notification through
  `terminal-notifier` whose click opens the page. Presence only picks where the request appears first:
  approval still takes owner authentication on the Mac or a passkey assertion. Admin requests never offer Touch ID; on the Mac
  they show the notification and the push goes out at once. `notify.mac.enabled = false` asks on the phone only
- `GET /approve/{id}` (server-rendered, mobile layout, all agent-supplied text escaped, strict CSP) shows the
  client, `server.tool`, pretty-printed arguments, the script and the time left; for a batch, each call's
  arguments under `<n> of <total>: server.tool`, with "Approve all <total>" and "Deny all <total>". Buttons: Approve once;
  "Approve this session for 15 / 60 min" (only for `session` tools; every MCP call has a session) and, for a
  call that did not pass a valid session from a named, direct local client, also "Approve <client title or name>
  for 15 / 60 min" with a line saying the grant covers every running session of that client; a proxied or remote
  request is never offered the client grant, and the page says why. The server refuses a choice the page did not
  offer (`session15`, `session60`, `client15`, `client60`); Deny
- Approving takes a passkey assertion (webauthn-rs 0.6.1-dev, which uses RustCrypto, not
  OpenSSL): `POST /approve/{id}/options` binds the choice to a server-side ceremony (random id, 5 min TTL, stored in the database and bound to the approval id and the choice, never sent to the browser), then `POST /approve/{id}/confirm`
  verifies the assertion and applies that choice. Deny (`POST /approve/{id}/deny`) needs no passkey. All POSTs
  take JSON bodies, which keeps cross-site form posts out. `assets/webauthn.js` is the only script (no build step)
- The relying party id is the host of `public_origin` (when unset, `http://localhost:<listen port>`); `Passkey`
  JSON is stored in SQLite and its counter updated after each assertion
- Pending requests are denied automatically after `approvals.timeout_secs` (600). Deny and expiry raise
  `PermissionError` at the call site; the agent directions tell scripts to catch it as `except OSError`, because
  Monty's type stubs do not define `PermissionError`
- While a call waits, the execution's wall-clock budget is paused, and `execute`/`wait` answer
  `{status: "pending", execution_id, approval_url, waiting_for: "<server>.<tool>", message}`
- Approval-gated calls are always answered with `ResumeValue::Future`, even when awaited directly, so the session
  reaches `ResolveFutures` with the gated call ids pending. When nothing but approvals is outstanding the session is
  dumped, sealed, and the worker returned; on the decision the dump is verified, restored on a fresh checkout,
  and the restored `ResolveFutures` pending ids must equal the ids recorded at the dump. If the dump fails the worker
  is held for the wait instead (Monty's own duration limits count execution time only, so holding costs no budget).
  Evidence: monty `ReplResolveFutures` serializes `pending_call_ids` (monty-1.1.0 `src/repl.rs:978-992`),
  `Checkout::dump` works at any suspension (monty-pool-1.1.0 `src/checkout.rs:1162-1176`), `restore` re-announces
  the suspension (`src/checkout.rs:779-812`), and the integration test
  `approval_waits_release_the_worker_and_pause_the_budget` runs a second script on the only worker while the first waits
- Dumps are written to the database when a session parks, so a daemon restart mid-approval does not lose the execution (see Durability); only sensitive executions are withdrawn
- `codemode-mcp passkey enroll --label NAME` asks the daemon's admin listener for a one-time enrollment link
  (`<public_origin>/enroll/<token>`, 10 min); the page registers a passkey under that label.
  With no passkey enrolled the link works at once (and stops working as soon as any passkey exists, so a
  link minted before the owner enrolled cannot add a second one). With one or more passkeys, the link only
  becomes usable after an `admin` approval, "Enroll a new passkey named …", is approved with an existing
  passkey on the same approval page; denial or expiry kills the link, and approval restarts its 10 minutes
- `passkey remove <id>` creates an `admin` approval, "Remove the passkey named …", and the daemon removes the
  passkey only once an existing passkey approves it. The last passkey cannot be removed (409), because zero
  passkeys would reopen first enrollment to any local caller; enroll a replacement first. `passkey list` reads the
  database directly
- Every enrollment request and every removal request sends an ntfy notification (urgent priority), so an
  unexpected one shows up on the phone. Admin requests carry a confirmation code of three BIP39 words that the CLI
  prints and the page and notification repeat, labels may not contain quotes, and a removal is pinned to the
  passkey's enrollment time so a reused row id cannot be hit. The CLI warns when no notifier is configured.
  Agent `notify` titles are prefixed `agent:` so they cannot pass for these The first-passkey notification carries no link, because the
  enrollment link is a capability. Admin approvals offer only Approve and Deny, never client grants
- An ntfy token configured for a plain `http://` server logs a warning at startup

### 1Password warm-up

The daemon keeps one `1password-mcp` connection open. `codemode-mcp op warm [--server NAME]` asks the
daemon's admin listener to run the server's configured warm calls directly on the upstream, bypassing
approvals because the admin listener only answers loopback peers on the Mac:

```toml
[servers.onepassword.warm]
calls = [{ tool = "authenticate" }, { tool = "list_environments" }]
```

Each call prints `ok (<n> bytes of output, not shown)` or a failure category; results are never printed.
The CLI warns that the 1Password app on the Mac may show prompts to accept. Agent calls then only need the
phone passkey approval. Unconfirmed: whether a 1Password lock ends the MCP session

### Program reads (`src/companion/program.rs`, `src/op.rs`)

`codemode-mcp op read`, `op inject` and `op run` give 1Password values to a program on the gateway Mac,
approved wherever the owner is

- `POST /admin/op/read` (owner proof required, since the answer holds values) takes 1 to 20 targets, a
  reason, an optional destination and an optional `keep_secs`. A target is an `op://` reference or a
  description (one line, at most 80 characters). The reason is cut to one line of 160 characters and quoted in
  every prompt as the program's claim. The destination (one line, at most 256 characters) is the absolute path
  of the file the values go to, or `the environment of <command>` for `op run`, and every prompt names it in
  full
- The race holds the grace sender itself, so a local read that succeeds within the grace never releases the
  other devices, and the losing sources are dropped before the values are sealed to phones
- Only the daemon takes over and hands off the restart secrets; a one-off run (`tools`, `exec`) leaves them
- Sources: the gateway Mac while `Mac::present` says the owner is there and Touch ID is on, every companion Mac,
  and every phone. Companion Macs and phones wait `PHONE_GRACE` (5 s) while the gateway Mac is asked. The first
  source to send every value wins and the rest are dropped, which takes their prompts down. A `denied` answer
  takes only its own source out, like any other failure, so the owner can turn a prompt down on one device and
  approve on another; a Deny at the gateway Mac also ends the grace, so the others are asked at once. With nobody
  approving, the read is `denied` when any source denied it and failed otherwise, naming what each said. Finds
  race the same way (`first_answer` in `src/companion/program.rs`). The whole read gives up after `ASK_TIMEOUT`
  plus the grace
- The gateway Mac never runs `op` for a program without its own Touch ID prompt first. 1Password's prompt names
  no item, and one approval lets `op` read anything for about ten minutes, so without the codemode prompt a
  program could read silently after any earlier approval. A companion Mac and a phone hold the same rule for
  every read
- The config cache is neither read nor filled. Values read for references are sealed to every phone
  afterwards, as for config reads
- Keep grants: with `keep_secs` (clamped to 1 s to 60 min) every prompt ends `and again without asking for N
  min` (`for the same destination` when there is one), and the values are held in `OnePassword.kept` under
  (destination, reference) until then. A later program read with the same destination whose targets are all
  references held for it is answered without asking anyone; any other destination asks. `forget()` clears
  them and bumps a counter, so a read approved after the forget began keeps nothing, and the restart handoff
  never carries them. A destination longer than 256 characters, holding a control character, or starting or
  ending with whitespace is refused, never cut or trimmed, and `op inject` / `op read --out-file` name the file
  with its directory resolved. `op run` refuses a quoted command line over 200 characters or spanning lines
  rather than eliding its middle, and the phone shows the destination whole
- Every codemode-mcp process sets its soft `RLIMIT_CORE` to 0 at start, since the daemon and the `op`
  commands hold values in memory; the hard limit stays, so a command `op run` starts may raise its own
- A batch holding one description goes to the phones as before and to the Macs as a find for it (see the
  find below), since a Mac prompt has no text field. A Mac that wins answers `ProgramRead::Found`, nothing is
  read, and the CLI prints the matches on stderr and exits 3 (`write_env` answers `found`), so the program runs again
  with the reference it picks and that read names the item. A batch holding several descriptions goes to phones
  only, since each would need its own search prompt
- Wire: a companion Mac gets `{"program_read": {references, reason, destination, keep_secs}}` and answers
  `{"values": [...]}` in order. A phone gets `{"program_read": {id, items, reason, destination, keep_secs,
  expires_in_ms}}` on the
  stream a single read would use, with each item a reference and its sealed copy or a description, and answers
  the same way. The push says `kind = "program"` and carries a one-line `summary` instead of `reference`. A
  companion or app from before program reads cannot parse the request: a Mac answers `malformed request`, an
  app closes the stream without an answer, and the gateway reports that it needs updating. There is no fallback
  to per-value reads
- Sealed items open together with one Face ID on the phone; items without a copy, and descriptions, take an
  entered value. Any item entered, by reference or description, may take a file instead: the app's share
  extension (`ios/CompanionShare`) keeps what 1Password's share sheet hands it in the app group's `Inbox` with
  complete file protection, and the app attaches the newest file shared since the owner tapped Attach on an
  item to that item; with no tap, only a lone empty described item takes it, since most references are text. It goes to the core as `EnteredValue::File`, at most `MAX_FILE_BYTES` (44 KiB, so the base64
  answer fits `MAX_BODY_BYTES`), and to the gateway as a `ProgramValue`, as base64 unless it is UTF-8. Inbox
  files are deleted once sent or when their read ends; a file no read took is deleted once older than 300 s,
  the next time the app opens or the extension runs. A Mac's find that matches nothing fails that Mac's
  answer rather than winning, so the phones can still answer
- CLI: values come back to the CLI, which fills the template or environment. `op inject` and `op read
  --out-file` write through a new file created with the mode (0600 by default) and renamed into place, and
  refuse an existing file without `--force` before asking anyone. `op run` passes values in the child's
  environment only and, unless `--no-masking`, masks its stdout and stderr as they stream (`op::Masker`: each
  value of 3 or more characters and each line of a multi-line one, holding back only a tail that could still
  grow into a value). It forwards SIGINT, SIGTERM and SIGHUP to the command and exits with its code, or 128
  plus the signal. Without `--force` the file is linked into place, which fails on a file that appeared while
  the owner was approving. References are deduplicated, so a template asks once per item
- A find (`op find`, `/admin/op/find`, `find_references`; `src/companion/find.rs`) is raced like a program read
  between this Mac, after its own Touch ID prompt, and the companion Macs, sent as `{"find": {"query",
  "also", "reason"}}`. A companion from before finds answers `malformed request`. Phones are not asked, and a find
  no Mac answers within `FIND_WAIT` (30 s, not `ASK_TIMEOUT`) fails with `PHONE_HINT`, since a companion Mac is
  asked whether or not the owner is at it. A find with a destination (`op find --out-file`, `find_references`
  with `env_file` and `var`) is not a find on the daemon: it is a program read of one `Describe` target, so the
  phone answers it with an entered value and a Mac with its matches. Finds
  with the same cleaned reason that arrive within 250 ms of the first join one batch of up to 8 queries
  (`FindBatches`, keyed by reason so an unrelated program's find never shares an approval or a Deny), asked
  on its own task so a caller that gives up cannot strand the rest; the batch is dropped once every caller
  has. `op find --also` sends each query as its own `/admin/op/find` request at once, so the batch joins them.
  An approved batch's answers are kept for 10 minutes in `KeptValues::finds`, by batch key and query, and a
  later find with both the same is answered from there without asking; a forget clears them, and a batch
  approved while a forget ran keeps nothing. On a hub, batches and kept answers are keyed by the spoke's ID as
  well as the reason (`FindAsk::scope`), so neither a local program nor another spoke can join a spoke's batch
  or get its kept answers by claiming its reason One prompt quotes every query; a companion answers `{"found_each": [...]}`, one `Found` per query in
  order, and one from before batches, which ignores `also` and answers `found`, is reported as needing an
  update. The Mac lists items once per batch and opens an item two queries match once The Mac that
  answers runs `op item list --format json`, which holds no values, and scores items by how many query words
  appear in their title, vault, tags or category. It opens only the 10 best with `op item get --format json`
  and copies nothing out of that JSON beyond each field's `reference`, label, type and section, and each
  file's name, building a file's reference as `op://vault/item/[section/]file`, with an ID in place of any name
  that has characters a reference cannot hold (`src/secrets/find.rs`). Items that do not fit `MAX_BODY_BYTES`
  are dropped from the end and counted in `more`
- A program read's values are bytes (`ProgramValue`). On the wire and in the admin answer, text stays a JSON
  string, so peers from before keep working, and anything else goes as `{"base64": "..."}`, which those peers
  reject as a malformed answer instead of misreading it. Only `op read` takes a binary value, written as is with no
  newline added. Templates, env files, environments and the JSON object of several references take text only, and
  gateway config reads go through `read_local_text`. A binary value is never sealed to phones, because the app
  answers with text, and reading one drops any copy the phones hold for that reference, such as text once entered
  on the phone for a file by mistake
- `op read` with several references prints a JSON object of each reference and its value. `--keep` takes `90s`,
  `15m`, `1h` or bare minutes, at most 60 minutes, and is checked before anyone is asked
- The `secrets` builtin (`src/env_files.rs`) serves `write_env(path, vars, reason, keep_minutes)` in process,
  like `logins`. It checks the path before asking: absolute, named `.env`, `.env.<name>` or `<name>.env`, in a
  directory that exists, not an example or template (`example`, `sample`, `template`, `dist` or `tpl` as a
  dot-separated part), and, when it exists, a regular file after following links, whose canonical path is the
  destination shown. Every value must be one whole `op://` reference, so the file holds nothing the prompt did
  not show. It reads through `read_for_program`, adds the values to the redactor, then, holding a
  process-wide lock, reads the file again (the approval may have taken minutes), replaces the named variables'
  lines (keeping what precedes the name, such as a BOM or `export`, dropping later duplicates and the rest of a
  multi-line quoted value, never reading a line inside a quoted value as a variable), appends the rest with the
  file's own line ending and writes through `op::write_private`, with mode 0600, or, when the existing file gave others
  none, is owned by the daemon's user and is not in a catch-all group (`staff`, `everyone`, `users`), its
  group bits with its group set on the new file by `fchown` (dropped if that fails; on macOS a new
  file's group, staff, holds every user). Cancelling the MCP request drops the read, taking its prompts down,
  and is checked again before the write Values outside `[A-Za-z0-9_-.:/+=@,%]`, or starting with `=`, are single-quoted, since a
  shell expands `~` in an assignment and zsh a leading `=`; a line break or a single quote is refused. The answer holds the path, the replaced and added names and the approving
  device. The device prompt is the approval, so config validation refuses `policy = "ask"` on `write_env`, and
  the server's call timeout is at least `ASK_TIMEOUT` plus 30 s so a late approval still writes
- Agents learn the tools from the server instructions and from a note on `search_tools` results for queries
  about 1Password or secrets: name the env file (asking the user when unclear) and use `write_env` or `op
  inject`, never fetch a value; `op run` is the opt-in for high-severity secrets, and `op read` the last
  resort
- A server with `needs_owner_here = true` (1Password Environments) has its calls refused before approval while
  the owner is away, with a message pointing to these commands

### Program writes (`src/companion/write.rs`, `src/secrets/write.rs`)

`codemode-mcp op write` hands values a program holds back to 1Password, such as an OAuth refresh token the
provider rotated on use, without an agent, an argument list or a file ever holding them. It is a CLI for
programs only; agents get no tool for it, and the server instructions tell them a program that rotates a
credential writes it back this way

- This reverses the rule that a companion only creates and never overwrites: a write sets existing fields, adds
  missing ones and creates a missing item. 1Password's item history keeps each overwritten value, so an
  overwrite can be undone there. `companion create` itself still refuses an existing title
- `POST /admin/op/write` (owner proof, since the body holds values and the route changes 1Password) takes 1 to
  `MAX_WRITE_ITEMS` (10) `{reference, value}` pairs, a required reason and an optional companion. The CLI reads
  one value from stdin minus one trailing newline, or with `--json` an object of references to strings, refusing a
  repeated key, a non-string value and anything over `MAX_BODY_BYTES`; serde's messages are not shown for input
  that is not an object, since they could quote a value. The admin and hub routes likewise answer a body they
  cannot read with a fixed `invalid` message and the extractor's status, never the extractor's text. A value is
  never taken from argv or the environment, and output and errors name references only
- Parse, don't validate: the pairs become `Writes` once, at the admin route, the hub route and the companion. Each
  reference is a `WriteTarget` (`op://vault/item/[section/]field`, every part `is_item_name`, so no `?` attribute
  query, `$`, leading `-` or lookalike character, and the reference reads back exactly what was written); values
  are non-empty UTF-8 within `MAX_ITEM_VALUE_JSON_BYTES` each, a field named twice (ignoring case) is refused, and
  the whole batch must fit one companion request with room for the reason
- Sources: this Mac while `Mac::present`, Touch ID is on and `[secrets] write_vaults` lists every vault in the
  batch; every companion Mac after `PHONE_GRACE`, or at once, as for program reads. Phones are never asked: iOS
  1Password has no write API. `companion` names one companion and skips this Mac. With this Mac out and no
  companion, the write fails at once naming why, asking nobody. Each companion refuses vaults missing from its own
  `[companion] write_vaults` as `not_allowed` before any prompt. The first Mac to write everything wins; a Deny
  takes only its Mac out; with no winner the result is unconfirmed if any Mac may have written, else denied if
  any denied, else failed, naming what each said
- Prompt (Touch ID, other button Deny, one per batch): `write N values from a program on <place> into
  1Password, overwriting what is there and adding what is missing: <every reference>, for "<reason>"`. No
  approval is reused; there is no keep window for writes. A spoke's reason is quoted as `<spoke>: <reason>`
- Write path on the Mac that runs `op` (`OnePassword::write_local`): writes are grouped by vault and item without
  regard to case, and every item is resolved and checked before any is written. `op item list --vault V --format
  json --include-archive` (no values) finds the items whose title matches without regard to case, or whose id
  matches exactly: none means create, several are refused, archived ones included, and one that the same list
  without `--include-archive` leaves out is archived and refused. A name shaped like an id
  (`secrets::looks_like_id`, 26 lowercase letters and digits) that matches nothing is refused rather than created.
  A vault must be named by its name, never an id, so the allowlist and the batch's checks see each vault one way. Two groups
  that resolve to one item (its title and its id) are refused, since each would edit a copy fetched before the
  other's edit. One is fetched with `op item get ID --vault V --format json`; an item whose JSON names a passkey
  anywhere (a key containing `passkey`, or a `type`, `category` or `purpose` of that kind) is refused, since `op
  item edit --help` (op 2.42) says a JSON template overwrites passkeys. How `op item get` shows a passkey is
  unconfirmed, so every `LOGIN` and `PASSKEY` item is refused as well, whatever its JSON shows. An item with
  `files` or of category `DOCUMENT` is edited only behind two checks (`secrets/write/kept.rs`), below.
  Each field is then set in the JSON: a label matching without regard to case or an id matching exactly, in the
  named section (matched the same way) or, without one, in any section; several matches are refused. `Writes`
  refuses two references to one field name of an item whatever their sections (`Item/token` and
  `Item/OAuth/token` may be one field, and when they are two, the first no longer reads back one value), and
  `plan_edit` refuses two references that still land on one field. Items are told apart by id, so naming a vault
  by its name and by its id still finds one item. A set field keeps its type and loses
  `entropy` and `password_details`, which 1Password works out again. A missing field is added as `CONCEALED`, with
  its label as id unless taken, in the named section, which is created with its label as id when missing. The
  edited JSON goes to `op item edit ID --vault V` on stdin (`secrets/spawn.rs`), and a missing item to `op item
  create --vault V --format json -` as an `API_CREDENTIAL` template, confirmed by the id in its answer. Failures
  forward one line of `op`'s stderr with every value of the batch and every field value of the item (and their
  JSON-escaped forms) replaced with `[redacted]`, longest first. The item JSON is held in `Zeroizing` buffers where
  it is bytes and never logged
- Attached files: 1Password does not document what a template edit does to them. The `op` 2.43.0 binary was read
  (not run against an account) and copies the edited item's file fields into the result (`sof.copyFileFields`),
  ignoring the template's `files`, so files survive and a new name for one is dropped without an error. That is not
  trusted of other versions: while planning, the edited JSON goes to `op item edit ID --vault V --dry-run --reveal
  --format json`, which runs the same edit up to the save, and its answer must hold every file (id, name, size,
  section) and no other, every field (id, section, type, purpose, label, and its value unless the batch sets it),
  every section, and the same title, category, tags, websites and favorite mark. Each field the batch adds must be
  there too, in the section it was put in; it and a new section are found by label, since `op` may give them other
  ids. No other field may appear with a value. Otherwise, or when the dry run fails, the batch is refused with
  nothing written. After the edit the item is fetched again with `--cache=false` and compared the same way; a
  difference or a failed fetch is `write_unconfirmed`, naming what was written, and the rest of the batch is not
  written. The file bytes are not downloaded: 1Password stores them apart from the item under the file's id. A
  target that names an attached file is refused, since as a field it would share the file's reference.
- Appending (`op append REFERENCE`, `POST /admin/op/append`): the text on stdin goes below what a `STRING` field holds,
  worked out from the item the edit itself fetched, then takes the path above. With attached files, the dry run and
  the item read back must hold exactly the old text and the new. `notesPlain` is added as the built-in field
  (`purpose` `NOTES`) when `op` shows none; any other missing field or item is refused. It has a route of its own,
  since a daemon from before it would ignore a flag on `/admin/op/write` and replace the field. Companions are not
  raced for the same reason, and because two Macs that both append add the text twice; a spoke is told to use the
  hub. A field that already ends with the text is refused, which makes a retry safe unless something else was
  appended in between; refusing text found anywhere in the field would also refuse a line meant to repeat
- Detached: once Touch ID approves, the write runs in its own task under `WRITE_DEADLINE` (300 s), holding this
  Mac's write lock (`OnePassword::writing`) on the gateway or the prompt lock on a companion, so a lost race, a
  hangup or the request timeout cannot kill `op` mid-edit. A timeout or a lost answer after `op` had the item, and
  on the gateway side a timeout, broken stream or unreadable answer after the request went out, is
  `write_unconfirmed` ("check the item"), never a refusal. A failure partway names the references already written
  and is `write_unconfirmed` too, so it outranks another Mac's Deny in the result.
  Two Macs may both write one batch after a race both approved; setting the same values again only adds a history
  entry. Unconfirmed: if both approve at the same moment for a field or item that does not exist yet, each may add
  it, leaving a duplicate field or item. Not handled: a slower Mac that finishes after the program has already
  rotated again could put the older value back, and a companion write that finishes after the gateway reported it
  unconfirmed is not followed by another forget. Both need two Macs approving one prompt each, close together.
  Also not handled: a phone read already waiting on Face ID, a phone pairing's backfill, or a spoke's config
  prefetch from the hub that is in flight when a write lands can store the old value again; a failure to list or
  drop the phones' seals is only logged; and a spoke trusts whichever tailnet node the hub's name resolves to, as
  it does for every hub request. On this Mac the detached write forgets again once it finishes, so a write that
  outlives its caller's wait still clears what a read cached meanwhile
- Accounts: `op` runs with no `--account`, so it uses the account it was last signed in to; `write_vaults` names
  vaults, not accounts. With two accounts that each have a vault of a listed name, which one a write changes
  depends on that
- Cache: whatever the outcome past the checks, `OnePassword::forget_written` drops every cached reference that may
  read a written field (`secrets::written_over`: in the same vault, any field of the same item, or the same field
  name of any item, without regard to case, where a vault or item named by something shaped like an id matches any,
  so a copy read through an id, a field's id instead of its label, or another spelling goes too) from the config
  cache (`known`, which also feeds `secrets.handoff` at the next restart and the hub's answers to spokes' config
  reads), every keep grant for them under any destination or spoke, and the phones' sealed copies, and bumps the
  forget counter so a read approved meanwhile keeps nothing. The write and the forget run in a task of their
  own, so a caller that hangs up after Touch ID approved does not skip the forget. A spoke forwards the write to the hub
  (`POST /hub/v1/op/write`, under the same spoke trust as `op/read`), which forgets its own copies, and then forgets
  its own. The spoke's hub client resolves the hub only to Tailscale and loopback addresses, the only ones the hub's
  guard answers, follows no redirect, and refuses to send a write to a hub configured at any other literal address,
  so a name that resolves to a LAN host while Tailscale is down never receives the values. A hub cannot reach other spokes, which keep their cached config values, even across an ordinary restart's
  handoff, until `codemode-mcp service restart --fresh` runs there. A running
  upstream keeps the old value until it reconnects
- Wire: a companion gets `{"write": {"values": [{"reference", "value"}], "reason"}}` and answers `{"written":
  [{"reference", "outcome"}]}` (`set`, `added`, `created`) in order, or `{"error": {code, message}}` with
  `not_allowed`, `denied`, `write_failed` or `write_unconfirmed`. A companion from before has no `reference` in the
  request and answers `not_allowed` / `malformed request`, reported as "does not support writing; update
  codemode-mcp there". A hub from before answers 404, reported the same way

### App sessions

The protocol has no session id, so the server issues its own: an app session, passed by the agent as the optional
`session` parameter of `search_tools`, `describe_tools`, `execute` and `wait`

- Token: 128 random bits as `cs_` plus 26 base32 characters. Only its SHA-256 is stored (in memory, SQLite, logs,
  `/stats`, reports), because the token is a bearer secret for grants. People see the first 8 hex characters
- A call with no `session`, or one that is unknown, idle past `session_idle_hours` (default 24), or minted for a
  different client name, gets a new session. Every response carries the session to use next: a `session` field in
  the JSON body of `execute` and `wait` (including the pending answer), and a first line `session: cs_…` in
  `search_tools`, `describe_tools` and the plain-text failures of `execute` and `wait`. A rejected value is
  replaced with a one-line note (`session_note` field or a `note:` line). `wait` works with or without the session
  as long as the execution id is valid; an execution stays bound to the session that started it
- Sessions live in the `sessions` table (hash, client, created, last seen), so they survive daemon restarts, and
  are purged daily with the log retention purge
- `calls.session` holds the 8-character hash prefix, and `calls.session_state` records `reused`, `minted` or
  `reminted` (a new session although the same client had an active one within the last hour: an agent that
  forgot to pass it back, a parallel first-turn call, or a second agent of that client starting). `stats` and
  `review` show per client the sessions minted, calls with a passed session and sessions used once. A
  "reminted" count is not shown: live trials on 2026-10-12 had Haiku and Sonnet mint extra sessions from
  parallel first-turn calls while passing every later session back correctly
- The guidance (server instructions, `execute` description, `describe_tools` header) tells agents to pass the
  `session` value from their previous codemode result on every call

### Protocol versions

The server is session-less for every client. It offers every protocol version rmcp knows (2024-11-05 through
2026-07-28) and serves them with `StreamableHttpServerConfig::with_legacy_session_mode(false)` (rmcp
`transport/streamable_http_server/tower.rs`, `legacy_session_mode`) over a `NeverSessionManager`. The 2026-07-28
protocol is stateless by design and is where clients are heading. Older clients still send `initialize` and get
a normal answer, but the server never issues an `mcp-session-id`, keeps no per-connection state, and has no
server-to-client stream (`GET /mcp` answers 405). Nothing is lost on restart or expiry: a client cannot hit a
dead session

Callers are identified per request, in this order:

1. `_meta["io.modelcontextprotocol/clientInfo"]` of the request (2026-07-28 clients send it on every call)
2. the `initialize` handshake's client info, only when rmcp has one that is not its own default identity (a
   session-less server rarely does, because later requests do not carry the handshake)
3. the `user-agent` header, parsed as `name/version` from its first product (`claude-code/2.1.296 (...)`)

`Mcp-Session-Id` is no longer read; `calls.session` holds the app session instead (see App sessions) and is null
only for calls outside the MCP tools. Claude Code 2.1.296 sends `_meta` with clientInfo, the protocol version, a different
`claudecode/toolUseId` on every call and a `progressToken`, and no session or conversation id anywhere
(verified 2026-10-12 against a stateless build)

Tradeoff: calls that do not pass an app session fall back to approval grants keyed by (client name, server). One
such approval covers every running session of that client for 15 or 60 minutes, so two Claude Code windows share
it. The client name is also self-asserted (`_meta` or `user-agent`), so grants apply only to direct local callers: the
TCP peer is loopback (`ConnectInfo<SocketAddr>`, enabled with `into_make_service_with_connect_info` on the main
listener and read from rmcp's injected request parts) and the request has none of `forwarded`, `x-forwarded-for`,
`x-forwarded-host`, `x-forwarded-proto`, `x-real-ip` or any `tailscale-*` header (`tailscale serve` connects from
127.0.0.1 and adds `X-Forwarded-For` and `Tailscale-User-*`). LAN and tailnet callers therefore need their own
approval for every call, and a grant can only be created from a local request; both rules are enforced on the
server, not only on the page. Per-call tools and admin actions never accept a grant

Waiting `execute` and `wait` calls send MCP progress notifications about every 15 s (`limits.progress_interval_ms`)
when the request carries a `progressToken`. Claude Code aborts an HTTP call that is idle for 5 minutes, and a
notification counts as activity

### Agent-facing tools

| Tool | Purpose |
|---|---|
| `search_tools(query, limit?)` | ranked tool paths with one-line descriptions |
| `describe_tools(paths)` | Python stubs for the chosen tools |
| `execute(code, session?, thread?, reason?)` | type-check and run; `thread` and `reason` are shown when a tool needs approval; waits up to a short budget, then returns `{status: "pending", execution_id, approval_url?, waiting_for?}` |
| `wait(execution_id)` | waits again for a pending execution and returns its result or the same pending shape |

The short `execute` wait keeps calls under agent MCP timeouts. Codex
defaults `tool_timeout_sec` to 60 s per call. Claude Code's wall-clock
`MCP_TOOL_TIMEOUT` defaults to about 28 hours, but an HTTP call with no
response or progress notification aborts after 5 minutes of idle time
(`CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT`). A 25 s wait budget fits both

### Type strictness

**Goal.** A fast agent experience with few mistakes and few wasted tokens, not maximum strictness. Agents lose
turns two ways: they do not know a tool's result shape, so they spend an `execute` printing it or guess a key and
hit a runtime error; and they silence a type error that then fails at runtime. Hard rule: no tool function's
return type is `Any`.

**Enforced.**

- Result types. A tool with an `outputSchema` returns the `TypedDict` (or type) generated from it. A tool without
  one returns `JsonValue`, declared once in the stub header as
  `type JsonValue = str | int | float | bool | None | Sequence[JsonValue] | Mapping[str, JsonValue]` (PEP 695; ty
  0.0.14 narrows it with `isinstance`, the stubs are never executed, so Monty never sees the statement). The
  covariant `Sequence` and `Mapping` let a helper declared `-> JsonValue` return a `dict[str, str]` or a
  `list[dict[str, str]]`; with invariant `list` and `dict` that was the most common type error agents hit. Parameters of
  unknown type accept `object`, results of unknown type are `JsonValue`; the header has no `Any`. The
  `**kwargs` fallback for parameter names that are not identifiers is `**kwargs: Unpack[<TypedDict>]` using the
  functional `TypedDict` syntax, which ty accepts
- JSON accessors. `isinstance(r, dict)` on the covariant alias narrows to an intersection with `Unknown` in it
  (`(Sequence[JsonValue] & dict[Unknown, Unknown]) | dict[str, …]`), which reads badly in a diagnostic and stops
  checking what it touches; the invariant `list`/`dict` alias narrows cleanly but brings back the helper return
  error above. So scripts read a `JsonValue` through predefined accessors instead: `json_str`, `json_int`,
  `json_float` (an int is converted), `json_bool`, `json_list` (`list[JsonValue]`), `json_dict`
  (`dict[str, JsonValue]`), each `(value: object, path: str = "$")`, raising `TypeError`, `KeyError` or `IndexError`
  as `at $.hits[0]: expected str, got int`; `json_get` returns `None` for a missing step; `json_parse(text)` is the
  typed `json.loads`. A path is `$` and `.key`, `[index]` or `["odd key"]` steps; the leading `$` is optional.
  `describe_tools` documents them whenever a described tool uses `JsonValue`. They are for third-party data only:
  a tool we write, and every other interface we control, declares its full shape instead
- Per-tool overrides (`[servers.<s>.tools.<t>]`): `output_schema` is an inline TOML table holding a JSON Schema;
  `output = "text"` returns the joined text as `str`, never parsed. Precedence: `output = "text"` wins over any
  upstream schema; an upstream-declared schema wins over `output_schema`, so a schema written for a server that
  later documents its own stops applying without an edit; `force_output_schema = true` makes the configured schema
  win. `output` and `output_schema` cannot be combined. The starter config types the OpenAI docs search, list and
  endpoint tools and marks `fetch_openai_doc` as text. A key should be a tool the server lists, exactly as
  listed. A key the server does not list is handled by what losing its setting would do. A setting that tightens
  the tool, ordering `allow`, `ask` with `session`, `ask` with `per_call`, then `deny`, refuses the server: it shows `unavailable` with `configuration` and none of its tools are served, so a
  renamed tool cannot run without its `per_call` grant or policy. A setting that only loosens the tool or sets
  its output is dropped instead, since the renamed tool falls back to the stricter server defaults; the server
  stays up, the daemon logs a warning, `/healthz` counts them as `unlisted_tools`, and `codemode-mcp tools`
  names them
- Server-level helpers (`[servers.<s>]`): `arguments` is a table the gateway passes to every tool that declares
  one of its keys, and those parameters are dropped from the stubs, so a script cannot guess them (1Password's
  `accountId`); a value a script passes anyway is replaced, so a server can be pinned, such as to one
  agent-browser session. `setup` lists calls made once per connection, lazily, before the first other call on it, inside
  that call's approval; a server that grants scopes per connection, such as 1Password's `authenticate`, needs
  this, and running it lazily keeps the 1Password app from prompting at boot. A failed setup call fails the call
  that needed it with a message naming only the setup tool. `aliases` are extra search terms for the server's
  tools (`1password` for `onepassword`)
- Branded strings. The schema keyword `"x-codemode-type" = "Name"` on a string schema renders the type as
  `Name = NewType("Name", str)` (declared once, ahead of the TypedDicts, and never renamed or reused for a
  generated type; a name that is not a capitalized Python identifier, or that a generated type already holds, is
  ignored with a warning). A `str` literal or plain `str` is not assignable to it, so a parameter typed this way
  accepts only a value some tool returned typed the same way. The output side is the keyword inside an
  `output_schema`; the input side is `param_types = { <param> = "Name" }` in the same per-tool table, which
  writes the keyword into that property of the tool's input schema before the stub is generated (only
  top-level string parameters; a missing or non-string one is skipped with a warning, an invalid name is a config
  error). The parameter's doc line names a tool result that yields the brand. `ty` reports a bad call as
  ``Expected `Name`, found `Literal["..."]` ``. Nothing is wrapped at runtime, values stay plain `str`, and a
  local annotation `x: Name = ...` runs because Monty does not evaluate it. The name itself does not exist in the
  sandbox, so `Name("x")` passes the checker and then raises `TypeError` before any tool is called
- Runtime check. Every result is validated against its effective schema (upstream, config or adapter) before the
  script sees it, by a validator for the subset `stubs` turns into types (`type`, `nullable`, `enum`, `const`,
  `required`, `properties`, `additionalProperties`, `items`/`prefixItems`, `allOf`/`anyOf`/`oneOf`, `$ref`); other
  keywords such as `pattern`, `minimum` and `format` pass. A text result for a `str` tool always passes. Sensitive
  servers log only the expected type of a mismatch: the path can hold keys from the data
- Bans before `ty` runs (`src/bans.rs`, `ruff_python_parser` pinned to the version Monty uses): a use of `Any` or
  `cast` imported under any alias, `<typing alias>.Any` and `<typing alias>.cast`, `json.loads` reached the same
  ways (it returns `Any`; `json_parse` is the typed replacement), and `# type: ignore` / `# ty: ignore` comment
  tokens (text inside a string is not a comment). An unused import is allowed: it switches nothing off, and the
  first smoke run showed agents add one out of habit, which cost a retry for no gain. They come back as a
  `type_error` with rule ids `ban:any`, `ban:cast`, `ban:json-loads`, `ban:type-ignore` and a one-line hint

**Deliberately skipped.** A second checker (mypy, basedpyright), required annotations on `def`s, and bans on bare
`list` or `dict`. They cost agents turns, and the review below says whether they would pay off.

**How the weekly review judges it.** `review` and `/stats` carry a "Type strictness" section per client:

- Too strict: `type_error` counts per rule (ty rule names and `ban:*`); for each rule the share resolved by the
  next execute of the run (the next execute no longer reports the rule); the share of runs with a type error that
  never had a successful execute afterwards; `output_mismatch` counts per tool
- Not strict enough: runtime errors that typing should have caught (`KeyError`, `TypeError`, `AttributeError`, or
  a message naming a tool result); probe executes (a script that is, ignoring imports, one awaited tool call or a
  gather of bare tool calls returned as is, optionally through a variable); calls to tools still returning
  `JsonValue`, ranked, which are the next schemas to write (`upstream_calls.output` records `schema`, `text` or
  `untyped` per call); scripts parsing JSON text (`json_parse`, or `json.loads` before it was refused). An accessor's
  `TypeError` or `KeyError` counts as a runtime error typing should have caught: a schema for the tool would have caught it at the call
- One verdict line from named constants in `src/usage/report/strictness.rs`:

| Constant | Value | Meaning |
|---|---|---|
| `MIN_RULE_ERRORS` | 5 | errors of a rule before its unresolved share counts |
| `UNRESOLVED_SHARE_LIMIT` | 40% | unresolved share from which a rule looks too strict |
| `MIN_ERROR_RUNS` | 5 | runs with a type error before the abandoned share counts |
| `ABANDONED_SHARE_LIMIT` | 30% | abandoned share from which the rules look too strict |
| `MISMATCH_LIMIT` | 3 | `output_mismatch` calls of one tool that mark its schema wrong |
| `PROBE_LIMIT` | 5 | probe executes from which typing looks too loose |
| `RUNTIME_ERROR_LIMIT` | 5 | typed-catchable runtime errors from which typing looks too loose |
| `JSON_TEXT_LIMIT` | 5 | scripts parsing JSON text from which typing looks too loose |

The verdict is `Looks too strict`, `Looks too loose`, `Mixed` or `Looks balanced`, summed over clients.

**Escalation.** If the not-strict-enough signals stay over their thresholds across two consecutive reviews after
the untyped tools they name got schemas, add a strict checker for scripts. If a rule's unresolved share stays high,
relax that rule (or drop its ban) instead of adding hints.

### Usage tracking

Goal: see whether agents use Code Mode well or get confused, and feed that back into the directions and stubs

- SQLite-format database at `<state_dir>/codemode.sqlite`, kept with turso (WAL, numbered migrations in
  `PRAGMA user_version`, mode 0600, created that way before turso opens them, so no process-wide umask is needed). Every open uses turso's multiprocess WAL so the CLI can read and write while
  the daemon runs; a SQLite build must not open the file at the same time, since the two coordinate WAL access
  differently.
  Tables: `sessions`, `calls` (every agent-facing call: time, app session label, session state, client name/version, tool,
  input — query, described names or script —, outcome, detail, fingerprint, duration, result bytes, execution id),
  `executions` (one row per finished execution with its script and final outcome), `upstream_calls` (server,
  tool, Python name, arguments, outcome, duration, approval id, how the result was typed), `approvals`, `passkeys`
- Records go through a bounded channel (4096) to a writer thread; when it is full the record is dropped and
  counted, so logging never blocks or fails an agent call
- Outcome taxonomy, classified from structured executor results: `ok`, `type_error` (ty rule codes kept),
  `unsupported_syntax` (Monty `NotImplementedError`), `name_error` (only `unresolved-reference` diagnostics, unknown
  tools, unknown described names), `import_error` (only `unresolved-import`), `runtime_error` (exception type kept),
  `tool_error`, `output_mismatch` (a result broke its output schema), `timeout`, `denied`, `pending`, `busy`. An exception is traced back to the tool failure the host
  injected when its type and message match, so an unhandled tool error is `tool_error`/`denied`/`timeout`, not
  `runtime_error`
- Error fingerprint: outcome plus the detail with quoted literals, numbers, hex ids and whitespace normalized
- Sensitive servers (`sensitive = true`, default when the server policy is `ask`): upstream rows keep tool name and
  outcome only; a failure from such a tool is logged as the tool name; once an execution has read a sensitive
  tool's result, its exception detail keeps only the exception type
- A "run" is the unit behind every per-session number: the app session when the call carried one, otherwise one
  client name's calls and executions with gaps under 10 minutes, computed in Rust from rows ordered by time. Runs
  without a session are approximate: two sessions of one client that overlap or follow within 10 minutes merge.
  An agent that forgets to pass its session splits into several runs, which the session-reuse numbers expose
- `codemode-mcp stats [--since 7d]`: per client calls, runs (approximate when session-less), execute success rate,
  mean attempts until success per run, session reuse (minted, calls with a passed session, used once); top 10 fingerprints; slowest upstream tools; approval counts. `GET /stats` shows the same
- `codemode-mcp review [--since 7d] [--out FILE]`: Markdown with a per-client summary, top fingerprints with one
  example script and error each, the 5 runs with the most failed executes before success or abandonment as their
  ordered attempt sequence, hallucinated tool names (`name_error` names that start with a configured `<server>_`),
  executes that called tools never described in that run, empty and repeated searches, type strictness (see
  Type strictness), and approval stats (count, median wait, denied, expired)
- Retention `log_retention_days` (90); purged on startup and daily. Passkeys are kept

### Threat model

- Trusted: the owner, the devices holding the passkey, the Mac's Touch ID sensor, the Mac's user account
- Defended against:
  - agents limited to MCP tools: they reach tools only through `execute`, and `ask` tools wait for a passkey
    assertion or a fingerprint on the Mac's Touch ID sensor. The thread and reason in the prompt are the
    agent's words; a misleading one cannot change the tool or grant it names
  - confused agents with a shell: the CLI cannot approve anything. Enrolling a second passkey or removing one
    needs an existing passkey's approval, and every such request is announced on the phone. A first passkey
    can still be enrolled from the CLI while none exists
- Not defended against: hostile code running as the same macOS user, beyond pairing a device to receive secrets,
  which takes the owner's Touch ID at the gateway Mac (see Companions). Such code can edit the SQLite file
  (insert a passkey, read OAuth tokens), edit the config (set a tool to `allow`), replace the binary, or talk to
  upstreams directly. Defending against it needs OS-user separation (daemon and state under another account)
- An IPv4 `listen` on `0.0.0.0` or a loopback address gets a second listener on `[::1]` at the same port,
  since `localhost` resolves to `::1` first and some clients never fall back to IPv4. It is separate rather
  than one dual-stack `[::]` socket, so remote peers keep their IPv4 addresses for the tailnet checks; a host
  without IPv6 logs a warning and runs without it
- The admin listener is loopback-only and refuses proxied requests and non-loopback `Host` headers; its JSON
  bodies keep cross-site form posts out. `op warm` bypasses approvals by design, and only from the Mac
- LAN and tailnet peers can reach `/mcp` without authentication (non-goal above); they get the same rights as a
  local MCP-only agent, except that they can never use or create a client grant, so every `ask` call they make
  needs its own approval
- A trusted spoke can call the hub's servers under the hub's policy and ask for approvals and 1Password values,
  each of which the owner decides on the hub. It never holds the hub's tokens. A compromised spoke can ask, and
  word its client and thread as it likes, but the prompt names the spoke as the owner trusted it. `spokes
  remove` ends it. A spoke with its own `browser` server is sent a 1Password value for a fill the owner
  approved in a prompt naming that spoke, and only for it; once there, it is as exposed as any value on the
  spoke
- Local same-user processes can still impersonate a client name and ride a live client grant (the fallback for
  calls without a valid session), because the name is self-asserted and loopback gives no identity. Session
  grants close this for agents that pass their session: the token is unguessable, and a caller that presents a
  valid session never matches a client grant. Whoever holds a token (it appears in the agent's own context and
  transcript) can use its grants for as long as the session lives

### OAuth

- A `url` server with `oauth = true` (optional `scopes`, `client_name`, `client_id`, `client_secret`,
  `authorization_params`) is tried anonymously until someone signs
  in. A server that answers anonymous `initialize` keeps working; one that answers 401 is reported as
  `needs_login` in `/healthz` and `codemode-mcp tools`, its tools leave the catalog, and it is retried every
  30 minutes or at once after a login
- `codemode-mcp oauth login <server>` calls `POST /admin/oauth/login` on the admin listener, which runs rmcp's
  discovery (RFC 9728 protected-resource metadata, then authorization-server metadata; servers without
  published metadata are refused), dynamic client registration (public client), and builds a PKCE (S256)
  authorization URL. Its redirect URI is `<public_origin>/oauth/callback/<server>` when `public_origin` is https
  and the client is registered dynamically, so the sign-in can finish on a phone, and the client registers as
  `application_type: "web"`, since OIDC registration allows a `native` client only loopback or custom-scheme
  redirects; otherwise `http://127.0.0.1:<admin port>/oauth/callback/<server>`. The CLI prints it and runs `open` on macOS
  (`--no-open` skips that)
- `GET /oauth/login/<server>` on the main listener renders a Continue with passkey button and starts nothing.
  Whoever starts a sign-in picks the account the tokens belong to, and the main listener is reachable from the
  network, so `POST .../options` and `.../confirm` run a passkey assertion bound to `oauth-login:<server>`
  (approval ids never hold `:`, so it cannot approve a tool call), and only then start the login and answer the
  authorization URL for the page to open. The JSON bodies keep other sites' forms out. Only dynamically
  registered clients get the page, and only with an https `public_origin`. A callback that answers no login in
  progress shows only a standard error code, never the provider's text, and unknown servers are not named back
- `search_tools` adds a note for each server its query names (every word of its name or of an alias) that is `needs_login` (with
  the page above, or the CLI command without one) or `unavailable`: a server that never connected has no tools
  for search to find
- A configured `client_id` skips registration, for authorization servers that offer none, such as Google's.
  Its `client_secret` may hold `op://` references, read through `op` at login only; the resolved secret is
  stored with the registration, as a registered client's is, so refreshes need no 1Password prompt.
  `authorization_params` are added to the authorization URL, replacing any rmcp set; the parameters PKCE, the
  CSRF check and the token exchange rely on are refused at config load
- `GET /oauth/callback/<server>` on either listener exchanges the code (the CSRF state must match a stored
  flow) and shows a plain "you can close this tab" page; the upstream then reconnects with
  `AuthClient` + `StreamableHttpClientTransport::with_client`
- Storage in `codemode.sqlite` (mode 0600, as are its WAL files):
  - `oauth_pending`: PKCE verifier, CSRF state and the fresh registration of each flow in progress, 10 minute
    lifetime, so a daemon restart mid-login does not strand the browser
  - `oauth_logins`: the client registration (id, secret if any, redirect URI, scopes) and rmcp's
    `StoredCredentials`, written together in one transaction when the callback succeeds. rmcp keeps only the
    client id with the tokens, and registers before the user signs in, so committing both at the end means an
    abandoned or failed flow never replaces a working login
- Refresh is rmcp's: `get_access_token` refreshes 30 s before expiry (or after a 401) and the credential store
  saves the rotated tokens in place; a rejected refresh token ends in `needs_login`
- `oauth status` shows login state, scopes, expiry and whether a refresh token exists, never token values;
  `oauth logout <server>` deletes the login and reconnects anonymously

### Secrets in headers, env and url

- A `headers`, `env` or HTTP `url` value can hold `{{ op://vault/item/field }}` references (`op inject`'s template syntax),
  alone or inside text, e.g. `Bearer {{ op://Dev/Context7/credential }}`. Malformed references fail at config load,
  and the error never quotes the text between the braces in case it is a pasted secret
- The first connect runs `op read --no-newline <reference>` for each one (`[secrets] op`, default `op` on `PATH`),
  outside the 30 s connect timeout with its own 120 s limit so a Touch ID prompt can be answered. Each reference
  is read once per process and kept in memory, shared by every server that names it, and reads run one at a
  time, so servers starting together share one prompt and reconnects never prompt again. A literal `{{` cannot
  be escaped, so a value that needs one cannot go in `headers` or `env`
- Restart handoff (`src/secrets/handoff.rs`): `App::shutdown`, the clean-stop path, seals the cache with
  AES-256-GCM (aws-lc-rs) under a fresh random 256-bit key and a random nonce, with the format and write time
  as associated data. The ciphertext goes to `<state_dir>/secrets.handoff` (0600) and the key to the login
  keychain (service `dev.praveen.codemode-mcp.handoff`), where an item made by the signed binary is readable
  without a prompt only by that code identity. `App::start` takes both before any upstream connects, deletes
  both whatever happens next, and seeds the cache only from a handoff under 10 minutes old. The keychain is used
  only by the installed service binary with no `secrets.identity_file`, since a test or checkout build writing
  the item would leave the service a keychain prompt; anything else keeps the key in
  `secrets.handoff.key` beside the ciphertext. A crash or `kill -9` writes nothing. The owner-only
  `POST /admin/secrets/forget` (`service restart --fresh`) empties the cache first, for a rotated key. Program
  reads never enter the cache, so never the handoff. Trade-off: for the seconds of a restart the values are at
  rest on the gateway Mac, encrypted, with the key in the keychain; anything running as the signed binary could
  read them, as it could read the daemon's memory
- Approved consumers (`src/secrets/approved.rs`): a config value goes to a server only while (reference,
  consumer digest) is approved, where the digest is SHA-256 of the server's name, command, args, cwd, env, url,
  headers and OAuth client. Otherwise `OnePassword::value` reads again, cached or not, and this Mac's `op` runs
  only after a codemode Touch ID prompt naming the server, since 1Password can answer `op` unprompted for
  minutes after any approval; phones and companion Macs ask as for any read (the phone's prompt names the
  reference, not the server). A successful read approves the pair. Pairs live in `secrets.approved`, each
  with an HMAC under a key derived from the device trust key, so they survive restarts and crashes and nothing
  without that key adds one. The start that sets device trust up approves every server the config lists then,
  before it keeps the trust key, so upgrading asks nothing and a stop part way redoes the whole set-up; a config edited just before that start is taken as approved. One-off runs gate
  nothing, reading as `op` itself would. Logins and program reads have their own prompts and pass no consumer
- Reads go through the 1Password app integration, so the Mac prompts. A service account token
  (`OP_SERVICE_ACCOUNT_TOKEN`) would read without prompting, but it is a reusable credential on the Mac that
  supply-chain malware could copy, so the daemon is not set up with one
- A failed read leaves the server `unavailable` with category `secret_unavailable` and retries every 10 minutes
  rather than on the usual backoff, since each try can put a prompt on the Mac. The local error names the
  reference and `op`'s first error line, never a value
- Values read are added to the redactor that already scrubs configured header and env values, URL query strings
  and userinfo from upstream error text before a script sees it, and from stdio servers' stderr before it is
  logged
- A `url` is substituted structurally (`secrets::UrlTemplate`). Each reference becomes a unique alphanumeric
  placeholder, the result is parsed as a URL, and the placeholders show which component each reference lands in.
  This runs at config load and again when the references are read, in the one resolver every connection uses
  (anonymous connects, OAuth discovery and authorized clients), before any HTTP request. References may sit only
  in path segments and query names or values; one in the scheme, credentials, host, port or fragment is refused
  with a configuration error, as is a template without a literal, non-empty host. A host is lowercased when
  parsed, so a key there could not be matched, and it is refused for every server rather than only with OAuth
- Values are filled into the parsed URL already percent-encoded as data (path-segment encoding in the path, form
  encoding in the query), so `/` and `+` in a value never become URL structure. A value
  embedded in a template may hold only ASCII letters, digits and `- . _ ~ + / = : @ ! * , ;` (hex, base64,
  base64url, JWT-like and colon-separated keys): no `\`, quote, `<`, `>`, `` ` ``, `^`, `{`, `}`, `|`, `[`, `]`,
  `#`, `?`, `%`, `&`, `$`, `(`, `)`, space, control or non-ASCII character, which URL parsers, JSON escaping or
  IDNA could turn into a form the redactor does not know; anything else is refused
  (`SecretError::UrlValueUnprotectable`) with an error naming the allowed set. A literal `%` just before a placeholder is written as `%25`, so a value can never
  complete an escape. A value under 16 bytes is refused, so fragment redaction always applies. The URL a template yields is reported as a
  `configuration` failure when it does not parse (`SecretError::NotAUrl`)
- The secrets of a `url` are exactly the values read from 1Password plus the forms text may print them in: the
  encodings the URL holds them in, uppercase and lowercase
  percent escapes, JSON escaping, HTML character references and `+` read as a space. Nothing in a URL is guessed to be a key from its shape, so embed the
  reference where the key sits, e.g.
  `url = "https://<server>-<id>.zohomcp.com/mcp/{{ op://Personal/Zoho MCP - InfraOps/key }}/message"`. A `url`
  that is one whole reference is refused at config load, with or without OAuth: codemode would have to guess which
  part of the URL is the key, and matching fragments of the whole URL would redact public text such as `https://`.
  The redactor matches ASCII case-insensitively, also through the percent-, JSON- and HTML-reference-decoded views of the text
  (decoded repeatedly, up to 4 passes, keeping a span map back to the original, since a client's `Debug` output
  escapes the JSON escapes of a body again), so a
  provider that lowercases a key into a host name cannot slip past. rmcp cuts an invalid response to 256 bytes
  before codemode sees it, so a key at the cut leaves a prefix that no longer matches whole; the redactor
  therefore also replaces any run of 8 or more consecutive bytes that is a substring
  of the key (an index of the key's 8-byte windows, one scan per view). The
  OAuth write guards (`Redactor::holds_any`) never match fragments, which would refuse legitimate data. The
  daemon's log writer
  (`secrets::redacting_logs`) scrubs with the same redactor, buffering each writer's bytes until `flush` or drop,
  because rmcp and reqwest print the URL in their own log events
- Everything OAuth writes to `codemode.sqlite`
  (credentials at login and on every refresh, pending state, the client registration) passes one check that
  serializes the value and refuses it when it holds a key, raw or percent-decoded, ignoring case; unused vendor
  token fields are dropped. The authorization link is checked whole the same way, and its `resource` parameter is
  dropped only when its value holds a key. A refused callback whose `url` cannot be read answers with fixed text,
  plus the `error` code only when it is a standard OAuth error code; provider text is never copied

### Companions (`src/companion.rs`)

- A companion is the same binary on another Mac (`companion serve`, its own LaunchAgent
  `dev.praveen.codemode-mcp.companion`) that reads references through that Mac's 1Password. It exists because
  the gateway Mac's 1Password prompt needs its Touch ID sensor, which remote desktop cannot reach
- With any companion listed, in `[secrets] companions` or registered since the daemon started, `OnePassword::read` races sources: local `op` only while `Mac::present` says the
  owner is at the gateway Mac (so no 1Password prompt waits on an unattended screen), and every companion
  always. The first value wins; dropping the rest kills the local `op` child and hangs up on companions, which
  takes down their Touch ID prompts. Presence is not used to pick one source, since remote desktop input makes
  the gateway Mac look in use. Presence is checked even with `notify.mac.enabled = false`, which only stops
  approvals asking at the Mac. All failing gives one error listing each source's reason. With none the read is
  local only
- Creating (`companion create`, `POST /admin/companion/create`, owner proof required): the CLI posts the item and
  its value, read from stdin, to the daemon, which sends `{"create": {vault, title, category?, field?, value}}` on
  the same ALPN to one Mac companion (the named one, or the only one). The companion refuses vaults not in its own
  `create_vaults` (default empty) as `not_allowed` before asking anyone, asks Touch ID per request under the same
  lock as reads, lists the vault with `op item list` and refuses a title already there (`already_exists`), then runs
  `op item create --vault V --format json -` with a JSON template on stdin (`secrets/spawn.rs` takes stdin, so the
  value is not in argv, env or a file) and answers `{"created": {id, reference}}` or `{"error": ...}` (`create_failed`
  for `op` failures). Only `id` is read from `op`'s answer; the line of `op`'s stderr forwarded on failure has the value and its JSON-escaped form replaced with `[redacted]` and is cut to one bounded line. Vault, title and field label must be ASCII letters, digits, space, `-`, `_` or `.` with no leading `-` or edge spaces, so lookalike and hidden characters never pass, `?`, `$` and `/` cannot bend the returned reference, and the case-insensitive duplicate check (archived items included, `--include-archive`) is exact; the gateway and the companion both refuse before any prompt. Once Touch ID approves, the title check and `op item create` run in a detached task with its own deadline that keeps the prompt lock, so a hangup or the request timeout cannot kill `op` mid-create; a gateway that loses the answer returns `unconfirmed` (not `refused`) and the CLI says the item may have been created and to check the vault. The CLI's admin client ignores proxy environment variables. A create never edits; changing an existing item is a
  program write (see Program writes), which a companion allows only for its `write_vaults`, and nothing deletes. A
  companion from before this answers the request, which has no `reference`, with `not_allowed` /
  `malformed request` (`wire::MALFORMED_REQUEST`); the gateway reports that as "does not support creating items"
- Upstream connections and OAuth logins share one `Secrets` (the reader, its cache and the one `Companions`
  endpoint), so an OAuth `client_secret` reaches companions too, and `companion invite` lists its references
  with those in `headers` and `env`
- Transport: iroh 1.7 (`tls-aws-lc-rs`, no portmapper), ALPN `codemode-mcp/companion/1`, one bidirectional
  stream per request carrying typed JSON (`{"reference"}` → `{"value"}` or `{"error": {code, message}}`, codes
  `not_allowed`, `denied`, `read_failed`; creates and writes add their own), bodies capped at 64 KiB both ways (a larger value is refused as
  `read_failed`). Only the companion advertises the ALPN; the gateway dials it, and accepts only pairing, only
  while an invite is open. `discovery = true` uses n0's relays and DNS, publishing each endpoint's addresses
  there; `false` dials only configured `addrs`. Every endpoint (including the phone's in `mobile/src/net.rs`)
  gets its own TLS provider (`endpoint_crypto`): aws-lc-rs with X25519 as the first key share and
  X25519MLKEM768 last. iroh 1.7's `tls-aws-lc-rs` feature and other crates' default features turn on
  rustls's `prefer-post-quantum`, which leads with the hybrid, and n0's relays abort the QUIC address
  discovery (QAD) handshake of such a ClientHello, so an endpoint never learned its public address and a
  gateway timing relays over QAD alone had no home relay
- Private relay (`src/companion/relay.rs`): `[relay]` (`url`, `token_file`, optional `qad_host`) is parsed at
  startup into `Relays`, `N0` (exactly `presets::N0`) or `Private` (a `PrivateRelay` that always carries its
  `RelayToken`, whose `Debug` is redacted and which has no `Display` or `Serialize`, and its `QadHost`, the
  config's or `default_qad_host`, n0's NA east relay). `qad_host` is parsed as a `QadHost` when the config loads,
  so a bad host fails there. A token file that is missing, unreadable, malformed or open to other users is logged
  and gives `N0`. `Reach` is `Direct` (discovery off, no relay) or `Discovery(Relays)`; with `Private` the relay
  map is n0's production relays plus the private one with the token, shaped by `RelayUse`, which the role
  decides (`RelayUse::of`). The map has 5 entries, the most stock iroh probes QAD on. iroh 1.7 keeps one home
  relay per endpoint, chosen by latency, and a peer can use a token only for relays in its own map, so the
  private relay is a home only where every dialer holds the token: the companion endpoint (dialed only by its
  gateway), `RelayUse::Home`. HTTPS probes run in full net reports (every 5 minutes) and after a report whose
  latencies are empty, incremental reports time only QAD relays, and the home is picked among the relays a
  report timed. The private relay, on Workers without UDP, serves no QAD, so `Home` gives it a borrowed QAD host
  (`quic = { port = 7842, host = <qad_host> }`, from the `avencera/iroh` fork pinned in `[patch.crates-io]`,
  `avencera/iroh#2`) and turns QAD off for n0's entries: incremental reports time the private relay alone, on
  the QAD host's round trip, so it stays home, and the QAD host tells the endpoint its public address. One QAD
  entry also keeps two entries from reporting the same address, which would hide a NAT whose mapping varies by
  destination, and keeps the QAD host's own entry from tying the private relay's latency. The fork runs an
  HTTPS `/ping` against a borrowing relay in every report and drops its borrowed latency when the ping fails, so
  a relay that is down loses the home to n0 within about a minute (the down report keeps the current home, the
  next one probes every relay over HTTPS), and an incremental report moves it back once it answers. `Home`
  keeps HTTPS probes on for that check; without them the fork counts the borrowed latency alone and a dead
  relay would stay home. A full report can still hand the home to an n0 relay whose HTTPS latency is under two
  thirds of the borrowed one, until the next incremental report. The gateway endpoint is dialed by phones and
  joining Macs, so it is `RelayUse::DialOnly`: n0's entries keep QAD, the private relay has none, and HTTPS
  probes are off (`NetReportConfig::https_probes`), which leaves the private relay without a latency and never
  home, while it can still dial companions homed there.
  Spoke takeover endpoints and `join` always use `N0`; the phone has no way to receive a token, so it stays on
  n0. iroh reports a relay's refusal as `auth_denied_reason` only when it comes inside the relay handshake; a
  relay that answers 401 before the WebSocket upgrade still answers its HTTPS probe, so it can stay home and be
  retried for as long as it stays the fastest. So a companion endpoint
  homed on the private relay watches `home_relay_status`: an `auth_denied_reason` (a denial inside the
  handshake, which may be the relay's access policy rather than the token) drops the relay at once, and any other failure makes it ask `GET /relay` with the token (at most once a minute),
  where 401 or 403 drops it too (`Endpoint::remove_relay`), which reruns the net report and moves its home to
  n0's. iroh's `RelayConfig`, and so an `Endpoint` built from the map, prints the token in `Debug`, so nothing
  holding an endpoint derives `Debug` and none is ever formatted. Two ignored tests check the map live:
  `a_borrowed_qad_host_keeps_the_relay_home_until_it_goes_down` (a loopback relay borrowing n0's QAD host
  stays home 30 s with a public address, loses the home to n0 when its `/ping` fails and gets it back) and
  `the_production_relay_stays_home_with_a_public_address` (`CODEMODE_LIVE_RELAY_TOKEN_FILE`, optionally
  `CODEMODE_LIVE_RELAY_URL`); run them with `cargo test --lib companion::relay -- --ignored`
- Pairing (`src/companion/invite.rs`, `join.rs`): `companion invite` asks the daemon to open an invite (the
  invite routes also need the owner token, `admin.token`, mode 0600 in the state directory, since the loopback
  check admits every account on the Mac. The token never crosses the socket: `/admin/owner/challenge` answers a
  client nonce with a single-use server nonce and an HMAC of both, which the CLI checks before trusting the
  listener, and the request carries an HMAC of that nonce and its route), a random 16-byte secret (only its SHA-256 is kept) valid once for at
  most 10 minutes. The daemon then advertises ALPN `codemode-mcp/pair/1` (`Endpoint::set_alpns`) until no invite
  is open. The ticket (`cmcp2` + base64url of the gateway id, the secret and, with discovery off, the gateway's
  addresses) leaves the references out, which the gateway sends at registration, so with discovery on the
  `install.sh --pair` one-liner fits a version 8 QR code (57 terminal columns); each address adds about 9
  characters (IPv4) or 25 (IPv6). On one connection the companion sends `register` (secret, its companion id,
  name, and with discovery off its IPv4 addresses at port 7678, since `listen` fixes only the IPv4 socket's
  port); the gateway appends a `[[secrets.companions]]` entry to the config file the daemon loaded, after
  checking the result still loads. The companion writes `[companion]`, installs its agent, then sends `check`;
  the gateway reads the first reference through the new peer, retrying the dial for a minute while the agent
  comes up, answers the length only, and adds the peer to the live list once the check reached it (a value, a
  refusal or a denied Touch ID), so no restart. Until then the daemon does not ask it: with the owner away a
  listed companion replaces the local `op`, so one whose setup failed would break reads. A pairing that ends
  before that leaves the entry in the file and `invite` exits with an error saying so. The companion dials
  from a throwaway key, since its own key belongs to the agent, which runs by then, and two endpoints with one id
  would contend for relay traffic. The secret authorizes the registration; the id is not proven then, and the
  entry is written before any check, but the gateway can only use it with a Mac holding that key, since every
  read dials it over TLS. A failed or skipped check leaves the entry listed. Pairing connections are capped at 8
  at once, each request must arrive and each answer be taken within 30 s, a registration's addresses are capped
  at 8 and ignored with discovery on, and expiry is checked on both the uptime and wall clocks, since `Instant`
  stops while the Mac sleeps. `companion invite` polls the invite's status through the admin listener and prints
  who registered and the check. `invite --manual` keeps the older `cmcp1` JSON ticket that carries the
  references, for a gateway the companion cannot reach; the gateway's entry is then added by hand and trusted
  with `companion trust`. Opening an invite (not the manual one, which hands out only the gateway's id and
  references) first asks Touch ID at the gateway Mac through `Mac::touch_id`, refused at once while
  `Mac::present` says the owner is away, so the admin token alone cannot pair a device
- Device trust (`src/companion/trust.rs`): the config is writable by any process of the user, and a listed phone
  gets every value sealed to it, so the gateway uses only devices with a trust record. A record is HMAC-SHA256
  under a 32-byte trust key of the kind (`mac`/`phone`), the endpoint id and, for a phone, its seal key; the name
  and a Mac's `addrs` are left out, since iroh proves the id at any address. Records are a JSON list in
  `devices.trust` in the state directory, readable by anyone and unforgeable without the key; records made under
  another key (a checkout build's) sit beside them and do not verify. The key is a `secrets::key_store::KeyStore`
  like the handoff's: the login keychain (`dev.praveen.codemode-mcp.device-trust`) for the installed binary,
  where other programs get a prompt, else `devices.trust.key` (0600), which guards nothing against the same user
  and serves checkout builds and tests. Unlike the handoff it ignores `secrets.identity_file`: a config edit
  that moved the key to a file would leave no key and trigger the migration below. A record is written after
  the owner approves: a registration with an approved invite gets one before it is listed, used or backfilled,
  and `companion trust <name>` (`POST /admin/companion/trust`, owner proof) asks Touch ID naming the device
  and a fingerprint of what its record covers, six BIP39 words (66 bits of SHA-256) (also in `companion list`), refuses a name two listed
  devices share, then writes it and activates the device with no restart, reading the config file again so an entry appended
  since start is found. Listed devices without a valid record are kept apart: never asked, sealed to or
  backfilled, refused at the phone handshake, logged at start, and shown in `/healthz` (`untrusted_devices`)
  and `companion list` (`POST /admin/companion/list`). An unpairing phone's record is dropped. Migration: a
  daemon that finds no key and no records creates a key and trusts everything the config lists then (records
  first, then the key, then a `committed` mark, so a stop anywhere before the mark redoes it), so upgrading
  changes nothing. With committed records but no
  key it creates a key and trusts nothing, so deleting the keychain item alone does not re-trust the config.
  One-off runs never create the key and trust nothing without it. A same-user process that deletes both the
  keychain item and `devices.trust` (or clears its `committed` mark) still gets the migration on the next start; nothing in reach of this user
  can tell that apart from a first start. Records carry no generation, so a copy of `devices.trust` saved
  before an unpair and put back restores that phone's trust; it is still useless without that phone's Secure
  Enclave key. Unpairing drops the record before anything else and fails when it cannot. `companion trust`
  takes the device from the config file as it is now and checks it is still listed the same once approved, and
  `companion list` shows devices appended to the file since the start as untrusted, with their fingerprints,
  and an untrusted device under the name the file gives it now
- The companion trusts the gateway for nothing beyond asking. It answers only the endpoint id it was paired with,
  one request at a time, each request no longer than the gateway's 300 s deadline (a gateway that stops the
  stream or never gives up loses the prompt), and only after a fingerprint given to its own Touch ID prompt
  naming the reference and the gateway (its other button says Deny). 1Password's prompt, which follows while
  `op` is signed out, never stands in for it: it names no item and one approval lets `op` read anything for
  about ten minutes. There is no allow list: a gateway may ask for any reference, and the owner decides each
  one by name, as for a program read. A `[companion] allow` list from before this is removed from the config
  when the companion starts or is installed, since the old binary runs `update` and cannot know to
- The prompt shows the gateway name and reference as the ticket or registration gave them, so config loading refuses names over
  63 characters, references over 256, and either with line breaks or control, invisible or direction-changing
  characters; a crafted ticket cannot make the prompt say something else. Host names are cleaned the same way
  before they go into a ticket or the printed `[[secrets.companions]]` block, which renders the name as a TOML
  string
- Identity: each role's Ed25519 key is a generic password in the login keychain (service
  `dev.praveen.codemode-mcp.iroh`, account `gateway` or `companion`), created by the signed binary, so other
  programs get a keychain prompt. Creation is add-only (a duplicate re-reads, never overwrites), so two first
  runs cannot replace each other's key. `identity_file` (absolute path, hex, mode 0600, linked into place) replaces
  it for tests. Not a Secure Enclave
  key: binding one to a code signature needs a keychain access group and provisioning profile a command-line
  tool does not have, and enclave key blobs are usable by any process of the same user
- The CLI never loads the gateway key: `companion invite` and `companion check` go through the admin listener,
  so the daemon is the only process using the gateway identity. `update` restarts the companion agent too when
  it is installed. `check` asks companions only, skips the cache
  and returns the value's length, never the value
- Values read stay in daemon memory only, as with local `op`; hardened runtime keeps other processes from
  injecting code to read them. A live compromise of the gateway Mac during a run still sees them; keeping keys
  off the Mac entirely is the credential broker's job (research note, `agent-credential-broker`)

### Hub and spokes (`src/hub.rs`)

One Mac, the hub, holds 1Password, the passkeys, the OAuth sign-ins and the approvals. Every other machine of
the owner runs codemode-mcp as a spoke: a full gateway with its own sandbox and its own servers for work that
has to touch it (files, Docker, GPUs), which also lists the hub's servers and asks the hub for every approval
and every 1Password value. Mac-only adapters (Calendar, Reminders, Xcode, logins) stay on the hub and reach
spokes as hub tools.

- Roles: a daemon whose config has `[hub]` is a spoke; one without serves the hub routes. There is no role key.
  `config init --hub <host>` writes a spoke's starter config (`assets/spoke-config.toml`); off macOS
  `config init` needs `--hub`, since a hub needs the Mac's 1Password, Touch ID and Keychain
- Transport: JSON over HTTP under `/hub/v1` on the hub's main listener, always spoke to hub; the hub never dials
  a spoke and nothing is discovered. Routes: `register`, `catalog`, `gate`, `call`, `approvals/wait`, `op/read`,
  `op/find`, `op/write`, `op/config`, and for a spoke's own browser `browser/endpoint`, `browser/source`, `browser/value`,
  `browser/handoff` and `browser/offers` (see Browser). The hub's phones do dial a spoke, at the takeover
  endpoint the hub lists to them. A spoke names itself in `x-codemode-spoke`, and every answer carries the hub's catalog
  version in `x-codemode-catalog`
- Who may call: the guard (`hub::server::guard`, a route layer, so other paths of the main listener are
  untouched) takes only Tailscale peers (100.64.0.0/10, fd7a:115c:a1e0::/48) and direct loopback connections
  without proxy headers. Requests through `tailscale serve` arrive from loopback with those headers and are
  refused, so spokes reach the hub at its tailnet name or IP on port 7681, not at the HTTPS approval address.
  Past `register`, the spoke must be trusted, at the address it was trusted at
- Identity: a random UUID in `<state_dir>/spoke.id` (mode 0600) and the short host name. The id is sent only to
  the hub. Tailscale vouches for peer addresses, so a copied id is useless from another node. A spoke resolves
  the hub's name to IPv4 when it can, so it always arrives from the same one of its two tailnet addresses
- Trust: the first `register` opens an admin request `spoke.trust` with a confirmation code. Unlike other admin
  requests it, like `spoke.secrets` below, may be approved with Touch ID at the hub Mac as well as with a
  passkey, because the person answering is at the hub either way and the prompt names the machine. Spoke,
  server and tool names in prompts are letters, digits, `-`, `_` and `.` only; a spoke registering with any
  other name is refused. Approval writes a
  `spokes` row, kept until `spokes remove` (owner proof). The name and address stay as approved; a trusted id
  registering from another address is asked about again, naming where it was trusted before. One address has
  at most one open trust request, so a peer making up ids cannot pile prompts on the owner. A pending spoke
  asks every 5 s; a refused one stops asking until it restarts, so the owner is not asked again and again
- Catalog: the hub exports its servers with a version (`catalog::export_tools`): tools whose policy is `deny`
  are left out, inputs are the shapes scripts see, and output schemas stay on the hub, which checks results
  before they leave. The `secrets` builtin is not exported, since a spoke has its own. The `browser` builtin is:
  the hub's gate prepares a spoke's call as it does its own (`Gateway::prepare_with`), so a fill is checked
  against the page before the owner is asked, and a tool that waits on the owner (`handoff`) is marked
  `waits_on_owner`, so the spoke pauses the script's budget as the hub would. A spoke keeps the
  servers `[hub] servers` or `exclude` let through, merges them with its own and type-checks scripts against
  both. A spoke server with a hub server's name is a startup error naming it; a clash that appears later is
  logged and the hub server left out. A spoke holds `GET catalog?after=<version>` open on the hub, which answers
  as soon as its catalog's version changes, such as when a server signs in, or with `null` after 25 s (or at
  once when the hub stops), and the spoke asks again. A hub from before held requests answers at once with the
  same version; the spoke then falls back to refetching every 60 s and whenever an answer's
  `x-codemode-catalog` names another version
- Calls to hub tools: the spoke asks `gate`, and the hub resolves the call in its own catalog under its own
  policy. An `ask` call waits on the hub's request, which the hub keeps with the prepared call; the spoke parks
  its execution on a local copy of that request, which it follows by long poll (`approvals/wait`, 25 s, backing
  off to 30 s between failures). `call` then runs the held call with the approval's id, which the store marks
  used, so it runs once even across restarts. When a restart lost the held call, the stored request stands in
  only for the same spoke, server, tool and arguments (a digest kept on the row), before its deadline; a
  sensitive request keeps no digest and is asked again. Only exported tools resolve, so a spoke cannot reach
  a `deny` tool or the hub's `secrets` builtin, and a spoke cannot set an argument the hub's config fixes. A
  call the hub holds sensitive is refused to a spoke that does not, until the spoke has the new catalog, so
  its result never lands on the spoke's disk by mistake. A timeout talking to the hub raises the same
  `TimeoutError` a local one does. The hub's tokens and policy never reach the spoke, which does
  not gate hub tools again; it checks results against the output once more
- Approvals of a spoke's own `ask` tools: `gate` with `hub_tool = false` runs the hub's approval path with the
  spoke's caller, so prompts read `<spoke> · <client> · <thread>` and links point at the hub's approval page.
  The hub records the server as `<spoke>:<server>`, so the spoke's own `fixture` never shares a grant or an
  approval with the hub's. Client grants live on the hub, keyed by spoke id and client; session grants by a
  hash of the spoke id and session, and the hub files a spoke's executions under the spoke's id, so a request
  never joins another caller's batch. Both copies of a request are in the databases (sensitive ones excepted): after a restart the spoke
  follows its copies again and the hub restores the requests spokes asked. Only the hub's verdict settles a
  spoke's copy; the spoke's own approval page refuses it, even with a passkey enrolled there
- 1Password values: `write_env`, `find_references` and `op inject`/`run`/`read`/`find`/`write` run on the spoke,
  and the value is read or written and approved on the hub (`op/read`, `op/find`, `op/write`), whose prompts show the destination as
  `<spoke>:<path>`, and every search prompt quotes the reason as `<spoke>: <reason>`, since a Mac or
  companion search prompt names only where it searches; values a program asked to keep are kept per spoke id, so two spokes with one name never
  share them. `{{ op://... }}` references in a spoke's own server config go to `op/config`; the owner
  approves them once per spoke, server, destination digest and reference set, and the hub remembers it. A
  server that starts before its spoke is trusted waits for the trust (up to 10 minutes) rather than failing into
  the 10 minute secret retry
- x86_64 Linux spokes install the release's unsigned Linux archive with `install.sh` and `update`, checked only
  against its published checksum; other Linux machines build from source, and `update` and `install.sh` say
  so. CI runs fmt, clippy and the tests on Ubuntu as well

### T3 Code (deferred)

T3 Code mints a bearer token per thread and passes it inline in its own MCP entry, and its tools (preview,
device, PR linking) are scoped to that thread and already present in every T3 session. Putting T3 behind the
gateway would mean forwarding each caller's own token, which needs one upstream connection per caller session
instead of the one long-lived connection per server everything else uses. The gain is small because T3
sessions already have the tools. Seam for later: an upstream kind `caller_auth` whose `Upstream` is created
lazily per caller (the server is session-less, so keyed by token header rather than a session id; the token comes
from a header the agent's entry sets), dropped when idle, and excluded from the shared catalog build

### Superalert adapter

- `codemode-mcp adapter superalert` is a cross-platform stdio server over HTTP. Full alarms and their
  schedules use the Superalert dashboard API with `x-superalert: 1`; regular phone notifications use
  JSON publishing to ntfy on the same topic, always at priority 3. No timer waits inside the adapter
- The adapter reads the Mac app's URL, ntfy server and topic, with environment overrides. The topic is
  private: regular receipts omit it, and errors omit upstream bodies and URLs. Missing ntfy settings
  disable regular notifications without blocking the full-alarm tools. This configuration is separate
  from the gateway's approval notifier
- Explicit-time scheduling requires a future timestamp with an offset. Relative delays must be positive.
  Superalert stores full-alarm schedules; ntfy owns regular notification schedules and enforces its own
  delivery limits. Receipts include the kind, cancellation id, schedule state and confirmed time in
  `America/Chicago`. The dashboard's status API lists pending full alarms, not ntfy schedules
- HTTP requests have a 20-second timeout, do not follow redirects, and are not retried by the adapter.
  A transport failure leaves delivery uncertain. The HTTP contract tests run against a local test server;
  they never send notifications or sound real alarms

### Our own MCPs: Calendar and Reminders adapters

- `codemode-mcp adapter calendar` and `codemode-mcp adapter reminders` are stdio servers over EventKit
  (`src/adapters/apple/`), so they cover every account the Mac's Calendar and Reminders apps show (iCloud, Google,
  Exchange, subscribed). They are two processes because macOS grants calendars and reminders separately
- Calendar tools: `list_calendars`, `list_events`, `get_event`, `create_event`, `update_event`, `delete_event`.
  Reminders tools: `list_reminder_lists`, `list_reminders`, `get_reminder`, `create_reminder`, `update_reminder`,
  `complete_reminder`, `delete_reminder`. There is no free-time tool: a script computes it from `list_events`
- Starter policies: reads `allow`, every write `ask` with session grants, and both servers are not `sensitive`, so
  titles and times reach the usage log
- Times: agents pass ISO 8601. A date (`2026-10-14`) is a whole day; a time without an offset is the Mac's local
  time; times come back in the Mac's zone with its offset and each list result names the zone. Window and filter
  ends given as dates include that whole day. An all-day event takes dates (its `end` is the last day, inclusive)
  and a timed one takes times; mixing them is refused. jiff parses `2026-10-14T09:30` as a date too, so only text
  with no time part is read as a date
- Lost updates: every item carries `last_modified` (UTC, milliseconds). `update_*` and `delete_*` must send it
  back unchanged and are refused when the item changed since, with the current value in the error.
  `complete_reminder` does not need it, since marking a reminder done twice is harmless. The check and the save
  are two store calls, so a change landing between them is not caught
- Repeating events: `list_events` expands occurrences, and each carries an `occurrence`, the start the series gave
  it before any change. `update_event` and `delete_event` refuse a repeating event without one, so a whole series
  is never changed by accident; with it they change that occurrence (`EKSpanThisEvent`), and with
  `and_future=true` it and every later one (`EKSpanFutureEvents`), which EventKit does by ending the series and
  starting a new one with a new id. Passing the first occurrence with `and_future` changes or deletes the whole
  series; deleting an original series that way also removed a continuation split off from it (checked live).
  EventKit finds events by id only, so an occurrence is looked up among the series' events within 31 days of its
  place; one moved further on its own is not found. Timed occurrences match to the second; all-day ones match by
  day in the Mac's zone, since an event kept in another zone places them at another midnight. Changing or deleting
  one occurrence changes the series, so every other occurrence's `last_modified` moves on and tokens read before
  it are stale (checked live). An occurrence changed on its own gets the id
  `<series id>/RID=<seconds>`, matched to its series by the part before `/RID=`. Moving a single occurrence to
  another calendar is refused, and `create_event` makes one-off events only. Saving an all-day event always
  clears its zone so its dates stay the Mac's dates; a timed event keeps its own zone unless it was all-day. Repeating reminders can be edited. Completing one (checked live with a weekly reminder) leaves it open with its next due date and
  adds a separate completed reminder, with a new id, for the finished occurrence; `complete_reminder` returns the
  open one, and its description says so
- New timed events are pinned to the Mac's zone (`timeZone`) and all-day ones float. Due date components are
  written and read as Gregorian whatever calendar the Mac displays. An empty string in an update clears that text
  field, as does naming it in `clear`
- Reminders: a due time also gets an alert at that time, as the Reminders app adds one; fixed-time alerts are
  replaced only when the due date changes, so a hand-set alert survives other edits. Priority maps EventKit's
  0-9 to `none`/`high` (1-4)/`medium` (5)/`low` (6-9) and writes 1, 5 or 9. `list_reminders` sorts not-done items
  by due date (undated last), cuts notes to 200 characters and returns at most `limit` (default 200, cap 1000)
  with `truncated`. EventKit does not expose sections, tags, subtasks, flags or smart lists, so neither do the
  tools. Reading the Reminders database directly would add them but needs Full Disk Access for the daemon, and
  its schema is private; not done
- Structure: the adapters check arguments and the rules above, then call a `CalendarBackend` or
  `RemindersBackend` that only reads and writes. The shipped backend is `EventKit`: one thread owns the
  `EKEventStore` (it and its objects are not thread-safe) and callers block on its answer, off the async
  workers. A panic in a call (the bindings panic when EventKit returns nil where it promised an object) is caught
  and returned as an error, so the thread keeps serving. The tests run the same adapters over an in-memory backend
  (`tests/fixtures/fake_eventkit.rs`, `tests/gateway/apple.rs`). A long-lived store sees changes made elsewhere
  (checked with a reminder added by another process)
- Permission: macOS shows its prompt once per entity type and binary identity. It reads the prompt text and
  identifier from an Info.plist that `build.rs` embeds (`assets/Info.plist`, `-sectcreate __TEXT
  __info_plist`); without one the request is refused silently. The grant goes to the responsible process, which
  for an adapter is the launchd-started daemon, and is keyed to the signing identity and identifier, so it
  survives rebuilds signed by `service install` (checked across a rebuild). The adapter asks at startup, so the
  prompt appears when the daemon starts it. In testing, a request sent straight after the store was created never
  reached the privacy service; the adapter queries the store first and asks again when a request is still
  unanswered after 30 s. Until access is granted every tool fails with what to do: click Allow, or turn the
  binary on in System Settings > Privacy & Security
- Not on Linux: the EventKit code and its dependencies are macOS-only; elsewhere the subcommands exit with an
  error

### Logins (`src/logins.rs`, `src/mac/screen.rs`)

- A server with `builtin = "logins"` is served inside the daemon, over a `tokio::io::duplex` pipe that the
  ordinary upstream client connects through, so the catalog, policies, approvals and usage log treat it like
  any other server. It is in process because it needs the daemon's 1Password reader and the Mac's screen
- Config refuses a `logins` server unless `fill` resolves to `ask` with `per_call`, and refuses per-tool
  settings for tools it does not have (it has only `fill`), so a missing `policy` (the default is `allow`) or a typo cannot let
  fills through unasked. Fills run one at a time, so two calls in one `asyncio.gather` cannot interleave keys
- `fill(field, item?)` types the username, password or current one-time code (`one_time_code`) of a 1Password
  Login item into the field with keyboard focus, for an agent that drives the Mac's screen and must sign in
  without the value entering its context. There is no config of logins: the item is the one saved for the
  page's site (see Which login), or the agent's `item`. The answer is the field, host and item name; passwords
  and one-time password seeds read are added to the redactor (not usernames, which as email addresses appear
  in other servers' results and would be garbled, nor a password shorter than the redactor's 6-character
  floor, which would garble ordinary words), and the server is `sensitive` under `ask`, so neither logs nor
  scripts see them
- Only code-signed browsers: `AXUIElementGetPid` of the focused element gives the owning process, whose
  `SecCode` (`SecCodeCopyGuestWithAttributes` with the pid) must satisfy one designated requirement in a
  built-in table: Safari and Safari Technology Preview (`anchor apple`), Chrome's four channels (Google's
  requirement as `codesign -d -r-` prints it, one identifier each), and Firefox, Edge, Brave and Arc as
  `anchor apple generic` with the vendor's team id as `certificate leaf[subject.OU]`. The browser's name goes
  into `FocusedField::browser`; `None`, any other app, is refused, since an app the agent builds could
  present an Accessibility tree claiming any page. The pid is read once per check, so a process that exits
  and whose pid is reused between the two reads would be judged by its successor's signature
- Browsers that other programs can script are refused, decided in `FieldRule::check` from facts the screen
  gathers (`Exposure`): the process's arguments and environment from `sysctl` `KERN_PROCARGS2` must not turn
  on `--remote-debugging-port`, `--remote-debugging-pipe`, Marionette (by flag or `MOZ_MARIONETTE`) or
  Firefox's debugger server, with switches read as the browsers read them (one dash or two, the last one
  winning); Safari takes no such switches, so a running `safaridriver` process, which every WebDriver session
  needs, counts as remote debugging for it. "Allow JavaScript from Apple Events" must be off: Safari's `AllowJavaScriptFromAppleEvents`
  in its container's preferences plist, Chromium browsers' `browser.allow_javascript_apple_events` in any
  profile's `Preferences` under the user data directory (`--user-data-dir` when given, read as Chromium reads
  it: trimmed, and not past a `--`; an empty value means the default directory, and a relative one is left
  unconfirmed, since it is against the browser's working directory). Only a saved "on" refuses. A saved "off" proves nothing, because browsers
  write a change out seconds later (Chromium batches preference writes), and Safari's file needs Full Disk
  Access, so anything but "on" becomes a note the owner sees with the request.
  These are read once per check, not per character
- The gateway checks a `logins` `fill` before asking anyone (`FillCheck`, called from `Gateway::prepare`,
  which is async for it): it reads the focused field through the `Mac`, runs the field rule with any site
  allowed to learn every page's host, finds the login (below), and refuses without a prompt when either
  fails. On success it overwrites the `checked` argument with the host, the hosts `around` it, browser,
  warning, notes and the value's `source`, and gives the request a summary (`password into github.com in
  Safari from GitHub (Personal); could not check …`; the host and browser lead, since they come from the
  screen and a name may be the agent's words, which are quoted) that the Touch ID prompt, the Mac's own
  notification and the approval page, above the arguments, carry; the phone notification, which crosses ntfy, still names only the tool. `checked` is skipped in the
  tool's schema, so the stub does not offer it, and any value the agent passes is dropped. The server refuses
  a call without it, reads only the source in it, and sets the rule's `approved`, so the check before the
  read and the one before each character also require the field to still be on the approved host, in the
  approved browser, with no unreadable setting the owner was not shown
- Which login: while the owner is at this Mac (or there is no Mac to find them at, as for any read), the
  gateway runs `op item list --categories Login` and keeps each item's website hosts (`urls[].href`, a bare
  host read as `https://`, other schemes dropped; `src/secrets/find.rs`). An item is saved for the page when
  every page around the field is on one of its sites, a site being the registrable domain by the public
  suffix list (`psl`): `idmsa.apple.com` and `appleid.apple.com` share `apple.com`, `me.github.io` and
  `you.github.io` do not, and an address, a one-label host or a bare public suffix is a site of its own. That is how 1Password's autofill
  matches, rather than exact hosts, so sign-in hosts need no config; a site that serves other people's pages
  on its own subdomains is the cost. One match is used; several or none refuse, naming up to 10 as
  `op://vault/title` (by IDs when that would not pick the same item back) so the agent can pass one. An `item` the
  agent names, matched on vault name or ID and title or ID ignoring case, is used whether or not it is saved
  for the page; when it is not, its rule allows any site and the summary says `this item is NOT saved for
  <site>`, leaving the owner to judge. The field is found by `op item get`: the username and password by
  `purpose`, the one-time password as the first `OTP` field, and the reference built from IDs
  (`op://<vault id>/<item id>/[<section id>/]<field id>`), so a shared title cannot change which is read.
  Listing and opening run without codemode's own prompt, since the fill's approval follows; `op item get`
  answers values too, which serde drops on parsing and nothing keeps. The refusals tell the agent the titles
  of the logins saved for the site it is on, and whether a named item exists, without asking the owner
- With the owner away, this Mac's 1Password is not searched, since its prompt would wait on an unattended
  screen and the phone cannot search. A named `item` becomes `op://vault/item/<username|password|one-time
  password>`, read like any reference with an unchecked-websites note in the summary. Without one the
  source is `phone`: after approval the server sends a phones-only program read (`ProgramAsk::phones_only`,
  so no Mac turns it into a find) describing `password for <site>`, with `sign in on <host>` as the reason
  and the field, host and browser as the destination, and the owner picks the value with AutoFill or pastes
  it. A one-time code entered there (6 to 8 digits) is typed as is; anything else is taken as a seed, and a value
  read from 1Password is always taken as one, however short. With no
  phone paired the fill is refused before asking. The server's call limit is the companions' approval
  timeout plus 30 s, as for `secrets`, and a result arriving after the call was cancelled is dropped, not
  typed into whatever has focus by then. A named `item` read this way may be any category's field with that
  label
- Where a value may go is decided from Accessibility, not from the agent: the system-wide focused element, its
  role and subrole (`AXSecureTextField` for a password, `AXTextField` or `AXComboBox` for a username), and the
  `AXURL` of every `AXWebArea` above it, innermost first, so a field in a frame lists the frame's document and
  each page around it. Every one must be `https` on port 443, with a host not ending in a dot, and on one of
  the rule's sites (`Sites::Domains`) unless the rule allows any (`Sites::Any`: the first check, an item the
  owner took for a page it is not saved for, or a value picked on the phone, all still bound to the approved
  host, and the hosts of the pages around it, recorded as `around`); a web area without a readable address is
  refused, and so is a field nested deeper than 256 parents.
  A frame is checked only when the browser exposes it as a web area of its own; one it folds into the page
  around it is never seen, so its host is not checked. The rule (`FieldRule`) is platform-independent, so the
  gateway test runs it against a fake screen
- The field is checked by the gateway before the owner is asked, by the server again before the value is
  read, and again right before typing. Characters are posted as keyboard events (`CGEventKeyboardSetUnicodeString`, flags cleared,
  from a private event source so held keys do not combine) to the field's process, one at a time. Before each, the
  focused element is compared to the original (`CFEqual`) and the whole rule is checked again against the same
  host, so a page that navigates under a still-focused field stops typing too; any change stops it with an
  `Interrupted` error. A character in flight when focus moves can still land in the new element
- Item values come from `OnePassword::read_reference`, the same race and cache as server secrets, so a
  companion Mac or phone answers while the owner is away and a rotated password needs a restart. The one-time
  password field is read itself (an `item` whose vault or title holds `?` is refused, and anything after the
  title is dropped, since `?attribute=` would cache a code); its value, an
  `otpauth://totp/` URI (SHA1, SHA256 or SHA512, 6 or 8 digits, any period) or a bare base32 secret, is turned
  into the current RFC 6238 code in `companion_wire::totp` (feature `totp`, shared with the phone's core;
  `hmac`, `sha1` and `sha2` on the digest 0.11 line).
  The seed's text is redacted with fragments and the whole value without, since its label is often an email
  address; neither the seed nor the code is returned. The code is typed into a plain text field, so an agent
  that reads the screen sees it, as it would a username; it expires within one period and is useless without
  the password, which stays behind bullets
- Not defended: a username is typed into a plain field and is visible like any text, and a page's
  show-password button turns the password field into one. Code in the page, or anything driving the browser by Apple Events or a debugging port, can read
  the field after it is filled. Codex's computer use reads the accessibility tree, so the fill relies on
  browsers exposing a password field there as bullets, not its text (not checked live yet). Same-user code is
  otherwise outside the threat model (see Threat model): a browser extension, or a program the owner allowed
  to send the browser Apple Events, can still read the filled field
- Accessibility (`AXIsProcessTrustedWithOptions`, which asks macOS to show its prompt) and event posting
  (`CGPreflightPostEventAccess`) are checked on every call, and the error names the System Settings switch. The
  grant is the daemon's own, keyed to its signature

### Browser (`src/browser.rs`, `src/browser/`, `src/companion/takeover.rs`)

The `browser` builtin fills logins into agent-browser sessions and hands sessions to the owner's phone. It
talks to the session's Chromium over CDP itself (`browser/cdp.rs`, a small client over `tokio-tungstenite`
rather than a generated crate), so no secret passes through an agent-browser command.

- Finding the page: `agent-browser --session S get cdp-url` (must be `ws://127.0.0.1` or `localhost`; it never
  launches a browser) and `--json tab list` for the active tab's target, then `Target.attachToTarget` with
  `flatten`. The focused element is read in an isolated world (`Page.createIsolatedWorld`), so page script
  cannot shadow the functions used; the walk follows `activeElement` through same-origin frames, takes a
  cross-origin frame's address from `Page.getFrameTree`, and treats an out-of-process frame missing from the
  tree as another site. The top-level address is `location.href` read in the same world as the focus walk, so
  a navigation between the reads fails them instead of pairing one page's address with another's field. The
  check (`PageState::check`) is the same for an agent's fill and a phone's. `replace_text` focuses and selects
  the checked node itself and confirms it holds focus through its same-origin frames before
  `Input.insertText`, then confirms again after; a phone's fill from an offer carries the offer's site and is
  refused once the page is elsewhere.
- Approval: `Browsers::prepare` runs before the gate, like `FillCheck::prepare`, and records what it found
  under `checked` (host, site, and the source: a 1Password reference, or the phone). `fill` refuses a call
  without it and reads the page again after approval.
- Values: read by reference at the Mac (TOTP computed from the seed at fill time), or from one phone program
  read for the whole sign-in (`ProgramAsk.sign_in`, shown as `site · account`; items carry `LoginField` so the
  phone sets the AutoFill type). Unused values sit in `SignIns`, keyed by session and site, for 5 minutes as
  `Zeroizing` strings. The `site_logins` table (schema 8) keeps each site's item, account and field
  references, learned from fills at the Mac, so a fill while away can send references with sealed copies.
- Takeover: `TAKEOVER_ALPN`, a separate iroh connection per takeover from a listed, trusted phone, framed as
  in `companion_wire::takeover`. A link whose first message is `Sessions` instead of `Open` is answered with the
  session list and closed: `agent-browser session list`, each one's `get cdp-url` (which never launches a
  browser) and then its active tab, plus the profile directories under `browser_profiles` (those holding
  `Local State`) that are not running, each with the `https` page its agent-browser `<session>.target` names
  as `last_pages`, which the phone starts it at. A first message `CloseSession` runs `agent-browser --session <name>
  close` first, which quits the browser and kills it if it does not exit, but leaves its profile, then answers
  the list the same way; it waits for any start under way. `RemoveSession` moves a saved profile that is
  not running to `browser_trash` (default `~/.Trash`) as `agent-browser <session> <unix time>`, refused while
  `get cdp-url` says the browser runs or cannot say, also under the start lock. An `Open` with `start` first runs `agent-browser open` at that `https`
  address: with `--profile <browser_profiles>/<session> --engine chrome` when the session has no browser, and
  without them when it has one, since agent-browser relaunches a running browser it is given launch options
  for, losing its page. The phone sends `start` only until a link gets through, so a redial keeps the page. The gateway lays the page out with `Emulation.setDeviceMetricsOverride`
  (mobile) at the phone's scale (at most 3), screencasts JPEG with the phone's `Ack` gating
  `Page.screencastFrameAck`, polls the page state
  every 800 ms (150 ms after input), and restores with `clearDeviceMetricsOverride` and `stopScreencast`.
  Headless Chrome on macOS draws nothing while the display sleeps, so a takeover holds `caffeinate -d -u`
  (`browser::awake::DisplayAwake`), which turns the display on and keeps it on until the takeover ends.
  Headless Chrome's screencast images are one pixel per CSS pixel whatever the device scale, which is blurry
  on a 3x phone, so each one smaller than the scale asks for is swapped for a `Page.captureScreenshot`, which
  honours it. A capture draws the page again and brings on one repeat image; an image byte-identical to the
  last is acknowledged and dropped, which ends that loop.
- Handoff: `Handoffs` holds open handoffs by request id; the offer goes to every phone as a gateway-opened
  stream, like a read, with a push (`kind=handoff`). Done or Cancel from a takeover naming the id, or Cancel on
  the offer stream, answers it. The call is marked `waits_on_owner`, so the executor pauses the script's
  budget, and the upstream timeout covers the 120-minute maximum.
- Exported to spokes: a spoke calling the hub's `browser` tools drives the hub's sessions, checked by the
  hub's `prepare` as its own (see Hub and spokes).
- On a spoke (`companion/spoke.rs`, `hub/server/browser.rs`): a spoke with a `browser` server of its own runs
  its sessions in its own agent-browser and Chrome (`--engine chrome`, which agent-browser finds on Linux as
  on macOS), checks its own pages, and leaves values, approvals and phones to the hub (`Values::Hub`). The
  phone dials the spoke directly, for the list and for takeovers, and the hub vouches both ways.
  - Takeover endpoint: a second iroh endpoint on the spoke, taking `TAKEOVER_ALPN` only, with its key in
    `<state_dir>/browser.key` (0600), since a spoke has no Keychain. `[hub] browser_listen` fixes its socket;
    without it the port is random. Relays and discovery follow `[secrets] discovery`. Every
    `[hub] browser_report_secs` (1 to 30, default 30) the spoke posts its id, relay and direct addresses (at
    most 16, with any socket bound to one address, such as `browser_listen`, included even before the
    interfaces are known) to `browser/endpoint`. The hub keeps them in memory and answers with its paired
    phones' endpoint ids and names, the only phones the spoke admits; until that first answer it admits none.
    A phone the hub does not list is closed with `not paired`, and a spoke `spokes remove` drops is forgotten
    at once
  - Revocation: each answer replaces the vouched list, which every takeover on the spoke watches, so a phone
    the hub stops listing, such as one unpaired there, has its open takeovers closed with `not paired` within
    one report, not only its next dial refused. An answer stands for three reports: once that long passes
    without one (the hub is down, or no longer trusts the spoke), the list lapses, every takeover is closed
    and no phone is admitted until the hub answers again. Why a lapse rather than keeping the last list: a
    hub that cannot answer cannot revoke either, so a phone removed while the hub is down would keep its
    access. Why a separate endpoint: the spoke's companion links, if any, are its own, and the phone needs one
    id and address set per machine that the hub can vouch for
  - Why direct rather than through the hub: a relayed takeover would put every screencast image through the
    hub twice and tie each takeover to the hub's link and load. The phone already trusts what the hub says
    over its authenticated link, so the hub naming the spoke's endpoint id is enough to dial it
  - Listing: the hub's `Sessions` answer carries `machines`, each spoke reported in the last 90 s (three
    reports) with its id, relay and addresses. A hub without a `browser` server of its own still answers the
    list, with no sessions of its own, so the machines show. The phone dials each machine on a link of its own,
    in parallel, with an 8 s dial timeout, so a spoke that is down shows as unreachable in its own section
    while the rest list. Each place (the gateway or one machine) has at most one listing or session change
    under way, so every ask starts after the changes asked of it before were made. A listing asked meanwhile
    is served by the answer under way; a Close or Remove goes ahead of a listing, whose answer is then
    dropped, and after another change. So a background listing, asked before a Close or during it, cannot
    bring the session back. The phone keys machines by
    endpoint id, in its map, its sections, handoffs, pushes and every action, and shows names only: the hub
    lets two spokes share a name, and a name key would send one's actions to the other. An `Open` for a
    machine the phone has not listed yet, such as from a link, waits for a new listing of the gateway first
  - Fill: `prepare` on the spoke checks the page as on the hub, then posts the session, field, kind, host,
    site and item to `browser/source`. The hub checks the names, finds the source as for its own session
    under a `SessionAt` whose machine is `Machine::Spoke { id, name }`, so the spoke's remembered sign-ins and
    phone asks never mix with the hub's, and holds it in memory under a random grant (at most 32 per spoke,
    for the approval timeout plus 60 s). The spoke's `fill` is gated on the hub as one of its own `ask` tools,
    with `checked.source = {hub: {grant}}`. There the hub checks that the call's session, kind, site and host
    are the grant's, replaces the spoke's summary with its own, makes the grant `per_call` whatever the
    spoke's config says, and binds the grant to the request; a grant asked about once is refused a second
    gate. `browser/value` answers once, only when that request is approved, its stored row names this spoke,
    the server and the tool `fill`, and it has not expired; it removes the grant before reading. A one-time
    code is computed from its seed on the hub, so the seed never leaves it. The spoke adds a password it is
    sent to its own redactor, as for a value read there. Why bind the value to the gate request: a value
    route answering any grant would let a spoke read a value under a harmless prompt; tying it to the request
    the owner approved, in the hub's own words naming the spoke, means the prompt, the machine and the value
    always match. A hub restart drops held grants, so the agent fills again
  - Away: the phone is asked for the whole sign-in on the hub, as for the hub's own sessions, keyed by the
    spoke's `SessionAt`, and the values not yet used wait on the hub, not the spoke
  - Handoff: the spoke posts `browser/handoff` and the hub offers it to its phones as its own, with
    `PhoneHandoff.machine` set and a push whose `machine` key carries the spoke's endpoint id and
    `machine_name` its name, and whose subtitle reads `Session S on <spoke>`. The request is held until a phone answers or the deadline (at most 120 minutes),
    which the hub enforces on the offer itself, since a phone that is never reached, or takes the offer and
    never answers, would otherwise hold it whatever the spoke does. The hub refuses at once when the spoke's
    endpoint is not fresh or no phone is paired, since no phone could take it over; if offering fails it
    waits out the deadline, as a gateway's own handoff does when no phone takes it. A takeover on the spoke answering the handoff there ends the spoke's call, which drops
    the request, and the hub withdraws the offer from the phones. On a network error the spoke offers it
    again every 5 s, and a takeover can still answer it meanwhile
  - Fill from 1Password: a takeover on the spoke asks `browser/offers` for the phone's offers on the page's
    site, which the hub answers only for a phone it has paired. The sealed copies are the hub's, so the phone
    opens them with the hub's record whichever machine it dialed. For a one-time code the phone computes the
    current code from the seed, opened from an offer or typed or pasted into the code sheet
    (`companion_wire::totp`, the gateway's own code), and sends only that, so a seed never leaves the phone
    for the spoke. A 6 to 8 digit code goes as is and anything else is refused on the phone. It does the
    same on the hub
  - Linux has no `~/.Trash`, so a spoke sets `browser_trash` for Remove from the phone

### Xcode

- The `xcode` server is Xcode's own stdio bridge, `/usr/bin/xcrun mcpbridge`, with no adapter of ours. It talks
  to Xcode's background tool service (XcodeService), which runs with or without the Xcode window. Every tool
  declares an output schema, and the bridge sends `tools/list_changed`, so the catalog follows Xcode's tool set
- Approval is Xcode's: an agent must be approved, along with each project folder, and the request is raised by
  `XcodeOpenWorkspace` or `XcodeNewProject`. Through the gateway the daemon is one agent, so one approval covers
  every client; the phone policies below are the per-call layer on top. Xcode records the agent by its signature
  (`signed Q8UP8C53Y8 com.avencera.codemode-mcp` in `xcrun mcp-server status`), so the grant survives rebuilds
  signed by `service install`. A folder grant covers that folder and its subfolders, so each worktree asks again
- Starter policies: building, testing, running the scheme, reading and editing project files, build settings and
  string catalogs are `allow`, as a local agent could do the same from its shell. `RunCodeSnippet` and
  `InvokeDebuggerCommand` run arbitrary code and `XcodeRM` can delete files from disk, so those three `ask`. The
  server is not `sensitive`, so file contents reach the usage log
- `MCP_XCODE_PID` is left unset: pointed at a process that is not Xcode, the bridge never answers `initialize`

### Durability

A daemon restart, whether a deploy, a crash or a reboot, must not lose what an agent or the owner is waiting on.
State is written through to `codemode.sqlite` when it changes, never only at shutdown; every deadline is a
wall-clock epoch in milliseconds, not an `Instant`. The file is the one the rusqlite build used: turso opens it in
place, new tables arrive through the migration list (schema version 5), and a file written by a newer binary is
refused (`SchemaTooNew`).

**What persists**

- Executions: a `running` row is inserted when a script starts. The finished outcome (result JSON, printed
  output, outcome) is stored on the same row, and `wait` reads through to it when the id is not in memory, for
  `result_ttl_secs` (30 min). The payload is purged after the TTL, and oldest first once the stored results pass
  `max_retained_result_bytes`; the audit row stays. The row is written before waiters wake, so a result a client
  was told about is never missing after a crash
- Pending approvals: everything the page and the decision need (`ApprovalInfo`, deadline, grant choices, ntfy
  state). The expiry timer is re-armed from the stored deadline, and a request whose ntfy send failed
  (`unnotified`) is sent again at boot
- Client and session grants, with a wall-clock expiry. A grant is only (key, server, approval id, expiry), so
  1Password grants persist too
- Parked executions: the sealed dump and its tag, the stubs, the caller and script, the budget spent and slept,
  the output so far, the failures, the call ids and each gated call (`PreparedCall` and approval id). At boot each
  parked row is registered as running again (so `wait` works), its approvals are re-attached, and when a verdict
  or the expiry arrives the dump is verified and restored on a fresh worker exactly as in a live unpark
  (ids compared with the recorded ones). The parked row is deleted right after a successful restore, before the
  verdict is acted on: a crash from then on yields `interrupted` and never a call made twice. The delete is the
  claim: a resumed execution that finds the row already gone (another process took it) stops without acting on
  the verdict, and a process that has stopped writing never starts a call
- Enrollment links, as the SHA-256 of the token only, with label, gate and expiry; a link stays valid across a
  restart and a pending "approve the new passkey" step resumes
- Admin actions waiting on approval (enroll approval, passkey removal): the kind and target (passkey id or
  enrollment hash) are stored with the approval and re-attached at boot, so an approval decided after a restart
  still performs it
- WebAuthn ceremonies, 5 min TTL, serialized with webauthn-rs `danger-allow-state-serialisation` (the feature
  exists for server-side storage); the state never reaches the browser and stays bound to its approval id and
  choice
- Each upstream's last tool list (`tool_cache`). A server that is down at boot shows as `unavailable` with its
  cached tools, as when it drops mid-run; a `lazy` one shows as `idle` with them and does not start

**Derived and rebuilt**: the catalog and stubs (from live upstreams, with the cache standing in for a missing
one), the worker pool, the in-flight upstream connections, OAuth access in memory, and the usage log buffer.

**The sensitive exception.** Data from a `sensitive` server (1Password) stays off disk. Every durable write of a
payload goes through `Durable<T>` (`src/durable.rs`): `Durable::gate` does not even run the closure that builds the
payload when the data is sensitive, so a later caller cannot write one by accident. This covers the dump, result,
arguments and approval details of an execution that has used sensitive data (`sensitive_used`) and of any gated
call with `PreparedCall.sensitive`. What is kept is the row with a `sensitive` flag and no payload. After a
restart `wait` answers `interrupted`, saying sensitive state is not kept and the script must be run again, and
the approval page shows the request as withdrawn. Grants still persist. An integration test greps the database
file bytes for the arguments and results of a sensitive execution. Sensitivity is known only once the script has
touched a sensitive server or reached a sensitive gated call: an execution is flagged from then on, and an
approval is withheld when it is created for a sensitive call. Because `ask` servers are sensitive by default,
only an `ask` server with `sensitive = false` yields execution that can resume

**One owner per state directory.** `serve` takes an exclusive `flock` on `<state_dir>/daemon.lock` before it
touches any state and exits at once with "another daemon owns <dir>" when another process holds it; the kernel
releases the lock however the process ends. The listeners are bound next, then the previous process's leftovers
are settled, and only then do they answer. Without this a second daemon would resume the first one's parked
executions, interrupt its running ones and call an upstream twice. A finish never replaces a row that already
ended (the first terminal outcome wins). A one-off `exec` run of another process is recorded with its pid
(`executions.owner_pid`) and is left alone at boot while that process is alive and within the execution time
limit.

**Teardown freezes.** An `App` freezes its durable state (approvals stop settling, execution tasks stop writing
and are aborted) when its last handle goes away, and `serve` also holds a guard that freezes on any exit. A task
dropped during teardown therefore never marks an approval abandoned or deletes a parked row; only an explicit
outcome (a decision, an expiry, a finish, an interruption) does.

**Drain and `interrupted`.** On SIGTERM the daemon stops admitting executions (`execute` answers that the daemon is restarting), gives the
running ones `limits.drain_secs` (default 20) to finish, and parks those that wait only on approvals, which then
resume at the next boot. It then freezes durable state (so tearing tasks down cannot withdraw the approvals that
parked executions wait on) and flushes the usage log, which `serve` never did before. A script still running
after the drain, and any row still `running` and not parked at boot (a crash), becomes `interrupted`, a terminal
outcome counted in the review and in `/stats`. `wait` on it returns a restart message, the upstream calls that
recorded as completed (server, tool, status) and a warning that writes may have happened, so check before
re-running. The list comes from the usage log, so it may be incomplete: a SIGKILL loses the records still queued
for the writer thread, and an empty list never means that nothing happened. A sensitive execution that had
already finished is not called interrupted: `wait` says it finished (with its outcome), that its result is not
kept across restarts because it used a sensitive server, and not to re-run it. `serve` also warns at start when
the installed plist's `ExitTimeOut` is below the drain plus 10 s (run `service install` again).

**After a resume, tool calls resolve against the live catalog.** The catalog snapshot the script started with is
gone with the process, so a call made after the resume uses the tools and policies of the running daemon. The
script was type-checked against the old stubs, and a tool that changed shape in between fails at the call. The
stubs are stored only to restore the session. A restored dump is also run by whatever Monty worker is installed
then, which may be a newer version than the one that wrote it.

**Housekeeping.** Stored results past `result_ttl_secs`, and the oldest ones beyond the byte cap, lose their
payload at boot and then every minute, whether or not anyone calls; the audit row stays.

**The CLI** (`stats`, `review`, `exec`, `passkey list`) opens the same file beside the running daemon through
turso's `experimental_multiprocess_wal`, which every open uses (turso refuses a mix of modes). Recovery of
in-flight work runs only in the daemon, never in a CLI run, so `exec` does not touch another process's rows.

### Service

- Rust 2024, tokio, axum 0.8, rmcp, monty-pool, webauthn-rs, turso; conventions match homebased (color-eyre, thiserror, no unwrap/expect)
- On Linux (spokes) the same commands write a systemd user unit, `~/.config/systemd/user/codemode-mcp.service`
  (`Restart=always`, `TimeoutStopSec` covering the drain), and run `systemctl --user daemon-reload`, `enable` and
  `restart`. `service install` warns when the user does not linger, since the unit would stop at logout. Binaries
  are not signed there, and the companion commands are refused
- launchd agent `dev.praveen.codemode-mcp`, listening on `0.0.0.0`, Host header rules accept localhost, private, Tailscale and `*.ts.net` names (plus `extra_allowed_hosts`)
- `codemode-mcp service install` copies the running binary to `~/.local/bin/codemode-mcp` and the Monty worker
  (`worker_path`, else `.tools/bin/monty` in the current directory) to `~/.local/share/codemode-mcp/monty`, both
  through a temp file and rename, writes `~/Library/LaunchAgents/dev.praveen.codemode-mcp.plist` (RunAtLoad,
  KeepAlive, ThrottleInterval 10, PATH with `~/.local/bin` and `/opt/homebrew/bin`, stdout and stderr under
  `<state_dir>/logs/`, `ExitTimeOut` = `limits.drain_secs` + 30 s so launchd waits out the drain), lints it with `plutil`, then `launchctl bootout` (failure ignored) and `bootstrap
  gui/<uid>` (retried for 10 s), as homebased does. An explicit `--config` is pinned in the plist.
  `service uninstall` boots out and removes the plist, keeping state and installed files; `service status` and
  `service restart` (`kickstart -k`). Every one takes `--dry-run`
- With `worker_path` unset the daemon uses `~/.local/share/codemode-mcp/monty`, then `monty` on `PATH`
- `codemode-mcp config init` writes a starter config (1Password, OpenAI docs, Calendar, Reminders, Xcode) to the
  config path and refuses to overwrite; `--print` writes it to stdout
- HTTPS for the passkey page through `tailscale serve` on a dedicated port (`/` on 443 is already taken)
- Admin API (`/admin/enroll`, `/admin/passkey/remove`, `/admin/warm`, `/admin/oauth/{login,status,logout}`, and
  the browser's `GET /oauth/callback/<server>`) on a separate listener, `admin_listen` (default `127.0.0.1:7682`, must be
  loopback). `tailscale serve` proxies phone traffic from 127.0.0.1 to the main listener, so a peer check there would
  admit the tailnet; the admin listener is never proxied, checks the socket peer (not the Host header) and refuses
  requests carrying proxy headers
- `/healthz` reports each upstream's name, state, tool count and a coarse error category only; raw connection
  errors (URLs, commands, paths) stay in local logs. Errors handed to scripts keep the server name and category;
  MCP error and tool error text is passed through after configured header values, env values and URL query
  strings are redacted
- Config: `~/.config/codemode-mcp/config.toml`; state: `state_dir` (default `$XDG_STATE_HOME/codemode-mcp` or
  `~/.local/state/codemode-mcp`): `codemode.sqlite`, `snapshot.key`
- Notifications: `[notify.ntfy]` (`server`, default `https://ntfy.sh`; `topic`; optional `token_file`), the same shape
  as homebased. Without it the `[notify.ntfy]` section of `~/.config/homebased/config.toml` is used
  (`notify.homebased_config` overrides the path). The topic and token are never logged

Example 1Password server block:

```toml
[servers.onepassword]
command = "1password-mcp"
policy = "ask"            # sensitive defaults to true for ask servers

[servers.onepassword.tools.create_environment]
grant = "per_call"
[servers.onepassword.tools.rename_environment]
grant = "per_call"
[servers.onepassword.tools.append_variables]
grant = "per_call"
[servers.onepassword.tools.create_local_env_file]
grant = "per_call"

[servers.onepassword.warm]
calls = [{ tool = "authenticate" }, { tool = "list_environments" }]
```

## Decisions

- Existing upstreams move behind codemode-mcp; their direct agent entries are removed once it works (a direct 1Password entry would bypass phone approval)
- 1Password policy: read tools `ask` with session grants (15 or 60 min); write tools (`create_environment`, `rename_environment`, `append_variables`, `create_local_env_file`) `ask` on every call
- Approval notifications reuse homebased's ntfy topic; the notification names the client and tool only, arguments stay on the passkey page
- Approvals served over `tailscale serve` on HTTPS port 8443; pending approvals auto-deny after 10 minutes
- Admin endpoints get their own loopback listener rather than a peer check on the proxied main listener
- Denied and expired approvals raise `PermissionError`, caught in scripts as `OSError`
- Approval waits release the worker through sealed dumps, which are also written to the database so a parked execution survives a daemon restart (sensitive ones excepted, see Durability)
- With a passkey enrolled, adding or removing passkeys needs an existing passkey's approval and every request is
  announced; hostile same-user code is out of scope (see Threat model)
- OAuth registrations and tokens are committed together at the end of a login, in SQLite
- T3 Code stays outside the gateway for now
- No homebased adapter: agents drove homebased through its CLI about 3,800 times against 8 through the gateway.
  It holds no secret the agent shouldn't see, its flow is submit then wait for the callback with little to chain,
  and `ask` on submits held nothing back while the CLI sits in the same shell. Revisit for agents without a shell
- Xcode goes through Apple's `mcpbridge` unchanged rather than an adapter: its tools already declare output
  schemas, and Xcode owns the agent and folder approvals
- Calendar and Reminders go through EventKit rather than CalDAV: no password to store, every account the Mac
  shows, and a one-time macOS grant kept across rebuilds by the stable signature. They stay local; exposing them
  to ChatGPT would need endpoint authentication first (see Non-goals)
- Other machines use the hub over the tailnet rather than holding their own 1Password and sign-ins: one place
  approves, one set of tokens, and Touch ID or a passkey at the owner's hand for every machine. Spokes start
  every exchange, so the hub needs no inbound path to them and nothing is discovered
- A spoke's own browser sessions run on the spoke, in full Chrome, and the phone dials the spoke directly for
  them, both the list and takeovers. The hub vouches for each side to the other: it lists the spoke's
  endpoint to its phones, and tells the spoke which phones it paired. Values stay on the hub until a fill the
  owner approved naming the spoke
- No tool returns `Any`; `Any`, `cast` and `type: ignore` in scripts are refused; the review decides whether to tighten or relax (see Type strictness)

## Known gaps

- A sensitive execution cannot survive a restart (by design); the script has to be run again
- The usage log is written by a background thread, so a SIGKILL or power loss drops the records not yet written
- A parked dump restored after a Monty worker upgrade may be refused or behave differently; such an execution
  ends as an error, not a silent wrong answer
- Calls after a resume use the live catalog, not the one the script was checked against
- `flock` is advisory and local: a state directory on a network file system is not protected from two daemons
- Calendar and Reminders: an edit that lands between the `last_modified` check and the save is overwritten;
  an occurrence moved more than 31 days from its place in the series cannot be found; Reminders' tags, sections, subtasks and flags are not
  reachable through EventKit. A reminders fetch that times out (30 s) is cancelled, and a completion already
  running is waited for (20 s more) so it does not overlap the next call; one still running after that can

- A spoke whose trust was refused asks again only after it restarts
- A spoke that gives up on a request (the script was cancelled or timed out) does not tell the hub, so the owner
  is still asked, and an approved call of a hub tool stays unused until its deadline
- A spoke's request for `op://` references in its config that was open when the hub restarted is withdrawn; the
  spoke asks again on its next attempt
- A spoke's fill whose source the hub held when it restarted is refused; the agent fills again. A spoke's
  takeover endpoint is listed only once the spoke reports it, up to `browser_report_secs` (30 s by default)
  after either machine starts, and a phone that cannot reach the spoke's addresses or relay sees its section
  as unreachable. A phone unpaired on the hub keeps its takeovers on a spoke until the spoke's next report
- Program writes: how `op item get --format json` shows a passkey was not confirmed (no item with one was read),
  so every `LOGIN` and `PASSKEY` item is refused whatever its JSON shows, and any other item is refused when its
  JSON names a `passkey` key or type. If `op` left a passkey out of the JSON of an item of another category, a
  write to it would overwrite that passkey (restore it from the item's history). That `op` keeps attached files was
  read from its binary and is checked on every edit, but not yet seen on a real item. Two Macs that
  both approve one write at the same moment can each add a field or create an item that did not exist yet

## Open questions

- Whether a sensitive execution could be resumed after a restart without writing its dump to disk (it would need a key held outside the daemon)
- 1Password session lifetime across app lock
- OS-user separation for the daemon and its state, which would extend the threat model to same-user code
