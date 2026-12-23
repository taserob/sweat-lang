# Linux file dialogs (`sweat_ui.file_dialog`)

Native open/save dialogs on Linux through the standard XDG desktop
portal, `org.freedesktop.portal.FileChooser`, over `std.dbus`
(zero-libc, no `libportal`, no GTK/Qt loader). This is the portal the
user's desktop already presents for sandboxed and native apps alike;
the client never draws its own dialog and never touches the
filesystem itself — it asks the portal, then validates and decodes
what comes back.

```text
client ──AddMatch Response (once)───────────▶ session bus
client ──OpenFile(parent, title, options)──▶ org.freedesktop.portal.Desktop
       ◀── Request object path ──────────────  /org/freedesktop/portal/desktop
portal ──Response(0, {uris, ...}) signal──────▶ client   (user picked)
portal ──Response(1, {}) ─────────────────────▶ client   (user cancelled)
client ──Request.Close()──────────────────────▶ portal   (timeout/cancel)
```

## Quick start

```sweat no_run
module choose.main
use std.io (println)
use sweat_ui.file_dialog (
  FileDialogClient, FileDialogOptions, FileFilter, file_dialog_status_name
)

fn main() io {
  var opts = FileDialogOptions.new("Pick a file")
  opts.filters.push(FileFilter.glob("Text", "*.txt"))
  match FileDialogClient.connect("") {
    .ok(client) {
      var cli = client
      let result = cli.open_file(ref opts, 120000u64)
      println(file_dialog_status_name(result.status))
      for path in result.paths { println(path) }
      cli.close()
    }
    .err(e) { println(e.message) }
  }
}
```

The one-shot helpers `open_file` / `save_file(options, timeout_ms)`
wrap start + wait and fold start failures into the result status
(`no_service`, `invalid_options`, `invalid_request`,
`invalid_response`, `io_error`) for callers that prefer a single
result channel. `start_open` / `start_save` fail with `IoError`
instead, for callers that want the error text.

For embedding in an event loop, drive the pending dialog yourself:

```sweat
module save_dialog
use sweat_ui.file_dialog (FileDialogClient, FileDialogOptions, FileDialogPending, FileDialogResult)

fn start(inout cli: FileDialogClient) io fails IoError -> FileDialogPending {
  let opts = FileDialogOptions.new("Save file")
  cli.start_save(ref opts)?
}

fn frame(inout cli: FileDialogClient, inout pending: FileDialogPending, escape: Bool) io fails IoError -> FileDialogResult {
  if escape { let _ = cli.cancel(inout pending) }
  cli.try_poll(inout pending)?
}
```

## API

| Item | Meaning |
|---|---|
| `FileDialogClient.connect(session_override)` | Connect to the session bus (`""` reads `DBUS_SESSION_BUS_ADDRESS`; fails explicitly when unset or unparsable). Uses the same `unix:` address parser as the AT-SPI client. |
| `client.portal_available()` | `NameHasOwner(org.freedesktop.portal.Desktop)` probe. |
| `client.start_open(ref options)` / `start_save(...)` | Send `OpenFile`/`SaveFile`, validate the returned Request path, return a `FileDialogPending` without waiting for the user. |
| `client.try_poll(inout pending)` | One nonblocking step (at most one frame). Returns the pending result while the dialog is open. |
| `client.wait(inout pending, timeout_ms)` | Poll in 25 ms slices until the response arrives or the budget expires. On expiry it sends `Request.Close` and returns `timeout`. `0` means a single poll, then timeout. |
| `client.cancel(inout pending)` | Send `Request.Close` (no reply expected) and finish as `cancelled`. Returns false when already done. |
| `client.open_file` / `save_file` | One-shot start + wait; start errors map onto result statuses. |
| `client.close()` | Close the bus connection. |

`FileDialogResult` carries `status`, the portal `response` code,
decoded local `paths`, the raw `uris`, any `choices` the user made,
`current_filter_label`, and a human-readable `message`.
`FileDialogPending` exposes `request_path`, `handle_token`,
`expected_sender`, `done`, and `ignored_count` (Response signals
rejected by the sender/path checks — see below).

Statuses: `pending`, `success`, `cancelled` (portal response 1),
`ended` (portal response 2, interaction ended another way),
`timeout` (local budget expired; request closed), `no_service`,
`invalid_options`, `invalid_request`, `invalid_response`,
`io_error`. Map them with `file_dialog_status_name(status)`.

Use one in-flight dialog per client at a time: `try_poll` consumes
one frame for the pending it is given, so interleaving two pendings
on one connection can drop the other's response (it is counted in
`ignored_count`). Sequential dialogs on one client are fine.

## Options mapping

`FileDialogOptions.new(title)` starts from portal defaults
(`modal: true`, single selection, files, no filters, no parent).
Fields map onto the portal vardict as follows:

| Sweat field | Portal option |
|---|---|
| `title` | method argument (required, 1..1024 bytes, no controls) |
| `parent_window` | method argument: `""` or a window identifier such as `x11:4242` or `wayland:<token>` (bounded `scheme:rest`, no spaces/commas) |
| `handle_token` | `handle_token` (`s`); generated (`sweat_fd_<pid>_<seq>_<ms>`) when empty |
| `accept_label` | `accept_label` (`s`), omitted when empty |
| `modal` | `modal` (`b`) |
| `multiple`, `directory` | `multiple`/`directory` (`b`), `OpenFile` only |
| `filters` | `filters` (`a(sa(us))`): each `FileFilter` label plus glob patterns (kind 0) and MIME types (kind 1, `type/subtype` or `type/*`) |
| `current_filter_index` | `current_filter` (`(sa(us))`), sent when `>= 0` |
| `current_name` | `current_name` (`s`), `SaveFile` only, plain file name |
| `current_folder` | `current_folder` (`ay`, NUL-terminated), absolute path |
| `current_file` | `current_file` (`ay`, NUL-terminated), absolute path, `SaveFile` only |

Invalid combinations (empty title, malformed parent window, filter
without patterns, out-of-range `current_filter_index`, `multiple` or
`directory` on save, …) fail `start_*` with
`file_dialog: invalid options: …` before any portal call is sent.

## Request-path and sender validation

The portal returns a Request object path of the form
`/org/freedesktop/portal/desktop/request/<SENDER>/<TOKEN>` where
`SENDER` is the caller's unique bus name with `:` removed and `.`
replaced by `_`. Because the client chooses the token up front, it
predicts the exact path before calling, subscribes to
`org.freedesktop.portal.Request.Response` *before* `OpenFile` (so a
fast response cannot race the subscription), and then requires:

- the returned handle to equal the predicted path exactly
  (`invalid request path` otherwise — no `Close` is sent to an
  unexpected path),
- the reply's sender to be the validated owner of
  `org.freedesktop.portal.Desktop` (looked up with `GetNameOwner`),
- each `Response` signal to come from that same sender on that same
  path; anything else is dropped and counted in `ignored_count`.

## Response validation and URI decoding

A `Response` body must have signature `ua{sv}` with a response code
of 0, 1 or 2. Results are checked key by key: `uris` must be an
`as` variant free of duplicates, `choices` an `a(ss)`, and
`current_filter` an `(sa(us))` with entry kinds 0/1. Unknown keys
are structurally validated and skipped, so newer portals stay
readable. Trailing bytes, wrong variant types, duplicate keys and
oversized arrays all become `invalid_response`. On success the URI
count must match the request (exactly one for save and for
single-selection open).

Every URI must decode through `decode_file_uri` (also public for
callers handling URIs from elsewhere). It accepts only local
`file://` URIs — empty host or `localhost` — with an absolute path,
and enforces, in order: total length ≤ 8192 bytes; raw bytes are
printable ASCII (non-ASCII, spaces, controls, `?`, `#` and other
URI-forbidden punctuation must arrive percent-encoded); `%XX`
escapes must be well-formed and never decode to NUL, a control, or
an encoded `/` separator; the decoded path is ≤ 4096 bytes, valid
UTF-8, and free of `.`/`..` components. One trailing slash
(directory picks) is stripped, except for the root `/`.

## No-service behaviour

There is no fallback dialog and no silent activation. `connect`
fails when `DBUS_SESSION_BUS_ADDRESS` is unset. `start_*` first
resolves the owner of `org.freedesktop.portal.Desktop`; when nobody
owns it they fail with
`file_dialog: no portal service: org.freedesktop.portal.Desktop is
not owned on the session bus`, and portal calls additionally carry
`NO_AUTO_START` so a missing portal can never be bus-activated as a
side effect of asking. A `ServiceUnknown` error mid-call maps to
the same message. `open_file`/`save_file` surface this as the
`no_service` status.

## Tests

`tests/test_ui_file_dialog.py` builds a consumer against this
package and runs it against an independent Python (libdbus) mock
portal on a private `dbus-run-session` bus. The mock needs `dbus-python`
and PyGObject with GLib (`python3-dbus` and `python3-gi` on Ubuntu).
Set `SWEAT_UI_PORTAL_PYTHON` to select a specific interpreter.
The test includes wire-format assertions
on the exact `OpenFile`/`SaveFile` arguments the mock receives,
happy open/save, the pollable slow path, cancellation and timeout
(actually observing `Request.Close`), a rogue emitter racing a
genuine response, and a battery of malicious replies (wrong handle,
non-local/malformed/oversized URIs, bad response codes, wrong
variant and signature types, duplicate/missing results). The user's
session bus and any real portal are never contacted, and no real
desktop interaction happens. Run it with:

```bash
python3 tests/test_ui_file_dialog.py --compiler ./build/sweat-stage2
```
