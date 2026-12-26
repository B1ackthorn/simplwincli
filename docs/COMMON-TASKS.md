# Common tasks

Everyday commands. `STORE` is the asset store from [First run](FIRST-RUN.md); `P` and `L` are a locked project's `simplwin.project.json` and `simplwin.lock.json`.

## Inspect and lint

These run offline and need only the Python package.

```sh
simplwin render config examples/and-gate/AndGate.smw
simplwin lint examples/and-gate/AndGate.smw
```

### Check for missing connections

Aim for **0 errors, 0 warnings and 0 notices**. Run `simplwin lint Room.smw` and trace both ends of each
signal. `pin.read_never_written` means an input has no driver. `pin.written_never_read` means an output
has no destination. Check the join number, name and direction. Wire the missing end of every used signal.

For an intentionally unused join, keep a meaningful name and prefix it with `//`. To mark an existing
spare, use the [layout preview below](#organize-logic) with the **Sg** handle from lint and the exact
current name. The symbol or device handle identifies the owner of the pin.

```json
{"spare_signals":[{"handle":42,"name":"Lectern_Spare"}]}
```

Check the pin shown in the preview. Saving the copy changes the name to `//Lectern_Spare` and preserves
the pin and signal handle. This requires a unique, unprefixed signal on exactly one pin. A named `//`
signal suppresses the missing connection diagnostics and can still appear in the debugger. Check the
matching `.sig` before watching it. `resolve_signal` uses regular expressions. For `//Lectern_[Ready]`,
search for `Lectern_` and verify the full name and type. Never hide an unfinished connection or add
dummy logic to clear a message.

Lint and build the copy again. For an IDE handoff, check **Project → Recompile All** in SIMPL Windows
when available. Report any remaining messages. The lint totals and IDE compiler counts can differ.

## Start a new program

After [setup](FIRST-RUN.md), create an empty project from the exact name of a processor model.

```sh
simplwin project --store "$STORE" create CP4N room
P=room/simplwin.project.json L=room/simplwin.lock.json
```

This writes `room/Program/room.smw` with its manifest and lock. Choose a new folder outside the asset
store. Its name also names the program. The folder appears only after the native compiler builds the
program.

These commands add an Ethernet peer and build the edited project in `room-peer`. The example uses
loopback. Set `address` in a copy of `add-peer.json` for a remote system.

```sh
simplwin author device-tree-draft --manifest "$P" --lock "$L" --store "$STORE" \
    --operations examples/ethernet-room/add-peer.json > room-peer.json
simplwin author device-tree-apply --manifest "$P" --lock "$L" --store "$STORE" \
    --edit room-peer.json --output "$PWD/room-peer.smw" --authorize-write
simplwin project --store "$STORE" adopt room/Program/room.smw room-peer --installed \
    --entrypoint-source room-peer.smw
P=room-peer/simplwin.project.json L=room-peer/simplwin.lock.json
simplwin build smw --store "$STORE" --manifest "$P" --lock "$L" --output room-peer-build
```

The edited program is `room-peer-build/room.lpz`. `room` is still empty, so use `room-peer` and
`room-peer-build` in the [archive command](FIRST-RUN.md#adopt-build-and-export).

Keep `P` and `L` on the newest project after each edit.

- A [device edit](#add-an-ethernet-device) saves a `.smw`. Adopt `room/Program/room.smw` into another new
  folder with that file as `--entrypoint-source`.
- [Organizing](#organize-logic) or a [logic edit](#edit-stock-logic) saves a complete project. Set `P` and
  `L` to its manifest and lock.

Over MCP, start with `create_program_project(model="CP4N", output_name="room", authorize_write=true)`, then
[adopt and build each edit](../src/mcp_server/README.md#programming-standards).

Lint can report `sm.no_io` until the program has connections.

A mistyped model is refused with similar names. A processor that SimplWinCLI cannot construct with
certainty is refused with a code such as `DEVICE-TREE-UNPROVEN`. Under `unproven`, the result lists
settings that the database does not state. SIMPL Windows may choose other values for a new program, so
review it there when you can.

## Organize Logic

Use `simplwin lint Room.smw --rule-set organization` to spot crowded folders, missing or duplicate
subsystem names and repeated modules that need distinct comments. These are suggestions. Default lint
and builds keep their existing checks.

On a [new](#start-a-new-program) or [adopted project](FIRST-RUN.md), list the Logic root, then pass
`--parent` with a folder handle to see its children. The list is in SIMPL order. Use `--offset` with
`next_offset` for another page.

```sh
simplwin project --store "$STORE" organize "$P"
```

To group a run of siblings, put their first and last **handles** in `layout.json`. Here two or more
consecutive symbols go under Local HDMI in the same room. Replace the numbers with handles from the
listing. Omit `last` for a single item.

```json
{"groups":[{"first":20,"last":24,"path":["Local HDMI"]}]}
```

```sh
simplwin project --store "$STORE" organize "$P" --layout layout.json
simplwin project --store "$STORE" organize "$P" --layout layout.json --output organized --plan-sha256 "$PLAN"
```

Set `PLAN` to the first command's `plan_sha256` after reviewing the preview. The second command checks
the layout, source and lock against that preview. The new folder contains just the program source, manifest
and updated lock. Dependencies stay in the same asset store. Build the copy before sharing it as an
[IDE archive](FIRST-RUN.md#share-a-program). Grouping can change IDE numbers such as
`S-3.2` and module-local debug paths. Use the matching new `.sig` file.

- For new work, `--standard` in place of `--layout layout.json` creates or reuses System, Components,
  Sources, Locations and Interfaces. It leaves existing symbols in place.
- For a custom layout, `{"folders":[["Locations","101 Boardroom","Local HDMI"]]}` creates only missing
  folders from the Logic root. The `folder_handles` and `group_handles` arrays follow the input order.
  Use these handles only with the saved copy's manifest and lock.
- `{"labels":[{"handle":20,"text":"Lectern plate EDID"}]}` names a subsystem or fills an empty symbol
  comment. It preserves existing nonblank symbol comments.

## Edit stock logic

Add an OR gate to the AND-gate example. `intent-plan` previews it; `intent-bundle` writes a new project.

```sh
simplwin project --store "$STORE" adopt examples/and-gate and-gate --installed
P=and-gate/simplwin.project.json L=and-gate/simplwin.lock.json
simplwin author intent-draft --manifest "$P" --lock "$L" --store "$STORE" --operations examples/and-gate/add-or.json > or.json
simplwin author intent-plan --manifest "$P" --lock "$L" --store "$STORE" --intent or.json
simplwin author intent-bundle --manifest "$P" --lock "$L" --store "$STORE" --intent or.json --output and-gate-or --authorize-write
simplwin build smw --store "$STORE" --manifest and-gate-or/simplwin.project.json --lock and-gate-or/simplwin.lock.json --output or-build
```

On your own project, keep your current manifest and lock and choose new output folders. The input handles in `add-or.json` belong to the example. An empty project has neither input. In a copy, set `parent` to your Logic folder, bind inputs to your signals and declare new signals as shown for `either-on`.

In the `.smw` text a handle is the `H=` of an `ObjTp=Sm` (symbol) or `ObjTp=Sg` (signal) record. Over MCP, `program_inspection_page` and `read_symbol` show handles only for programs under the programs root. For a project in your outputs, list Logic symbols with `organize_program` or read the `.smw` with `read_output_artifact`.

To insert a Crestron module, see [First run](FIRST-RUN.md#insert-an-official-module).

## Share an edited program

Use the project and build from the previous example to make a [SIMPL Windows archive](FIRST-RUN.md#share-a-program).

```sh
simplwin project --store "$STORE" archive and-gate-or and-gate-handoff --build-result or-build/compile-result.json
```

## Use SIMPL+ libraries

| Directive | File to supply |
| --- | --- |
| `#USER_LIBRARY "LevelMath"` | `LevelMath.usl` holds SIMPL+ functions and constants. Include any libraries it calls. |
| `#USER_SIMPLSHARP_LIBRARY "Mixer"` | `Mixer.clz` holds compiled C# code. Check the [processor target](FIRST-RUN.md#choose-the-processor-target) before you build. |

Put the files beside the job or in the configured SIMPL+ user folder before adoption. Use bare names in the directives. After changing a library, adopt the updated inputs again so the lock records the new bytes.

You can adopt a job with a missing `.clz` to find out which file requested it. Run `simplwin render inputs Room.smw --manifest "$P" --lock "$L" --store "$STORE"` or use MCP `program_input_references` with the manifest, lock and `section="references"`. Restore missing dependencies and adopt again before building or archiving.

A module can call functions and use constants from its direct `.usl` imports. Each library compiles separately. The compiler rejects circular imports and module-level variables or I/O in a library. Installed `#CRESTRON_LIBRARY` sources (`.csl`) remain unsupported. Stock SIMPL# libraries use a different directive, `#CRESTRON_SIMPLSHARP_LIBRARY`.

## SIMPL+ files need CRLF line endings

Keep `.usp` and `.usl` files in CRLF line endings. SIMPL Windows ends a SIMPL+ line only at a carriage return: in a file saved with Unix (LF) endings it silently drops everything after the first `//` comment, fails a `#HELP_BEGIN` block with "End of file reached", and reports every error on line 1. SimplWinCLI builds such a file as written and converts it to CRLF in every archive it writes, but adoption, `simplwin build` and `simplwin lint` warn about it so the copy in your folder is fixed too. Both compilers read files with bare CR endings. In Git, add this line to `.gitattributes`:

```
*.usp text eol=crlf
*.usl text eol=crlf
```

## Add an Ethernet device

This example adds an Ethernet Intersystem Communications link to another control system. It leaves `address` as `null`, so set it to that system's address in a real program.

```sh
simplwin project --store "$STORE" adopt examples/ethernet-room ethernet-room --installed
P=ethernet-room/simplwin.project.json L=ethernet-room/simplwin.lock.json
simplwin author device-tree-draft --manifest "$P" --lock "$L" --store "$STORE" --operations examples/ethernet-room/add-peer.json > ethernet-peer.json
simplwin author device-tree-apply --manifest "$P" --lock "$L" --store "$STORE" --edit ethernet-peer.json --output "$PWD/ethernet-peer.smw" --authorize-write
```

`device-tree-plan --edit ethernet-peer.json` previews it. To build the edit or make another, adopt the example into a new project with `--entrypoint-source "$PWD/ethernet-peer.smw"` and use that project's manifest and lock.

For your own project, skip the first two lines. Edit a copy of `add-peer.json` with a free `ip_id` and your own names, then adopt your original `.smw` instead of the example.

`simplwin catalog lookup --store "$STORE" DM-NVX-384` checks a model against the device database.

The catalog writes the operation for another device. Search for it, then put a result whose `insertable` is true into `describe.json`:

```sh
simplwin catalog library --store "$STORE" --kind device "TCP/IP Client"
simplwin catalog library --store "$STORE" --request describe.json
```

```json
{"action": "describe", "library_id": "crestron", "version": "VERSION", "entry_id": "ENTRY", "section": "construction"}
```

`content_json` holds the `operation`; save it in an array for `--operations`. Fill in `ip_id`, the signal names and any empty parameter. `pin_cues` names the pins to bind.

For a TCP/IP Client, set `address` to the IP address or hostname of the device it connects to, for example `"192.0.2.50"`. Set the port parameter to that device's port, written as a constant such as `41794d`. If `address` stays `null`, the program saves the default from the device database, or `127.0.0.1` when there is none.

## Build a SIMPL# library

For **3-Series**, use the original `.clz` from the Crestron SIMPL# plugin when you have it. If you need to package existing DLLs, add `--series 3` to `simplwin build simplsharp-clz` or pass `series=3` to the MCP tool `package_simplsharp_clz`. This checks [Compact Framework references and embedded signatures](FIRST-RUN.md#choose-the-processor-target) before writing the archive. Packaging preserves the DLLs and cannot sign them.

The following example targets .NET Framework 4.7.2 for **4-Series**.

`simplwin build simplsharp-clz` packages an assembly that is already built, so compile the C# first. The library example locks an asset snapshot, `example/simplsharp@1.0`, that holds the compiler profile for your .NET SDK. Create it once per store:

```sh
simplwin build simplsharp-profile --target-profile cleanroom/simplsharp/minimal-v1 > profile.json
simplwin assets --store "$STORE" import profile.json --asset-id example/simplsharp/profile --version 1.0 \
    --kind compiler-profile --logical-path profiles/simplsharp.json --source-uri local://example/profile \
    --license-class public --distribution full-mirror
python - <<'PY'
import hashlib, json, pathlib
digest = hashlib.sha256(pathlib.Path("profile.json").read_bytes()).hexdigest()
pathlib.Path("snapshot.json").write_text(json.dumps({"schema_version": "simplwin.asset-snapshot/v1",
    "snapshot_id": "example/simplsharp", "version": "1.0", "state": "candidate", "compatibility": {}, "validation": {},
    "created_utc": "2026-01-01T00:00:00Z",
    "assets": [{"asset_id": "example/simplsharp/profile", "version": "1.0", "sha256": digest}]}))
pathlib.Path("gates.json").write_text(json.dumps({"integrity": "passed", "provenance": "passed", "license": "passed"}))
PY
simplwin assets --store "$STORE" snapshot-create snapshot.json
simplwin assets --store "$STORE" snapshot-validate example/simplsharp 1.0 --gates gates.json
```

Then compile the library and package the DLL:

```sh
cp -r examples/simplsharp/lib sharp-lib
simplwin project --store "$STORE" resolve sharp-lib/simplwin.project.json --output sharp-lib/simplwin.lock.json
simplwin build simplsharp --manifest sharp-lib/simplwin.project.json --lock sharp-lib/simplwin.lock.json \
    --store "$STORE" --output "$PWD/sharp-lib-build" --offline
simplwin build simplsharp-clz --series 4 --name ExampleMath --input-root sharp-lib-build --assembly ExampleMath.dll \
    --minimum-firmware 1.007.0017 --version 1.0.0.0 --output "$PWD/ExampleMath.clz"
```

## Build a SIMPL# Pro program

This example targets 4-Series.

```sh
cp -r examples/simplsharp/pro sharp-pro
simplwin build simplsharp-pro-inputs --store "$STORE" --target-profile example/simplsharp-pro/net472-v1 \
    --manifest sharp-pro/simplwin.project.json
simplwin project --store "$STORE" resolve sharp-pro/simplwin.project.json --output sharp-pro/simplwin.lock.json
simplwin build simplsharp --manifest sharp-pro/simplwin.project.json --lock sharp-pro/simplwin.lock.json \
    --store "$STORE" --output "$PWD/sharp-pro-build"
```

The processor package is `sharp-pro-build/ExamplePro.cpz`.

## Load a program and check it

[Load a program and check it](LOAD-AND-CHECK.md) takes a build into an empty slot, checks it with a scenario, and empties the slot again. `simplwin scenario draft` and `simplwin transaction draft` write the two documents it needs.

## Deploy with rollback

Start with the [verified host key and target policy](LOAD-AND-CHECK.md#1-read-the-processors-identity) and the exact `Running.lpz` already in the slot. During adoption add `--target-policy target.json --rollback-lpz Running.lpz`. For a production policy, also add `--truth-table table.json` at adoption and to both build-and-run commands. Check the [policy format](../src/simpl_uploader/schemas/target-policy-v1.schema.json) and use a private directory outside the clone for builds and records.

Set `P` and `L` to the resulting manifest and lock. Set `ACTOR` to the operator's ID. Rehearse offline first.

```sh
simplwin deploy build-and-run --plan-only --manifest "$P" --lock "$L" --store "$STORE" --build-output try-1 \
    --rollback-lpz Running.lpz --target-policy target.json --actor-id "$ACTOR" --slot 1 --known-hosts known_hosts
```

A matching `--running-compiled-on` value only checks the time you supplied. The plan lists the installed file check under `at_contact`.

After approval, replace `--plan-only` with `--authorize-live --credential-file console.env` and choose a new `--build-output` folder. Keep the exact new LPZ. The live command checks the slot against the rollback archive before replacing it. If a post-load check fails, it tries to reload and verify the old program. Check the state before retrying. `rolled_back` means verification succeeded. `rollback_failed` means you need to inspect the processor.

For a later restore, pass the exact archive now running as `--current-lpz`. Without it the tool expects the slot to match `Running.lpz` already. Replace `Current.lpz` with the saved candidate path.

```sh
simplwin deploy restore-rollback --lock "$L" --rollback-lpz Running.lpz --current-lpz Current.lpz \
    --target-policy target.json --actor-id "$ACTOR" --slot 1 --known-hosts known_hosts \
    --credential-file console.env --authorize-live
```

## Read errors and console output

Console lines don't name their slot, so filter on text your program prints. `console.env` holds `CRESTRON_USER=` and `CRESTRON_PASS=` lines, mode 0600.

```sh
simplwin session diagnose "$PROCESSOR" --slot 1 --known-hosts known_hosts --credential-file console.env \
    --error-log --console-seconds 15 --contains EXAMPLE-PRO
```

Through MCP, use `field_open`, `field_probe` and `field_close` to read a running program. Each write needs operator approval, `authorize_live=true` and `acknowledge_unverified_source=true`. The source you supply may differ from the program on the processor.

## Read Crestron Home logs

Did the keypad press or the scheduled event show up at 6 pm? Start with a saved log. Keep the processor filenames, `YYYY-MM-DD.log` for the current log and `Log-YYYY-MM-DD.bac` for an archive.

```sh
simplwin home log-read saved-logs --date 2026-12-21 --since 17:59 --until 18:01
simplwin home log-read saved-logs --kind scene-recall --contains Evening
simplwin home log-read saved-logs --kind other --contains '|Warning|'
```

A `macro` row marks a start. Look for `macro-step` and `macro-finished` to check what else Home recorded. An unnamed macro has `name: null`. Shade scene recalls carry `subsystem: "Shades"`.

For a live read, `log-fetch` reads `/rm/SeawolfDiagnostic` over SFTP. It needs a pinned host key and an authorized console login. Use `--output` to keep a private, redacted copy and search it without another login.

```sh
simplwin home log-fetch --host "$PROCESSOR" --known-hosts known_hosts --credential-file console.env \
    --from-date 2026-12-20 --to-date 2026-12-22 --output home-logs
simplwin home log-read home-logs --kind error --newest-first --limit 20
```

| Filter | Meaning |
|---|---|
| `--list` | List retained files and ages without reading records. |
| `--today`, `--date` | The newest current log or one or more named days. Fetch defaults to the current log. Saved reads default to all captured days. |
| `--from-date`, `--to-date` | An inclusive range of up to 31 days. |
| `--since`, `--until` | Processor-local `HH:MM[:SS]` on each day, or `YYYY-MM-DDTHH:MM[:SS]` to cross midnight. |
| `--kind` | Repeat to combine kinds. The default includes `schedule-registered`, `schedule-fired`, `button`, `macro`, `macro-step`, `macro-finished`, `scene-recall` and `error`. Use `timeline` to include trace records too. Request `other` separately. |
| `--contains`, `--limit`, `--offset`, `--newest-first` | Search redacted lines. Pages default to 50 records, up to 200 or 48 KiB of records. Continue with `next_offset`. |

In MCP, use `field_home_log` once through the [authorized field route](../src/mcp_server/README.md#sign-in). No SIMPL program or slot is required. Verify an unknown host fingerprint independently before passing it as `accept_host_key`. Use `home_log_read` with the returned `call_id` for later pages or give it a saved `path` under the programs root.

```json
{"tool": "field_home_log", "arguments": {"host": "processor.example", "since": "17:59", "until": "18:01"}}
{"tool": "home_log_read", "arguments": {"call_id": "0123456789abcdef0123456789abcdef", "kinds": ["schedule-fired", "macro-step"]}}
{"tool": "home_log_read", "arguments": {"call_id": "0123456789abcdef0123456789abcdef", "file_name": "2026-12-21.log", "offset": 0}}
```

- Use `file_name` with `call_id`, `offset` and `limit` to page the retained redacted lines, including events the parser did not recognize. A capture keeps the selected days, even when a time or kind filter returns no matches.
- A registration gives the computed trigger time. The reader preserves signed event IDs as logged. Look for `schedule-fired` to confirm a trigger. A logged command alone cannot confirm device motion or what caused the command.
- Check `selected_dates`, `missing_dates`, `not_captured_dates`, file ages and `complete_read`. The reader takes at most the last 8 MiB per file and 32 MiB total. It skips an unfinished last line and flags backward clock jumps over a minute. Read the whole day if the clock makes a time window ambiguous.
- For events just after midnight, include the preceding archive, for example `--since 2026-12-20T23:59 --until 2026-12-21T00:01`. Home can finish writing the old file after midnight. If an archive ends with an ordered run of 00:00 records starting within two minutes of the last record before midnight, `archive_rollovers` identifies the first line assigned to the next day. The file and line numbers stay unchanged.
- `unparsed_lines` counts physical lines, including omitted continuations. One multiline message can account for many of them. Check `redacted_unclassified_lines` and try `--kind other` before ruling out an event. Oversized records are omitted. Pattern redaction can miss secrets, and names and activity can be sensitive. Keep captures private.

### Trace Home logic

Start with `--kind timeline` to see inputs, decisions and actions in log order. In MCP, pass `"kinds": ["timeline"]` to either Home log tool. Narrow the time window first. A text filter for a scene name can hide the button press or IF result.

```sh
simplwin home log-read home-logs --kind timeline --since 17:59 --until 18:01
simplwin home log-read home-logs --kind condition --trace-details --newest-first --limit 10
```

If a button and schedule both appear at 6 pm, check the keypad ID, button and action, then the `event_id` on `schedule-fired`. Look up the matching schedule registration. The records have no shared ID linking either input to the next scene recall. Report both observations and leave the caller unknown.

Use `--kind trace` for just the kinds below or request individual kinds. Each trace row gives the file, line and processor time. It omits the message text. `--contains` still searches the redacted line.

**For private troubleshooting**, `--trace-details` or `trace_details=true` adds names, values and targets. It selects `trace` if you give no kinds. For example, a false IF might show `name="Source"`, `current_value="Radio"` and `expected_value="TV"`. This explains the failed comparison. Check the following operations separately. Keep the output private even after redaction.

| Kind | What the line establishes |
|---|---|
| `event-logic` | Home triggered logic for Media Zone or Video Endpoint On/Off, or `native:eventCurrentVideoSourceChanged`. |
| `condition` | Home logged a Boolean `result` for an IF with the `Equal` operator. |
| `operation-attempt` | Home tried the named `operation_id`. |
| `operation-executed` | Home logged execution of that operation. The device response is unknown. |
| `room-dnd` | The room's `room_id` and new Do Not Disturb `value`. |
| `room-state-event` | The keypad bridge logged `RoomStateChanged`. This message has no room ID, property or new value. |
| `callback` | A subscription fired. `local_stamp` preserves the timestamp in the message. The callback can belong to another subscription. |
| `event-ref` | The log names `native:eventDoNotDisturbChanged`. |
| `feedback-ref` | The log names `native:fbDoNotDisturb`. The reference carries no value. |

The reader recognizes native `Route`, `PowerOff`, `fbSource`, `fbVideoSource`, `fbDoNotDisturb` and `SetDoNotDisturbTrue`/`False` operation lines. In detail mode, `target` names the event target, `room` names a room and `target_type` identifies a class. A class can describe several devices. A `Route` attempt can give a numeric `source_argument` as written. Check `truncated_fields` before comparing long names.

On a CP4-R bench, one room change produced two callbacks with both listeners active and none with both removed. Count `room-dnd` rows for reported changes. The lines have no shared event ID. `trace.caller` stays `null` even when a button press appears in the same second.

Logs can lag or omit activity. `trace.unclassified_matches` counts unrecognized lines with trace phrases in the selected window. Search `--kind other` separately to inspect those lines and original trace messages.

### Watch a Home log

Start the watch before reproducing the problem. Wait for `ready`, then try the button. By default the reader uses only SFTP and sends no console commands. It starts no subscriptions and changes no logging settings.

```sh
simplwin home log-fetch --host "$PROCESSOR" --known-hosts known_hosts --credential-file console.env \
    --watch-seconds 30 --kind timeline --stream --output button-test
simplwin home log-read button-test --kind timeline --trace-details
```

`--stream` prints JSON Lines with `ready`, up to one page of matching `record` entries and a final `summary`. Check for the summary and exit code 0 before treating the watch as complete. Omit `--stream` for one report at the end. Use a new `--output` folder to keep all complete redacted lines, including unmatched lines, for later filters and pages.

- Watch for 1–60 seconds, up to 1 MiB of appended bytes. The reader polls about once a second. A detected rotation, rewrite, lost read or overflow stops the watch. It checks the last 128 bytes across polls, so a rewrite that preserves those bytes can escape detection.
- The watch skips an unfinished line at the start and flags incomplete ends. Line numbers start at 1 in the capture. Use date and time filters, `--offset` and `--newest-first` on the saved copy.
- **A quiet watch does not rule out activity.** Home can append older events in a batch. `time` is the processor clock. `observed_after_ms` measures when the reader saw a complete line. Check `watch.appended_bytes`, `complete_lines` and `batches` to distinguish a quiet file from a filter that matched nothing. `complete_read` describes the bytes read. It cannot guarantee Home has written every event.

In MCP, `field_home_log(host=…, watch_seconds=30, kinds=["timeline"])` returns when the watch ends. Use `home_log_read(call_id=…, kinds=["timeline"], trace_details=true)` to inspect the same capture without reconnecting.

### Request a current log update

Home can buffer events for longer than a watch. If Program 0 command support is already enabled and you have permission to use the console, add `--refresh-log` to a current log read or watch.

```sh
simplwin home log-fetch --host "$PROCESSOR" --known-hosts known_hosts --credential-file console.env \
    --kind timeline --watch-seconds 15 --refresh-log --stream --output scene-test
```

The reader requests one filtered log listing on the same SSH connection before a snapshot or after the watch interval, just before its final poll. Home may then write pending records to the file. The reader always gets the events from SFTP. It sends no search terms to the console, saves no console reply and never enables command support.

Check `source.refresh_log` for `acknowledged`. The watch reports when it began the request, including file checks, in `watch.refresh_after_ms`. Acknowledgement confirms the listing request. It cannot prove every event reached disk or happened during the watch. On a CP4-R bench, one watch saw no new bytes for a minute. A later watch received records from both trials in one batch.

Use refresh only on the current file. Omit `--list` and dated filters. An unconfirmed request stops the read without a new capture. Check the connection and controller settings before trying again. For passive reading, omit `--refresh-log`. In MCP, `refresh_log=true` requires a [separate target grant](../src/mcp_server/README.md#crestron-home-logs).

### Read a saved Home console transcript

If you already have timestamped Home console output, save one processor day as `YYYY-MM-DD.log` using its actual date. Keep the file private. It can include unrelated console traffic and credentials.

```sh
simplwin home log-read 2026-01-02.log --console --trace-details
```

In MCP use `home_log_read(path="2026-01-02.log", console=true)`. The offline reader recognizes a subset of Home `[INFO]` traces and skips unrelated text. Direct console lines preserve milliseconds. A saved `[app] [INFO]` listing can print `.000` for every event. Those rows have `console_format: "application-list"` and whole-second times. Two copies of the same event in a mixed transcript count as two rows.

The reader refuses a recognized trace dated differently from the filename. Use the daily diagnostic log for button, schedule, scene and IF records.

## Search a Crestron Home Setup map

A Setup map is a JSON file you write while you look through Crestron Home Setup. It records what each button, schedule and event runs, with the steps inside each Quick Action, sequence and scene. SimplWinCLI searches the file offline. It contacts no processor and cannot read a Home backup.

Try three questions on the example. What could run the Kitchen's Evening scene? What does Kitchen Button 2 run? What changed between two visits?

```sh
simplwin home map-callers examples/home-setup-map/first-visit.json --label Evening --room Kitchen
simplwin home map-actions examples/home-setup-map/first-visit.json button-kitchen-2
simplwin home map-diff examples/home-setup-map/first-visit.json examples/home-setup-map/second-visit.json
```

The first answer shows two ways in. The Sunset schedule recalls the scene if the dusk sensor is Dark. Kitchen Button 2 runs the Evening Quick Action, which recalls it after 5 seconds. `exhaustive` is `false` because nobody looked at Events, so something else could run the scene too. `gaps` gives the first things missing, and `map-gaps` lists every one. The comparison shows Button 2 running Goodnight on the second visit.

**Labels repeat in Home.** The example has three items called Evening. If a label matches several items, the trace stops and lists their IDs. Use one of those IDs or add `--kind` or `--room`. When a log row gives a `scene_id` or `event_id`, look up its item in the map.

```sh
simplwin home map-items examples/home-setup-map/first-visit.json --native-id 45
simplwin home map-gaps examples/home-setup-map/first-visit.json
```

`unrecorded_count` says how many items might match but have no ID or room in the map. A reply holds up to 50 rows, or 200 with `--limit 200`. Pass its `next_offset` as `--offset` for the next page. Each row cites the `evidence` you listed in the map.

The map shows what was configured when you recorded it. Read the [log timeline](#trace-home-logic) to see what Home did. Neither one proves which trigger ran a scene.

In MCP, use `home_map_read(path, view="callers", label="Evening", room="Kitchen")` and `home_map_diff(before, after)` with maps under the programs root.

### Record your own map

1. Copy the [example](../examples/home-setup-map/first-visit.json) and set `origin` to `setup-observation`. The [schema](../src/simplwin_home/schemas/home-setup-map-v1.schema.json) describes every field.
2. Give each item an ID. Keep the IDs and the `system` name the same in your next map. Record a press and a hold of one button as two items.
3. Set `coverage` to `complete` only when you saw everything in that section or item. Otherwise use `partial` or `not-observed`.
4. If Setup shows a name and you cannot tell which item it means, use `target_label`. Record a step you cannot classify as `unknown`.
5. Keep the file private. Leave out codes and passwords.

## Touch panels

The [CH5 skill](../skills/ch5-touch-panel/SKILL.md) covers join wiring, the processor build and packaging the Studio panel locally. Use a pinned session for loading. Each standalone `simplwin panel screenshot` opens its own connection.

```sh
SIMPL_KNOWN_HOSTS=known_hosts SIMPLWIN_CREDENTIAL_ENV_FILE=console.env simplwin panel screenshot "$PANEL" --output panel.png
```

## Discover, compare and keep notes

```sh
simplwin discover                      # or a host, CIDR or range such as 192.0.2.10-25
simplwin build compare --before-lpz A.lpz --after-lpz B.lpz   # compile stamps vs. content changes
simplwin lessons list --filter TEXT
simplwin lessons add --from lesson.md
```

Lessons are troubleshooting notes ([template](LESSON-TEMPLATE.md)). The CLI and the MCP server see the same lessons when both point at the same folder. Set `SIMPLWIN_LESSONS_DIR` to that folder, and mount it in a container deployment.

## Check a SimplWinCLI build against SIMPL Windows

Keep each LPZ in its build directory with its matching `.sig` file, unless the LPZ contains the signal table.

```sh
simplwin build compare --before-lpz windows/Room.lpz --after-lpz native/Room.lpz > comparison.json
```

`core-matched` (exit 3) means the executable logic records and signal table match byte for byte.
The summary counts rebuilt module assemblies. Their names match their boot entries and managed module identities,
but their PE linker versions differ. Their source and behaviour are not checked. A source ZIP present on one side
is reported separately. The comparison also reports header stamps and paths, boot keys and DOS file attributes.

The summary appears on stderr. The JSON on stdout contains per-member verdicts, boot keys and zero-based byte offsets.
`identical` and `classified-rebuild-variance-only` exit 0. A known content or package difference exits 1,
an input error exits 2, and an unexplained difference or incomplete evidence for a core match exits 4.

## More commands

Run any of these with `--help` for its options.

| Command | What it does |
|---|---|
| `simplwin build simplsharp-clz` | Packages a compiled SIMPL# assembly as a `.clz`. Compile the C# sources and supply the DLL first, as in [Build a SIMPL# library](#build-a-simpl-library) |
| `simplwin deploy cpz`, `cpz-restore` | Loads a SIMPL# Pro program into an unregistered slot, and puts the slot back as it was |
| `simplwin deploy first-load`, `first-load-restore` | Loads a program into a confirmed empty slot, and empties it again |
| `simplwin deploy target-policy` | Writes a target policy for a processor from its `deploy inspect` record |
| `simplwin scenario draft` | Writes a scenario for a built program from the signals you name |
| `simplwin transaction draft` | Writes the transaction for a package, with every fingerprint computed from your files |
| `simplwin scenario validate` | Resolves and bounds a scenario offline and shows the commands it would send |
| `simplwin scenario run` | Plans a check offline. Add `--authorize-live` to run it on the processor |
| `simplwin scenario probe` | Reads live signals. A probe with stimulus plans offline until you add `--authorize-live` |
| `simplwin scenario watch` | Records live changes of named signals for a bounded time |
