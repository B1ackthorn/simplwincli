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

## Organize Logic

Use `simplwin lint Room.smw --rule-set organization` to spot crowded folders, missing or duplicate
subsystem names and repeated modules that need distinct comments. These are suggestions. Default lint
and builds keep their existing checks.

On an [adopted project](FIRST-RUN.md), list the Logic root, then pass `--parent` with a folder handle
to see its children. The list is in SIMPL order. Use `--offset` with `next_offset` for another page.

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

An operation names symbols and signals by handle: over MCP, `program_inspection_page(section="symbols")` and `read_symbol` list them; in the `.smw` text a handle is the `H=` of an `ObjTp=Sm` (symbol) or `ObjTp=Sg` (signal) record.

To insert a Crestron module, see [First run](FIRST-RUN.md#insert-an-official-module).

## Share an edited program

Use the project and build from the previous example to make a [SIMPL Windows archive](FIRST-RUN.md#share-a-program).

```sh
simplwin project --store "$STORE" archive and-gate-or handoff --build-result or-build/compile-result.json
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

```sh
simplwin project --store "$STORE" adopt examples/ethernet-room room --installed
P=room/simplwin.project.json L=room/simplwin.lock.json
simplwin author device-tree-draft --manifest "$P" --lock "$L" --store "$STORE" --operations examples/ethernet-room/add-peer.json > peer.json
simplwin author device-tree-apply --manifest "$P" --lock "$L" --store "$STORE" --edit peer.json --output "$PWD/Room-peer.smw" --authorize-write
```

`device-tree-plan --edit peer.json` previews it. For a second edit, adopt the example into a new project with `--entrypoint-source "$PWD/Room-peer.smw"`. `simplwin catalog lookup --store "$STORE" DM-NVX-384` checks a model against the device database.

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
