# Load a program and check it

Use an empty lab slot to load the AND-gate example, check two inputs and one output, then remove the program. The example uses a 4-Series processor at `192.0.2.10`. Substitute the address and slot you have permission to change. For an occupied slot, see [Try a new program in a running slot](#try-a-new-program-in-a-running-slot).

Three files describe the load. The **target policy** names the processor and allowed slots. The **scenario** lists the signal checks. The **transaction** ties them to one build and the approved change. SimplWinCLI checks the bound files against their recorded hashes before connecting.

## Before you start

Start at the clone root after [First run](FIRST-RUN.md). Keep `STORE` set to the absolute path of your asset store. Use a new private directory for the project, build, login, host keys, policy, receipts and transcripts.

```sh
EXAMPLE="$PWD/examples/and-gate"
umask 077
mkdir -m 700 "$HOME/and-gate-lab" && cd "$HOME/and-gate-lab"
```

Continue only after changing into the new directory.

```sh
simplwin project --store "$STORE" adopt "$EXAMPLE" and-gate --installed
simplwin build smw --store "$STORE" --manifest and-gate/simplwin.project.json \
    --lock and-gate/simplwin.lock.json --output and-gate-build
```

Stay in this directory. On Linux or macOS, set `chmod 600 console.env` if you copied an existing file. On Windows, you must own the file. Limit allowed access to your account, SYSTEM and Administrators.

Create `console.env` yourself with these two settings.

```
CRESTRON_USER=admin
CRESTRON_PASS=...
```

## Load a program into an empty slot

`SRC` names the program file inside the project. The build folder holds the `.lpz` and `compile-result.json`.

```sh
P=and-gate/simplwin.project.json L=and-gate/simplwin.lock.json SRC=and-gate/Program/AndGate.smw
LPZ=and-gate-build/AndGate.lpz BUILT=and-gate-build/compile-result.json
PROCESSOR=192.0.2.10
```

### 1. Read the processor's identity

Save the processor's SSH host key, and compare its fingerprint with the one the processor shows on its own console or web page before you trust it. Then read the processor's identity. `deploy inspect` sends only `ver` and `hostname` and changes nothing.

```sh
ssh-keyscan -t ed25519,ecdsa,rsa "$PROCESSOR" > known_hosts
ssh-keygen -lf known_hosts
```

Stop if you cannot confirm the fingerprint independently. Once it matches, read the identity.

```sh
simplwin deploy inspect --host "$PROCESSOR" --credential-file console.env --known-hosts known_hosts > identity.json
```

### 2. Write the target policy

The target policy names the processor by the identity you just read and lists the slots a load may use. Write it once per processor:

```sh
simplwin deploy target-policy --identity identity.json --host "$PROCESSOR" --slot 1 --lock "$L" --output target.json
```

Repeat `--slot` for each allowed slot. This example uses a lab policy. First loads and trials run a scenario. They refuse policies that require a locked digital truth table, including all production policies. You can still remove an earlier first load with its receipt.

For a working room, use `--production`. A production policy refuses test builds. To replace a running program, pass the [digital truth table](../src/simpl_uploader/schemas/digital-truth-table-scenario-v1.schema.json) to both [adoption and deployment](COMMON-TASKS.md#deploy-with-rollback). Each step drives an input and checks an output. At the end the tool tries to reset each driven input to its configured `restore_input_value` and reads it back. Verify those values before the load.

### 3. Write the scenario

Name the slot and the checks. Each check flag becomes one step, in the order you type them; the signals you `--record` are all read in one step at the start:

```sh
simplwin scenario draft --source "$SRC" --package "$LPZ" --manifest "$P" --lock "$L" \
    --target-policy target.json --slot 1 --output check.json \
    --record Output_1 --set Input_1=1 --set Input_2=1 --eventually Output_1=1 --expect Output_1=1
simplwin scenario validate check.json --source "$SRC" --manifest "$P" --lock "$L"
```

This scenario records `Output_1`, drives both inputs high, waits for the output to rise and reads it. On exit it tries to restore the inputs it drove to their previous values. Check the restoration result even if a step failed. `simplwin scenario contract "$SRC"` lists the signals. [Scenario steps](#scenario-steps) explains the flags.

### 4. Write the transaction

State who allowed the change, and that the slot is empty. The processor, the slot and the program come from the scenario, the policy, the host key file and the build.

```sh
simplwin transaction draft --output load.json --package "$LPZ" --build-result "$BUILT" --source "$SRC" \
    --scenario check.json --target-policy target.json --known-hosts known_hosts --manifest "$P" --lock "$L" \
    --identity identity.json --grant "Bench processor slot 1, approved by the lab owner" --empty
```

### 5. Plan the load

Without `--authorize-live`, `deploy first-load` checks every file against the transaction, prints the console commands the load may send, and contacts nothing. `--preserve-to` names a new or empty folder; the load keeps its receipt there, and taking the program off later needs it.

```sh
simplwin deploy first-load load.json --package "$LPZ" --build-result "$BUILT" --source "$SRC" \
    --scenario check.json --target-policy target.json --known-hosts known_hosts --manifest "$P" --lock "$L" \
    --preserve-to saved-1
```

### 6. Load and check

After approval, add `--authorize-live` and the login file. The load waits for the program to start and runs the scenario. If a check fails, it attempts to empty the slot. Use new names for the result, transcript and their `.sha256` files, outside the receipt folder.

```sh
simplwin deploy first-load load.json --package "$LPZ" --build-result "$BUILT" --source "$SRC" \
    --scenario check.json --target-policy target.json --known-hosts known_hosts --manifest "$P" --lock "$L" \
    --preserve-to saved-1 --credential-file console.env --authorize-live \
    --result load-result.json --transcript load-transcript.json
```

On success the load prints `"state": "committed"` and exits 0. For any other exit, [check the state](#when-a-load-fails) before acting.

### 7. Check it again

`scenario run` checks the files offline by default. With `--authorize-live` it checks the slot's reported program name and compile time, then runs the scenario. Two builds can share those fields. Confirm which build is running before driving any signals.

```sh
simplwin scenario run check.json --source "$SRC" --manifest "$P" --lock "$L" \
    --credential-file console.env --known-hosts known_hosts --result check-1.json --authorize-live
```

### 8. Empty the slot again

Keep the original files and the `--preserve-to` folder. Review the plan without `--authorize-live` first. The live restore checks the receipt and slot contents, refuses unexpected files or changes, then attempts removal and checks that the slot is empty.

```sh
simplwin deploy first-load-restore load.json --package "$LPZ" --build-result "$BUILT" --source "$SRC" \
    --scenario check.json --target-policy target.json --known-hosts known_hosts --manifest "$P" --lock "$L" \
    --preserve-to saved-1 --credential-file console.env --authorize-live
```

It prints `"state": "restored"`. For the next load, use a new `--preserve-to` folder.

## Try a new program in a running slot

Use a lab policy that permits a scenario without a locked digital truth table. A trial interrupts the running program. Schedule downtime and have a recovery plan. The tool copies the current slot files to `--preserve-to`, loads the trial build, runs the scenario and tries to reload and verify the original program. It refuses a slot layout it cannot preserve. Inspect `grading_findings` and the actual slot if restoration fails.

Run the last command without `--authorize-live` first. It checks the files and prints a plan offline. Review the target and slot before you run the command with `--authorize-live`.

Read the running program's compile time from `Compile Date/Time` in the `proginfo` reply, then write the transaction with `--running` instead of `--empty`:

```sh
simplwin session diagnose "$PROCESSOR" --slot 1 --known-hosts known_hosts --credential-file console.env
simplwin transaction draft --output try.json --package "$LPZ" --build-result "$BUILT" --source "$SRC" \
    --scenario check.json --target-policy target.json --known-hosts known_hosts --manifest "$P" --lock "$L" \
    --identity identity.json --grant "Trial in slot 1, approved by the room owner" --running "3/14/2026 9:15 AM"
simplwin transaction run try.json --package "$LPZ" --build-result "$BUILT" --source "$SRC" \
    --scenario check.json --target-policy target.json --known-hosts known_hosts --manifest "$P" --lock "$L" \
    --preserve-to kept-1 --credential-file console.env --authorize-live \
    --attestation try-attestation.json --result try-result.json --transcript try-transcript.json
```

Check the `verdict` and the restoration checks in the attestation. If it was saved, `simplwin transaction replay --attestation try-attestation.json` grades it offline. To keep a replacement that passes its checks, see [Deploy with rollback](COMMON-TASKS.md#deploy-with-rollback).

## When a load fails

Read `state` before retrying. On a non-zero exit the command prints the result on stderr. If a result or transcript could not be saved, `evidence_errors` names it. A `committed` or `restored` operation can exit 2 in this case. The slot change still happened.

| `state` | Exit | The slot |
|---|---|---|
| `committed` | 0 or 2 | The new program passed its scenario and remains loaded. |
| `refused` | 2 | No slot change was attempted. Check the identity, policy and slot contents. |
| `rolled_back` | 5 | The operation failed and the slot was confirmed empty. |
| `rollback_failed` | 6 | The load failed and an empty slot could not be confirmed. Stop and inspect the processor. |
| `restored` | 0 or 2 | `first-load-restore` confirmed the slot is empty. |
| `restore_failed` | 6 | Removal or verification failed. Keep the receipt and inspect the processor. |

Cleanup leaves incomplete or changed uploads in place if their contents cannot be verified. Inspect the slot before retrying.

A local file mismatch exits 2 before contact. Look for `detail` and a code such as `TXN-PACKAGE-DRIFT`.

`reason_code` and `error` say what failed. When the scenario failed they name the first step that did not pass, for example:

```
"reason_code": "TXN-SCENARIO-FAILED",
"error": "the scenario verdict was 'failed': step 3, assert_eventual 'eventually-output_1', did not pass"
```

Keep the step results and console transcript private. A failure before the scenario starts may leave no step result. Use a new or empty `--preserve-to` folder for each first load and keep prior receipts until you have verified the slot.

## Processor behaviour to allow for

- **A serial signal reads back empty.** A 4-Series processor answers a direct read of a serial signal with nothing. A step that reads a serial value now (`assert_exact`, `assert_never`) cannot pass, and a scenario that drives one (`stimulus`) cannot learn the value to put back, so it refuses to run. Check a serial value as it changes, with `--eventually`; `scenario draft` refuses the others. A serial signal you `--record` is kept as empty, marked `SCN-READBACK-EMPTY-SERIAL`.
- **A waiting step listens for the whole run.** `assert_eventual`, `assert_never` and `assert_sequence` listen to their signals from the start of the run to its end, and the run keeps at most `limits.max_observations` changes (`--max-observations`, 512 by default). A signal that changes many times a second uses them up, and the step you care about never sees its change. Leave such signals out of waiting steps.
- **A scenario that drives nothing is a valid check.** A scenario of only `--expect` and `--eventually` steps checks a program without touching it, and a first load under the example lab policy commits on it.

## Reference

### Scenario steps

| Step `kind` | What it does | Its fields | `scenario draft` flag |
|---|---|---|---|
| `snapshot` | Reads every signal in the scenario's `snapshot` list into the result. | — | `--record NAME` (adds the signal to the list) |
| `stimulus` | Drives an input signal and reads it back. It is put back when the scenario ends. | `signal`, `value` | `--set NAME=VALUE` |
| `sleep` | Pauses. | `duration_ms` | `--wait MS` |
| `assert_exact` | Reads a signal now; it must hold the value. | `signal`, `value` | `--expect NAME=VALUE` |
| `assert_eventual` | Waits until the deadline for the processor to report the signal changing to the value. A change caused by the `stimulus` steps just before it counts; a value the signal already held does not. | `signal`, `value`, `deadline_ms` | `--eventually NAME=VALUE`, `--deadline-ms` |
| `assert_never` | For the window, the signal must not take the value, and must not hold it at the end. | `signal`, `value`, `window_ms` | `--never NAME=VALUE`, `--window-ms` |
| `assert_sequence` | Waits for 2 to 32 changes, possibly on different signals, in order, within the deadline. | `observations`, `deadline_ms` | none: add it to the file by hand |

Every step has a `name`. A `signal` is `{"name", "signum", "type"}`, checked against the program on every run. A scenario needs at least one `assert_` step. If you edit a scenario by hand, validate it and write the transaction again, because the transaction holds the scenario's fingerprint.

### Scenario fields

| Field | Means | `scenario draft` takes it from |
|---|---|---|
| `schema_version` | Always `simplwin.typed-scenario/v1`. | — |
| `scenario_id`, `revision`, `description` | The scenario's name, version and a sentence about it. | `--id` (default `PROGRAM/check`), `--revision`, `--description` |
| `binding.source_sha256` | The program file the scenario was written for. | `--source` |
| `binding.signals_sha256` | The program's signal list: names, numbers and types. | `--source` |
| `binding.project_sha256`, `binding.lock_sha256` | The project and lock, or `null`. | `--manifest`, `--lock` |
| `binding.target` | `host`, `port` and `slot` it runs against. | `--target-policy` or `--host`, and `--slot` |
| `binding.program` | `identity_command` and `fields`: what the slot must report before anything is sent. | `--package`: its program file and compile time |
| `limits` | Bounds on steps, waiting time and recorded changes. | Computed to fit; `--max-observations` |
| `snapshot`, `steps` | The signals recorded and the steps above. | The check flags |

### Transaction fields

| Field | Means | `transaction draft` takes it from |
|---|---|---|
| `schema_version` | Always `simplwin.processor-transaction/v1`. | — |
| `transaction_id`, `revision`, `description` | Its name, version and a sentence about it. | `--id` (default `PACKAGE/slot-N`), `--revision`, `--description` |
| `authorization.grant` | Who allowed this change, in your words. | `--grant` |
| `authorization.target_policy_sha256` | The target policy. | `--target-policy` |
| `authorization.mutating`, `authorization.rollback_required` | Always `true`. | — |
| `target.host`, `target.port`, `target.slot` | Where it loads. | `--scenario` |
| `target.hostname`, `target.ver_contains` | What `hostname` and `ver` must report. | `--identity`, or `--hostname` and `--ver-contains` |
| `target.host_key_sha256` | The SSH host key the processor must present. | `--known-hosts` and `--identity` |
| `incumbent` | `{"state": "empty"}`, or the running program's `compile_date` with `require_friendly_registration` and `require_exclusive_console` (the slot must report its program registered under its friendly name, and no one else may be logged in to the console). | `--empty`, or `--running` (both set to `true`) |
| `candidate.package` | The package's `name`, `sha256` and `bytes`. | `--package` |
| `candidate.compile_date` | The compile time the package reports once loaded. | `--package` |
| `candidate.build_result_sha256`, `candidate.build_provider` | The build that made the package. | `--build-result` |
| `candidate.source_sha256`, `candidate.project_sha256`, `candidate.lock_sha256` | The program file, project and lock it was built from. | `--source`, `--manifest`, `--lock` |
| `scenario` | The scenario's `scenario_id`, `revision`, `scenario_sha256`, `signals_sha256` and `source_sha256`. | `--scenario` |
| `limits` | Connection, command, load and overall time limits. | Defaults; edit them by hand, then validate |

`simplwin transaction validate` and `simplwin scenario validate` check a file offline and print what a run would do.
