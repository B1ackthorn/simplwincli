# ctpdbg: Crestron Text Console debug CLI

Talks to a running Crestron processor's Text Console, streams SIMPL signal-change events as
JSONL, and injects signal values without the SIMPL Windows IDE. It takes signal numbers
(signums), or names resolved from the `.sig` emitted with the running build.

For general debugging see [Read errors and console output](../../docs/COMMON-TASKS.md#read-errors-and-console-output).
For named live signals in a locked program use `simplwin scenario probe` (run
`simplwin scenario probe --help`): it resolves each name from the locked source on every call,
reads synchronously, binds the running program's identity and restores what it drove.
`ctpdbg` asserts and restores nothing.

Requires `paramiko` for the default SSH transport; the legacy TCP path uses only the standard
library.

## Transport

SSH on port 22 reaches the Text Console after login, so it is the default. Legacy plain CTP
(TCP 41795) is available only where the processor permits it and the caller enables it with
`--transport tcp --allow-insecure-legacy-ctp`. SSH requires a dedicated `known_hosts` file, and a
password is never accepted on the command line: `--credential-ref env-dev:NAME` reads it from
that environment variable, or `--identity-file` supplies a private key (not both).

| Transport         | Default port | Authentication |
|-------------------|--------------|----------------|
| `ssh` *(default)* | 22           | username and password or key |
| `tcp`             | 41795        | none; needs `--transport tcp --allow-insecure-legacy-ctp`, and credentials are refused |

## Subcommands

Run from `src/ctpdbg`. Every subcommand after the host takes the same connection options;
this array holds them:

```sh
CONN=(--username USER --credential-ref env-dev:CRESTRON_PASSWORD --known-hosts ./known_hosts)
```

```sh
# Find which debug commands the processor accepts; run this first on new firmware
python ctpdbg.py 192.0.2.42 discover "${CONN[@]}" > help.txt

# Watch every signal in program slot 1
python ctpdbg.py 192.0.2.42 watch "${CONN[@]}"

# Watch two signals by signum
python ctpdbg.py 192.0.2.42 watch 0x000B 0x000C "${CONN[@]}"

# Set one signal; a digital value may be pNN, a pulse of NN ms
python ctpdbg.py 192.0.2.42 set 0x000B 1 "${CONN[@]}"

# Set a signal that a SIMPL symbol drives (SYMSETSIG), resolving the name from the running build's .sig
python ctpdbg.py 192.0.2.42 set NAME 1 --signals-from program.sig --symsetsig "${CONN[@]}"

# Run one simplwin.typed-scenario/v1 document against the locked source
python ctpdbg.py 192.0.2.42 scenario scenario.json --source program.smw --signals-from program.sig "${CONN[@]}"

# Raw console
python ctpdbg.py 192.0.2.42 console "${CONN[@]}"
```

`join` does not use the Text Console; see "Join stimulus". Run `--help` on a subcommand for
every flag.

## Signal names

`dbgsignal:N all on` emits `<signum_hex>:<slot>=<value>`, each event bracketed by SOH/ETX
control bytes. The processor reports no signum-to-name table, so `ctpdbg` reads one from the
`.sig` emitted with the running build: `--signals-from <sig>`. Names are then accepted
wherever a signum is, and events carry the name in `name` instead of the hex handle.
A name that is absent or declared more than once is refused.

A `.smw` is not a name table. Its source handles need not equal the signal numbers the
running program uses, so `--signals-from` refuses it and a name given without a `.sig` is
refused before any connection. Signal numbers always work. `progcomments:1` on the console
shows where the loaded program was built from; confirm the `.sig` belongs to that build.

The name form `<ts>: <name> -> <value>` (as `splusdbgtx:N on` emits for SIMPL+ Tx signals) is
parsed too.

## Commands sent

The Text Console is line-oriented, the same as Toolbox's Text Console window. Defaults suit
common 3- and 4-Series firmware; override any that `discover` shows the processor rejecting.

| Purpose                | Default                                | Flag               |
|------------------------|----------------------------------------|--------------------|
| stream all signals     | `dbgsignal:{slot} all on`              | `--enable-all-cmd` |
| stream one signal      | `dbgsignal:{slot} {sig} on`            | `--add-cmd-format` |
| stop streaming         | `dbgsignal:{slot} reset`               | `--disable-cmd`    |
| set a signal           | `setsignal:{slot} {sig} {val}`         | `--cmd-format`     |
| raw start / stop       | none                                   | `--start-cmd` / `--stop-cmd` |

## JSONL events

```json
{"event":"signal","ts_ms":5625,"wall":"2026-01-01T12:00:00.625-06:00",
 "filtered":false,"name":"Volume_Level","type":"analog","value":35,"value_raw":"35d"}
{"event":"console","ts_ms":5630,"wall":"...","text":"[SIMPL+ Trace] : QUERY_APPS"}
```

`type` is `digital`, `analog` or `serial`. `filtered` is true for the debugger's `//`
prefix, a value that passed through a filter unchanged. `value_raw` keeps the wire string so
binary serial payloads round-trip.

## Driven signals

`setsignal` writes the signal, but a SIMPL symbol that drives it overwrites the value on the
next tick, so it only stimulates undriven signals. The IDE Debugger uses `SYMSETSIG`, which
writes at the symbol's input:

```
SYMSETSIG[:program#] symbol_number index value [A|D|S]
  symbol_number  runtime number from ISTAT PROG | DEV | REGDEV (not the signal number)
  index          0-based pin index into the symbol's existing signals
  value          0/1, pXX (pulse), iXX (inverse pulse), 0..65535 analog, "string"
  [A|D|S]        list specifier for trilisted symbols
```

With `set --symsetsig`, `ctpdbg` maps the name to `(runtime_sym, pin_index)` from the live
`ISTAT SIG` and `ISTAT PROG` tables: the `.sig` gives the signal number, `ISTAT SIG` its
connected symbol path and `Pos`, and `ISTAT PROG` that path's runtime symbol number. The
older `--sig PATH` spelling selects the same route and its path is not read. Some firmware rejects the text form
with `Given symbol is not TriListed, cannot use A | D | S notation`; the IDE reaches the same
effect through CRPC over TCP 41794 (`SignalDebug.SetSignal` and related methods).

## Join stimulus

`join` signs on to the processor as a normal-CIP Ethernet device and sends one digital join
event, which simulates a device such as a touch panel. It cannot target an arbitrary signal
name: the join maps to a signal only through the program's IPID table.

```sh
python ctpdbg.py 192.0.2.200 join A1 9 p100 \
  --tls-ca-file ./processor-ca.pem --tls-server-name processor.example
```

Secure CIP on TCP 41796 is the default and needs a CA file and the certificate's server name.
Plain CIP on TCP 41794 needs `--allow-insecure-legacy-cip`.

## Limits

- The client refuses plain CTP and CIP unless the explicit legacy flag is given.
- `ctpdbg` is a direct console diagnostic and checks no authorization of its own. Processor
  operations through the MCP server go through its access boundary.
- A pulse (`p150`) comes back classified as a serial value, because the processor echoes the
  command argument. Whether the following digital change is emitted depends on the wiring.
