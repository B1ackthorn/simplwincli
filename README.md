# SimplWinCLI

Inspect and edit Crestron SIMPL Windows programs, build for 3-Series and 4-Series processors, and trace live signals.
SimplWinCLI runs from the command line on Windows, macOS and Linux.

You can inspect and lint `.smw` files with Python alone. The compiler supports a subset of SIMPL Windows and
requires licensed Crestron files. [Claude Code and Codex](docs/AGENT-SETUP.md) can use the MCP server from a full clone.

Independent project. Crestron Electronics, Inc. does not make, endorse or support SimplWinCLI.

## What you can build

| Project | Output |
| --- | --- |
| [SIMPL Windows and SIMPL+](docs/FIRST-RUN.md#adopt-build-and-export) | Build an `.lpz` with [SIMPL+ function libraries](docs/COMMON-TASKS.md#use-simpl-libraries). [Share an editable `.zip`](docs/FIRST-RUN.md#share-a-program) and a `.smw.ASV` recovery copy for SIMPL Windows. |
| [SIMPL# library](docs/COMMON-TASKS.md#build-a-simpl-library) | `.clz` for use in SIMPL+ modules. |
| [SIMPL# Pro program](docs/COMMON-TASKS.md#build-a-simpl-pro-program) | `.cpz` for the processor. |
| [CH5 touch panel interface](skills/ch5-touch-panel/SKILL.md#wire-the-joins) | The Studio example builds a `.ch5z` and includes a SIMPL program with matching joins. |
| [Crestron Home driver or extension](docs/FIRST-RUN.md#build-a-crestron-home-driver-package) | `.pkg` with the driver, UI definition and translations. |

## Working with a program

- **Inspect** device settings, trace a signal through symbols and search Crestron’s libraries.
- **Start** [a new program](docs/COMMON-TASKS.md#start-a-new-program) for a supported processor model such as a PRO4, CP4N or DMPS3-4K-250-C.
- **Edit** logic, modules, pins, IP IDs and parameters. [Add an Ethernet device](docs/COMMON-TASKS.md#add-an-ethernet-device) such as a TCP/IP Client. Preview changes and save a new file.
- **Organize** [Logic by room and function](docs/COMMON-TASKS.md#organize-logic) in a separate copy. Keep signal wiring and symbol order.
- **Compare** [logic records and signal tables](docs/COMMON-TASKS.md#check-a-simplwincli-build-against-simpl-windows) against a SIMPL Windows build. Test rebuilt modules separately.
- **Load** a program into [an empty slot](docs/LOAD-AND-CHECK.md) or [plan a replacement with rollback](docs/COMMON-TASKS.md#deploy-with-rollback).
- **Test and debug** a running program. Use [repeatable signal checks](docs/LOAD-AND-CHECK.md#scenario-steps) to verify button feedback, or inspect the console and error log.
- **[Debug Crestron Home](docs/COMMON-TASKS.md#trace-home-logic)** with a timeline of button presses, schedules, IF results, operations and scene recalls. [Watch for new entries](docs/COMMON-TASKS.md#watch-a-home-log) or replay a saved log. [Record a Setup map](docs/COMMON-TASKS.md#search-a-crestron-home-setup-map) to look up what could run a scene.

## Try it

From the clone root, use Python 3.12 or 3.13. On Windows, run these commands in Git Bash.

```sh
python3.12 -m venv .venv    # or python3.13 (Windows, in Git Bash: py -3.12)
. .venv/bin/activate        # Windows: . .venv/Scripts/activate
python -m pip install .
simplwin lint examples/and-gate/AndGate.smw
```

The example reports `0 errors, 3 warnings, 1 info`. Try `simplwin lint` or `simplwin render config` with the path to your own `.smw`.

## What you need for a SIMPL Windows build

Install the .NET 8 SDK, `innoextract` and, for SIMPL+, the .NET Framework 4.7.2 reference assemblies.
Compiling SIMPL+ for **3-Series** also needs [.NET Compact Framework 3.5 references](docs/FIRST-RUN.md#choose-the-processor-target).
For 3-Series, use signed SIMPL# libraries and dependencies built for that processor. A .NET Framework 4.7 library requires 4-Series.
For initial setup, use the `.lpz` and `SPlsWork` folder from a program with a SIMPL+ module compiled in SIMPL Windows.

Run [`simplwin setup`](docs/FIRST-RUN.md#install) yourself. Import an existing installation or download
Crestron’s installers with your Master Installer login. Keep credentials out of agent sessions.

## Build times

![Build times in seconds for three programs on one Windows PC](docs/build-times.svg)

## Documentation

[First run](docs/FIRST-RUN.md) · [Common tasks](docs/COMMON-TASKS.md) ·
[Load and check](docs/LOAD-AND-CHECK.md) · [Agent setup](docs/AGENT-SETUP.md) ·
[MCP server](src/mcp_server/README.md)

See [Contributing](docs/CONTRIBUTING.md) for issues and small pull requests, or
[Security](docs/SECURITY.md) to report a vulnerability.

## License

Apache-2.0, see [LICENSE](LICENSE).

Crestron and the names of its products used here, such as SIMPL Windows, are trademarks or registered trademarks of
Crestron Electronics, Inc. They are used only to say what this software works with.
