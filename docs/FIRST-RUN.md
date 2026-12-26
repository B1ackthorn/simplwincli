# First run

Installing the Python package is enough to inspect and lint programs. To build for 3-Series or 4-Series processors, run setup once. You’ll need the tools below and either a Master Installer login or a copy of your Crestron installation to import. Have the `.lpz` and `SPlsWork` folder from a program with a SIMPL+ module compiled by that installation. These commands use a POSIX shell. On Windows, use Git Bash.

## Install

Use Python 3.12 or 3.13. From the root of your clone:

```sh
python3.12 -m venv .venv    # or python3.13 (Windows, in Git Bash: py -3.12)
. .venv/bin/activate        # Windows: . .venv/Scripts/activate
python -m pip install .
```

Also install `innoextract` and the .NET 8 SDK. If your NuGet cache lacks the .NET Framework 4.7.2 reference assemblies, fetch them:

```sh
PACK=microsoft.netframework.referenceassemblies.net472
curl -fL "https://api.nuget.org/v3-flatcontainer/$PACK/1.0.3/$PACK.1.0.3.nupkg" -o net472.zip
python -c "import hashlib, sys; sys.exit(hashlib.file_digest(open('net472.zip', 'rb'), 'sha256').hexdigest() != 'ffa0a5570a39f911399164d0581ffddef99b5e3dfbaa5f220e5ce22969bcf57c')" &&
    python -m zipfile -e net472.zip net472
export SIMPLWIN_NET472_REFERENCE_DIR="$PWD/net472/build/.NETFramework/v4.7.2"
```

Pick a folder for the asset store, where setup keeps the indexed Crestron files. Until setup runs, the doctor reports it missing.

```sh
STORE="$PWD/assets"
simplwin doctor --local --store "$STORE"
```

### Choose the processor target

SimplWinCLI reads the target from the control system in the SIMPL Windows program. The .NET 8 SDK runs the compiler on your computer.

| Processor | What to use for SIMPL+ and SIMPL# |
| --- | --- |
| 3-Series | .NET **Compact Framework 3.5** references. Use the signed `.clz` from the [Crestron SIMPL# plugin](https://www.crestron.com/Products/Catalog/Control-and-Management/Software/Programming-Commissioning/SW-SIMPL-SHARP-PRO) with its original dependencies. Desktop .NET Framework 3.5 and 4.x libraries are incompatible. |
| 4-Series | The native compiler uses the 4.7.2 references above. Use a SIMPL# library built for 4-Series, such as one targeting .NET Framework 4.7. |

For fresh 3-Series SIMPL+ builds, use the [Compact Framework SDK](https://www.crestron.com/release_notes/simpl_4_18_release_notes.html) installed for SIMPL Windows. On Windows, SimplWinCLI checks the standard SDK folder. Elsewhere, or for a custom install, point it to the absolute path of the SDK's `WindowsCE` reference folder.

```sh
export SIMPLWIN_NETCF35_REFERENCE_DIR="/path/to/Microsoft.NET/SDK/CompactFramework/v3.5/WindowsCE"
simplwin doctor --local --store "$STORE"
```

`netcf35_references` checks `mscorlib.dll`, `System.dll`, `System.Core.dll` and `System.Xml.dll`. You can skip this step for 4-Series.

When you build a program for 3-Series, SimplWinCLI checks the framework and looks for an embedded Authenticode signature on each managed DLL in the SIMPL# library. Crestron's compiler can reject the whole library for one unsigned dependency.

| Build message | What to check |
| --- | --- |
| `splus-framework-mismatch` | Get the 3-Series build of the named DLL. Packaging it again preserves its framework. |
| `simplsharp-library-signature` | Restore the original signed DLL or rebuild the library with the Crestron SIMPL# plugin for Visual Studio 2008. |
| `splus-target-unknown` | Check the control system and the device database used for adoption. |

The signature check looks for an embedded certificate. Crestron's tools determine whether to trust the signature. [4-Series accepts libraries built without the plugin](https://www.crestron.com/release_notes/simpl_release_notes.html).

## Set up

Setup downloads Crestron's installers with your Master Installer login, unpacks them into `~/.local/share/simplwin/crestron/` (or `--crestron-home`) without running them, and imports the result into the store. Keep the login out of the shell history and the clone. Create the two files below yourself. The account that runs setup must own them. On Windows, restrict access to that account, SYSTEM and Administrators.

```sh
SECRETS=~/.config/simplwin/secrets
# On Linux or macOS, protect both files before setup.
chmod 600 "$SECRETS/crestron/master-installer-username" "$SECRETS/crestron/master-installer-password"
export SIMPLWIN_SECRET_ROOT="$SECRETS"
simplwin setup --store "$STORE" --program /path/to/Program.lpz --extraction /path/to/Program/SPlsWork
simplwin doctor --local --store "$STORE"
```

Both setup methods index the official modules and the device names. In our tests, setup from an imported installation took about a minute and a half on Linux and under three minutes on Windows; a full download, unpack and index took about nine minutes on Linux. Reruns reuse the matching index.

Some SIMPL+ runtime files aren't in Crestron's downloads, so setup reads them from a program you compiled with SIMPL Windows. That program must match the download's `include4.dat` release. `--program` takes the `.lpz` and `--extraction` the `SPlsWork` folder, and you can repeat both.

SIMPL+ event handlers need a delegate from `SmartThreadPoolCE.dll`, which `SPlsWork` usually lacks. Setup and `doctor --local` then report `thread_pool_reference: stand-in`: builds compile against a stand-in holding only that delegate, with your runtime's assembly identity and public key, and the processor supplies the real DLL. `supplied` means your runtime has the DLL. `unavailable` means no stand-in can be made, and modules that need the delegate refuse.

### When setup refuses

A failed setup prints `setup refused:` with a reason and keeps the previous installation.

- `credentials-missing`, `credentials-rejected`: fix the secret files or variables.
- `extractor-unavailable`: install `innoextract`, or point `SIMPLWIN_INNOEXTRACT` at it.
- `download-stalled`, `download-interrupted`: run setup again.
- `runtime-files-missing`: add a `--program` or `--extraction` that carries the named file.
- `splus-compile-refused` at build, or `ADOPT-RUNTIME-HOST-FILE-MISSING` at adoption: rerun setup adding an `--extraction` or `--program` that carries the named file, then adopt again.

## Keep it current

```sh
simplwin update --store "$STORE"    # from cron or a systemd timer
```

The default minimum interval between checks is 6 hours. A transient download failure can be retried sooner. After a rejected login, fix the credentials and add `--force` for an immediate check. `--status` shows what's in use and the last result.

## Import an installation instead

Point `INSTALL` at your Crestron installation, or at a copy with `Simpl/smpwin.exe` and the full `Cresdb` folder. Use a program compiled with that installation. Setup reads its snippet order from `boot.bt`. `--licensed` confirms you may use these files. Import also downloads Crestron's public SDK packages, so it needs internet access.

```sh
simplwin setup --from "$INSTALL" --store "$STORE" --licensed \
    --program /path/to/Program.lpz --extraction /path/to/Program/SPlsWork
simplwin doctor --local --store "$STORE"
```

On the installation PC, setup reads the database versions from the Windows registry. To use a copy on another machine, run this PowerShell on the installation PC and put `databases.reg` in the copied folder. An explicit `--registry FILE` takes precedence over the folder's export.

```powershell
$base = 'SOFTWARE\WOW6432Node\Crestron Electronics Inc.'
$lines = @('Windows Registry Editor Version 5.00', '')
foreach ($db in 'Crestron Database', 'Device Database') {
    $version = Get-ItemPropertyValue -LiteralPath "HKLM:\$base\$db" -Name Version -ErrorAction Stop
    $lines += "[HKEY_LOCAL_MACHINE\$base\$db]", ('"Version"="{0}"' -f $version), ''
}
$lines | Set-Content -Encoding Unicode databases.reg
```

If setup cannot tell where the symbol list ends, pass `--symbol-snippets` with its filenames in order, including repeats. Either snippet flag alone specifies an empty list. Supplying both flags overrides the program's lists.

## Adopt, build and export

To begin without an existing job, [create a project from a processor model](COMMON-TASKS.md#start-a-new-program). Then use the build and archive commands below.

Keep the installation's SIMPL folder available. Adoption reads its crosspoint listing formats from `cmcvtbin.dll`. To select another copy, pass `--smpwin-ini` with the path to an ini file beside that DLL.

Adopting a job puts it in a project folder with a `simplwin.project.json` and a `simplwin.lock.json` that pins the modules and Crestron files it builds against. Build commands read both.

`JOB` is a SIMPL Windows archive (a `.zip`), a job folder, or the `.smw` in a folder with several programs. Adoption uses the tables, runtime and gates recorded by setup. If your lock predates the tables, adopt the job again.

```sh
JOB=/path/to/Room_archive.zip
simplwin project --store "$STORE" adopt "$JOB" room
simplwin build smw --store "$STORE" --manifest room/simplwin.project.json \
    --lock room/simplwin.lock.json --output room-build
simplwin project --store "$STORE" archive room handoff \
    --build-result room-build/compile-result.json
```

`room-build/Room.lpz` goes to the processor. Send `handoff/Room.zip` to the programmer. Each command needs a new output folder. The archive command checks the build against the locked project and verifies the files it includes.

For repeatable builds, pass a fixed time such as `--compiled-on "3/14/2026 9:15 AM"`. Use the same locked inputs, tools and SimplWinCLI release. To compare with a Windows build, adopt on Linux with `--original-source-path` set to the original Windows path. [Compare the LPZ files](COMMON-TASKS.md#check-a-simplwincli-build-against-simpl-windows) separately from `compile-result.json`, which records machine-specific paths.

If adoption or a build refuses:

- Adoption can't find modules: set `CRESTRON_USER_MODULES_DIR` and `CRESTRON_SPLUS_MODULES_DIR` to your user macro and SIMPL+ folders.
- A legacy ZIP without a manifest: add `--entrypoint Room.smw`.
- Review any `integrity.*` findings. If the IDE builds the job and you accept a severity-3 finding, pass `--allow-integrity-errors` to `build smw` or `project archive`. Severity 4 always stops the command.
- If `roundtrip.section_order` prevents editing or `export-archive`, use `project archive` to keep the original section order.
- IR drivers: run `simplwin ir doctor Room.smw`. Drivers in the job folder need no flag. For your own driver folder add `--user-db FOLDER`, or add `--stock-archive` with `Cresdb/cresirdb.zip` from the installation, then adopt with the same flags.

## Share a program

After setup you can also archive a saved program directly. Pick a new output folder.

```sh
simplwin project --store "$STORE" archive /path/to/Room.smw handoff
```

You can give a job folder with one `.smw` or an adopted project folder instead. The command writes two files.

- **`Room.zip`** contains the program, its `Room_Manifest.arcv`, referenced project files and any available build files. Like **File → Create Archive**, this command does not compile. Existing build files can be old. To include a fresh build, [adopt and build first](#adopt-build-and-export) and pass `--build-result`.
- **`Room.smw.ASV`** is a separate recovery copy of the saved source in the ZIP. SIMPL Windows creates its own autosaves while you edit. The CLI cannot capture unsaved IDE changes. **Opening an ASV can replace the matching `.smw` after confirmation.** Recover it in a separate folder.

If you adopted a ZIP, the original stays in `Reference/imported.zip`. To include an `.lpz` when you archive the adopted project, build it and pass `--build-result`.

Check the printed `members` list before sharing. The IDE can include nearby XML files even when their names differ from the program's. Keep unrelated files outside the job folder.

For a SIMPL+ module with `#USER_LIBRARY`, include the `.usp` and all referenced `.usl` files, including libraries called by another library. SimplWinCLI can generate a missing `.ush` for supported declarations. If an existing header omits a dependency, recompile the module in SIMPL+ and adopt the job again. See [SIMPL+ libraries](COMMON-TASKS.md#use-simpl-libraries).

On the receiving PC, use **File → Import Archived Program** in SIMPL Windows. Select the ZIP and an empty folder. Choose **Project Folder** for user modules, SIMPL+ and IR files. Leave **Overwrite all existing files** off, open the program when done and run **Project → Recompile All**. The recipient needs the appropriate Crestron databases installed.

If an Ethernet Intersystem Communications symbol links a remote system definition, put its `.rsd` beside the program before archiving. Import extracts it, but the saved program can still point to the old PC. Relink the definition in the IDE if the path changed.

For a source ZIP without the LPZ or recovery copy, use `simplwin project --store "$STORE" export-archive room/simplwin.project.json room/simplwin.lock.json Room-sources.zip`.

## Insert an official module

Search the official modules:

```sh
simplwin catalog library --store "$STORE" --kind module "toggle"
```

Put the `version` and `entry_id` of a result whose `insertable` is true into `entries.json` and `describe.json`:

```json
[{"library_id": "crestron-official-modules", "version": "VERSION", "entry_id": "module/ENTRY"}]
```

```json
{"action": "describe", "library_id": "crestron-official-modules", "version": "VERSION",
 "entry_id": "module/ENTRY", "section": "construction"}
```

Read its pins and adopt the AND-gate example with the module locked:

```sh
simplwin catalog library --store "$STORE" --request describe.json
simplwin project --store "$STORE" adopt examples/and-gate and-gate-module --library-entries entries.json
```

In `add-module.json`, `query` is the module's `name`, cues use the described pin names, and every parameter needs a value such as `"1s"`.

```json
[
  {
    "op": "insert-module",
    "step_id": "add-module",
    "operation_id": "insert-module-1",
    "query": "MODULE.cmc",
    "version": "VERSION",
    "parent": {"ref": "original", "handle": 1},
    "comment": "",
    "signals": [
      {"signal_id": "result", "mode": "create", "handle": null, "name": "Module_Out", "signal_type": "digital"}
    ],
    "input_cues": {"INPUT_CUE": {"ref": "original", "handle": 4}},
    "output_cues": {"OUTPUT_CUE": {"ref": "local", "signal_id": "result"}},
    "parameters": {}
  }
]
```

Draft, bundle and build it like the [stock logic edit](COMMON-TASKS.md#edit-stock-logic), with `and-gate-module` as the project and `--operations add-module.json`. A SIMPL+ module (`.csp`) also needs every pin named and `"[Reference Name]": ""` in `parameters`.

## Build a Crestron Home driver package

The example builds a Crestron Home extension with a status tile and a command. Use the .NET SDK version in `examples/home-driver/home-package.json` and set `STORE` as shown under [Install](#install). Validation checks a specific Git commit, so commit the example exactly as shown.

```sh
mkdir home-checkout && cp -r examples/home-driver/ExampleHome home-checkout/
(cd home-checkout && git init -q && git -c core.autocrlf=false add -A &&
    GIT_AUTHOR_NAME=Example GIT_AUTHOR_EMAIL=example@example.invalid GIT_AUTHOR_DATE=2000-01-01T00:00:00+0000 \
    GIT_COMMITTER_NAME=Example GIT_COMMITTER_EMAIL=example@example.invalid GIT_COMMITTER_DATE=2000-01-01T00:00:00+0000 \
    git -c commit.gpgsign=false commit -q -m "Example Home driver")
simplwin home validate-corpus examples/home-driver/home-corpus.json --checkout home-checkout
EX=examples/home-driver
simplwin home ui-lint "$EX/ExampleHome/IncludeInPkg/UiDefinitions/ExampleHome.xml" \
    --translations "$EX/ExampleHome/IncludeInPkg/Translations/en-US.json"
simplwin home fetch --manifest "$EX/simplwin.project.json" --store "$STORE"
simplwin home build --provider ide --manifest "$EX/simplwin.project.json" --lock "$EX/simplwin.lock.json" \
    --store "$STORE" --output home-build
```

The UI check verifies the definition and its translation keys. The build writes `home-build/ExampleHome.dll` and `home-build/ExampleHome.pkg`. The package includes the DLL, driver metadata, UI definition and translations.

## Optional test inputs

To run the tests that use licensed files, set `SIMPLWIN_TEST_INPUTS` to the path of a JSON file. Include whichever entries you have, replacing the example paths with absolute paths to your copies.

```json
{
  "splus-references": "/path/to/SIMPL+/references",
  "simplsharp-library": "/path/to/BiampTesiraLib3.clz"
}
```

- `splus-references` points to a directory containing `SplusLibrary.dll`, `SplusObjects.dll`, `SimplSharpHelperInterface.dll` and `SmartThreadPoolCE.dll` from your Crestron SIMPL+ installation. The compilation tests also need the .NET SDK and .NET Framework 4.7.2 reference assemblies described [above](#install).
- `simplsharp-library` points to the `BiampTesiraLib3.clz` SIMPL# library supplied with the Biamp Tesira modules for Crestron. Both archive tests check members of this specific library.

Use the [test environment](CONTRIBUTING.md#checks) from the clone root. The full suite needs the server dependencies as well as pytest. Tests for an omitted input skip and identify the file they need.

See [Common tasks](COMMON-TASKS.md) and [Agent setup](AGENT-SETUP.md).
