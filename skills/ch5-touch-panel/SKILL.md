---
name: ch5-touch-panel
description: Build a Crestron CH5 touch panel and the SIMPL program behind it: lay out the page, wire controls to SIMPL joins, build the panel and processor archives, and verify or restore an authorized panel load. Use when asked to make or change a CH5 panel.
---

# Build a CH5 touch panel

Paths such as `examples/ch5-panel/` are relative to the SimplWinCLI clone, and the commands below run from its root.

Start with the Studio room example (`examples/ch5-panel/`). It runs locally on a touch panel in **User Project** mode. SimplWinCLI builds the processor program and captures panel screenshots. The example’s Python script builds the panel archive locally.

## Lay out the room page

| Available space | Layout |
| --- | --- |
| Wide landscape, often a 10-inch panel | Give the main action one row. Pair related controls below it. |
| Compact landscape, often 5 or 7 inches | Keep the header shallow. Reduce gutters before reducing type or touch areas. |
| Narrow or portrait | Stack the groups. Let the page scroll vertically when the keyboard opens. |

Use the WebView's CSS viewport for breakpoints. Allow 16 px outer padding plus safe-area insets and 8–12 px between targets. Start with 16–20 px status text, 20–32 px labels and 32–56 px titles. Aim for 64 px hit areas, including the slider thumb. Verify about 9 mm on the installed glass.

Aim for 4.5:1 text contrast and 3:1 at control boundaries. Respond immediately to a press. Mark the active choice from processor feedback with a check. Disable unavailable actions and explain why. Show offline status and block input until reconnection. Display room and action names. Keep raw IDs in the wiring record.

## Wire the joins

The panel symbol's **outputs** carry CH5 events into SIMPL. Its **inputs** carry feedback to CH5. Digital, analog and serial join numbers each start at 1 in each direction. The panel's control-system connection must match the processor and the SIMPL device's hexadecimal IP ID (here `03`).

| CH5 control | Join | SIMPL event → feedback |
| --- | --- | --- |
| In use / Available | Digital 1 / 2 | `In_Use_Press` / `Available_Press` → latch → `In_Use_Active` / `Available_Active` |
| Light level | Analog 1 | `Light_Level` echoes the slider. A rising edge on the processor input `Recall_Presentation_Level` sets it to 65%. |
| Session title | Serial 1 | `Session_Title` echoes the entered text |

`examples/ch5-panel/program/Room.smw` is already wired. To add these signals to another adopted job with a free Ethernet slot, adapt the IP ID, names and list sizes in `examples/ch5-panel/program/add-panel.json`. With two digital pins followed by one analog pin, serial join 1 is the fourth physical pin. Supply the new job's own feedback logic.

```sh
# From the repository root, with STORE set to your configured asset store
EX=examples/ch5-panel
JOB=my-project   # the folder simplwin project adopt created
P="$JOB/simplwin.project.json" L="$JOB/simplwin.lock.json"
simplwin author device-tree-draft --manifest "$P" --lock "$L" --store "$STORE" \
  --operations "$EX/program/add-panel.json" > panel-plan.json
simplwin author device-tree-apply --manifest "$P" --lock "$L" --store "$STORE" \
  --edit panel-plan.json --provider native --output Candidate.smw --authorize-write
```

## Build the example

Activate the [Python environment](../../docs/FIRST-RUN.md#install) and use Node 24.18+ with npm 11.16+. Keep processor credentials out of this workspace. Review the [CH5 dependencies](../../docs/SECURITY.md#optional-ch5-example) first.

```sh
# From the repository root
EX=examples/ch5-panel
python -m pip install '.[test]'
python -m pytest -q "$EX/tests"
simplwin project --store "$STORE" adopt "$EX/program/Room.smw" studio-project --installed
simplwin build smw --store "$STORE" --manifest studio-project/simplwin.project.json \
  --lock studio-project/simplwin.lock.json --output studio-build
cd "$EX"
npm ci --ignore-scripts
npm run build --ignore-scripts
```

Outputs are `studio-build/Room.lpz` and `examples/ch5-panel/dist/studio.ch5z`. To package the panel alone, run the two npm commands in `examples/ch5-panel`. List any new assets in `build_panel.py` so they ship with the panel.

Review the Crestron packages’ `LICENSE.txt` files under `node_modules/@crestron/` before sharing a build. Publish dependency references and original source only. [Crestron Software Development Tools License Agreement, §§3–4](https://www.crestron.com/Crestron/media/Crestron/WidenResources/Web%20Miscellaneous/software_development_tools_license_agreement.pdf)

If another program on the processor uses IP-ID `03`, move the panel before building. From the repository root, use the adopted `studio-project` above and choose an IP-ID free across all program slots. The example operation moves the panel to `50`. To use a different ID, edit `new_ip_id` in a copy of `examples/ch5-panel/program/move-panel.json`.

```sh
P=studio-project/simplwin.project.json L=studio-project/simplwin.lock.json
simplwin author device-tree-draft --manifest "$P" --lock "$L" --store "$STORE" \
  --operations examples/ch5-panel/program/move-panel.json > move.json
mkdir -p moved
simplwin author device-tree-apply --manifest "$P" --lock "$L" --store "$STORE" \
  --edit move.json --output "$PWD/moved/Room.smw" --authorize-write
simplwin project --store "$STORE" adopt moved/Room.smw moved-project --installed
simplwin build smw --store "$STORE" --manifest moved-project/simplwin.project.json \
  --lock moved-project/simplwin.lock.json --output moved-build
```

For a processor deployment, add `--target-policy "$POLICY" --rollback-lpz "$ROLLBACK_LPZ"` to the adoption command. This locks the approved target and incumbent archive alongside the installed build inputs. Supply the policy's truth table at adoption if it requires one.

## Load, inspect and restore

Get explicit approval for this panel, its change window and the rollback. Have the previous known-good CH5 archive ready. Verify the host key independently. Use one pinned SSH connection with console and SFTP channels through restoration. Standalone screenshots and `ch5-cli deploy` create separate connections. The latter has no option to pin a host key.

On a TSW-1070, record `APPMODE` and `IPTABLE` without arguments. A panel with `App mode: Disabled` can run a local project. A table with only headings is empty. Record the application selection and capture the baseline. For each capture, run `SCREENSHOT`, wait for `PNG File Saved!` and download the reported PNG from `/logs/` to a private directory. Preserve the filename case on the panel.

Use **User Project** mode. Changing the selection in Setup reboots the panel and needs separate approval. Upload `dist/studio.ch5z` to `/display/studio.ch5z`, run `projectload` and wait for the UI to restart. Decline any transfer of the processor program. Capture the Studio controls and check for clipping and legibility.

With the matching program running, check `IPTABLE` on the panel. If an entry is missing, obtain approval before running `ADDMASTER <ip-id> <processor-address>` with the ID used in the build. Wait for `IPTABLE` to show that address as `ONLINE` and Studio to show **Connected**. Capture the initial light level.

For a fresh load, plan a typed scenario offline with the deployed build's signal definitions. Get approval before running it with `--authorize-live` and the operator's `--credential-file`. Read `Light_Level` at 0, drive the digital input `Recall_Presentation_Level` high, and check that the analog feedback `Light_Level` reads 65. Release the digital input. The preset holds until the next level change. Capture `feedback.png` and check that the slider and its percentage both changed.

The **Connected** indicator reports the control-system connection. Before marking feedback verified, compare the displayed value with the running program's join. If they differ, record the slot, signal, panel IP-ID and both readings. A mismatch can mean another program slot uses the panel's IP-ID.

With access to the touch surface, tap **In use** and **Available**, move the slider and enter a title. Confirm the press, latch feedback, level and title in SIMPL.

Restore the previous archive through the same SFTP channel under its original filename in `/display/`. Run `projectload` again. Remove only entries added in this session using `REMMASTER <ip-id> <processor-address>` and restore the previous application selection if needed. Repeat the two read-only checks, wait for the original screen and capture it.

Compare the final IP table, application selection and screen with the baseline. [TSW application selection](https://docs.crestron.com/en-us/8550/Content/Topics/Installation/Installation-TSW-70.htm)
