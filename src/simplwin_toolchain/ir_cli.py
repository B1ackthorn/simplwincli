import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import zipfile

from smw_parser.bounded_io import read_bounded
from simplwin_catalog.installed_library import installed_library
from simplwin_fsio import cli_help
from simplwin_project.native_intake import parse_selector
from .ir_discovery import discover_ir_inputs, select_ir_files, write_ir_lock
from .ir_inputs import contains_ir_declaration, IrInputError
from .ir_report import driver_bytes, inspect_driver, profile, profile_stock, remedy, resolution


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="simplwin ir", description="Inspect infrared drivers and find, check and fix the ones a program uses."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    summaries = {
        "inspect": "show one IR driver's headers and commands",
        "resolve": "find the IR driver file for each IR device in a program",
        "doctor": "find each IR driver a program uses and explain any problem with it",
        "normalize": "point one IR device of a program at another driver, writing a new .smw",
    }
    for action in ("inspect", "resolve", "doctor", "normalize"):
        command = commands.add_parser(action, help=summaries[action])
        command.add_argument("input", help="driver (.ir or ZIP!member.ir)" if action == "inspect" else "program .smw")
        command.add_argument("--json", action="store_true", help=cli_help.JSON)
        command.add_argument("--library-store", type=Path, help=cli_help.LIBRARY_STORE)
        command.add_argument("--tables", help=cli_help.TABLES + "; requires --library-store")
        if action == "inspect":
            command.add_argument("--compare", help="a second driver to compare with, as .ir or ZIP!member.ir")
        else:
            command.add_argument("--profile", type=Path, help=cli_help.IR_PROFILE)
            command.add_argument("--archive", type=Path, help="the SIMPL Windows archive the program came from, for its IR files")
            command.add_argument("--user-db", type=Path, action="append", default=[], help=cli_help.USER_DB)
            command.add_argument("--stock-archive", type=Path, help=cli_help.STOCK_ARCHIVE)
            command.add_argument("--stock-root", type=Path, action="append", default=[], help=cli_help.STOCK_ROOT)
            if action == "normalize":
                command.add_argument("--symbol", type=int, required=True, help="the IR device's symbol handle in the program")
                command.add_argument(
                    "--shape", choices=("driver", "vendor"), default="driver",
                    help="driver sets the device's pins from the driver's commands; vendor trims them to its declared counts",
                )
                replacement = command.add_mutually_exclusive_group()
                replacement.add_argument("--rebind", type=Path, help="a driver file in the program's folder or a --user-db folder")
                replacement.add_argument("--rebind-stock", metavar="FILENAME", help="a stock driver's file name in --library-store")
                command.add_argument("--output", type=Path, required=True, help="the new .smw to write, beside the program")
            elif action == "resolve":
                command.add_argument("--write-lock", type=Path, help="also write the IR input lock the drivers found make")
            else:
                command.add_argument("--refusal", type=Path, help="a refusal JSON from adopt or build, to explain its IR findings too")
            if action != "normalize":
                command.add_argument("--acceptance", type=Path, help=cli_help.IR_ACCEPTANCE)
                command.add_argument("--reference", type=Path, help=cli_help.IR_REFERENCE)
    args = parser.parse_args(argv)
    try:
        if bool(args.tables) != bool(args.library_store):
            raise IrInputError("supply --tables and --library-store together")
        tables = parse_selector(args.tables, "--tables") if args.tables else None
        with ExitStack() as stack:
            library = stack.enter_context(installed_library(args.library_store, tables))
            if args.command == "inspect":
                report = inspect_driver(driver_bytes(args.input), library)
                if args.compare:
                    other = inspect_driver(driver_bytes(args.compare), library)
                    report["comparison"] = ("identical" if report["sha256"] == other["sha256"] else
                                            "header-only" if report["content_sha256"] == other["content_sha256"] else "commands")
                    report["changed_headers"] = sorted(k for k in report["headers"].keys() | other["headers"].keys()
                                                 if report["headers"].get(k) != other["headers"].get(k))
            else:
                program = Path(args.input)
                settings, digest = profile(args.profile)
                stock_archive, stock_roots = profile_stock(settings, args.stock_archive, args.stock_root)
                user = list(args.user_db)
                if settings.get("UserDB"):
                    user.append(settings["UserDB"])
                source = read_bounded(program, maximum=32 * 1024 * 1024)
                members = {}
                if args.archive:
                    from simplwin_project.archive_import import import_archive
                    staged = stack.enter_context(import_archive(args.archive, settings))
                    if staged.source.read_bytes() != source:
                        raise IrInputError("archive top-level source differs from the selected program")
                    program = staged.source
                    members = staged.locations
                    user = staged.user_roots(user)
                options = dict(library=library, project_search_roots=[program.parent], user_search_roots=user,
                               stock_archive_path=stock_archive, stock_search_roots=stock_roots,
                               profile_sha256=digest, archive_members=members,
                               stock_archive_sha256=settings.get("stock_archive_sha256"))
                if args.command == "normalize":
                    from smw_parser.parse_smw import RawDocument
                    from simplwin_authoring.engine import _publish_new_file
                    from .ir_edit import edit_symbol, symbol_driver
                    from .ir_inputs import _flat_name, read_driver

                    if args.archive or args.output.parent.resolve() != program.parent.resolve():
                        raise IrInputError("normalize needs a new SMW beside the original, with the same project inputs")
                    if args.output.suffix.casefold() != ".smw":
                        raise IrInputError("candidate requires an .smw filename")
                    document = RawDocument.parse_bytes(source)
                    _, declaration = symbol_driver(document, args.symbol)
                    replacement = args.rebind
                    selected_driver = origin = stock_cid = replacement_data = None
                    if args.rebind_stock:
                        replacement = Path(_flat_name(args.rebind_stock))
                        stock = library.driver(replacement.name) if library else None
                        cids = library.control_ids(replacement.name, stock) if stock else None
                        if not cids or len(cids) != 1:
                            raise IrInputError(f"{replacement}: stock rebind requires one proven catalog CID")
                        stock_cid, = cids
                        origin = "stock"
                        replacement_data = library.bytes(stock)
                    elif replacement:
                        if replacement.parent.resolve() == program.parent.resolve():
                            origin = "project"
                        elif replacement.parent.resolve() in {Path(p).resolve() for p in user}:
                            origin = "user"
                        else:
                            raise IrInputError("the replacement must reside in a selected project or user directory")
                        replacement_data = driver_bytes(replacement)
                    if replacement_data is not None:
                        selected_driver = read_driver(replacement_data)
                    elif args.shape == "driver":
                        _, selected, _ = select_ir_files(source, **options)
                        name = declaration.get("DrF").casefold()
                        selected_driver = read_driver(next(blob for key, blob in selected.items() if key.casefold() == name))
                    edit_symbol(document, args.symbol, args.shape, selected_driver, replacement=replacement, origin=origin, stock_cid=stock_cid)
                    source = document.to_bytes()
                    candidate = discover_ir_inputs(source, **options)
                    if replacement and dict((n.casefold(), data) for n, data in candidate.assets)[replacement.name.casefold()] != replacement_data:
                        raise IrInputError("replacement differs from the selected file")
                    _publish_new_file(args.output, source, smw=True)
                    report = resolution(source, candidate)
                    report["output"] = str(args.output)
                elif not contains_ir_declaration(source):
                    report = {"schema_version": "simplwin.ir-resolution/v1", "devices": [],
                              "expected_num_ir_data": 0, "expected_ird_bytes": 0}
                    if getattr(args, "write_lock", None):
                        raise IrInputError("program has no driver to lock")
                else:
                    found = discover_ir_inputs(source, **options, acceptance=args.acceptance, reference=args.reference)
                    report = resolution(source, found)
                    if getattr(args, "write_lock", None):
                        write_ir_lock(found, args.write_lock)
                    if getattr(args, "reference", None):
                        report["reference"] = found.observations["reference"]
                if args.command == "doctor":
                    findings = [{**f, "subject": d["filename"], "symbol": d["handle"], "explanation": remedy(f["code"])}
                                for d in report["devices"] for f in d["findings"]]
                    if args.refusal:
                        prior = json.loads(read_bounded(args.refusal, maximum=1024 * 1024))
                        if not isinstance(prior, dict):
                            raise IrInputError("refusal must be a JSON object")
                        from .ir_report import refusal_findings
                        findings.extend(refusal_findings(prior))
                    report["findings"] = findings
        print(json.dumps(report, indent=2, sort_keys=True) if args.json or args.command == "inspect" else _summary(report))
        return 0
    except (ValueError, OSError, zipfile.BadZipFile) as exc:
        code = getattr(exc, "code", "IR-INPUT-INVALID")
        print(json.dumps({"success": False, "code": code, "cause": str(exc), "explanation": remedy(code)}))
        return 2


def _summary(report):
    lines = [f"{row['filename']}  H{row['handle']}  {row['origin']}  {row['verification']['tier']}  "
             f"{len(row['wired'])} wired  {row['source']}" for row in report["devices"]]
    lines.append(f"{report['expected_num_ir_data']} distinct commands, {report['expected_ird_bytes']} IRD bytes")
    lines.extend(f"{f['code']}  {f.get('subject', '')}  {f['explanation']}" for f in report.get("findings", []))
    if report.get("reference"):
        lines.append(str(report["reference"]))
    return "\n".join(lines)
