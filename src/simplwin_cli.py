from __future__ import annotations

import sys
from typing import Sequence


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments or arguments[0] in {"-h", "--help"}:
        print(
            "usage: simplwin {setup|update|assets|project|catalog|author|build|discover|deploy|home|capability|"
            "ir|toolchain|session|panel|scenario|transaction|corpus|render|lint|lessons|version|doctor} ...\n\n"
            "  setup       download (or import) your Crestron installation for local native builds\n"
            "  update      acquire, index and promote new Crestron database generations\n"
            "  assets      authoritative dependency registry and mirror\n"
            "  project     resolve, doctor, and plan a locked project\n"
            "  catalog     search/resolve authoritative modules\n"
            "  author      plan/apply/bundle catalog-first transactional source edits\n"
            "  build       locked native SMW and SIMPL# builds\n"
            "  discover    find Crestron devices by local broadcast or IPv4 unicast\n"
            "  deploy      pinned target inspection, fresh-build and transactional deployment\n"
            "  home        build Crestron Home packages, check devices, read logs and search Setup maps\n"
            "  capability  native capability kernel and route inspection\n"
            "  ir          inspect, resolve and diagnose infrared drivers\n"
            "  toolchain   prepare exact IR and managed (USH/CLZ) input locks\n"
            "  session     target console ownership and offline transcript replay\n"
            "  panel       capture a touch panel display over SSH\n"
            "  scenario    plan, run and replay named typed runtime scenarios\n"
            "  transaction bind, run and replay one policy-bound processor transaction\n"
            "  corpus      index and query an authorized SIMPL program corpus\n"
            "  render      parameter-centric configuration view and relationship lint\n"
            "  lint        structural and pin-level lint of a program\n"
            "  lessons     record and read local troubleshooting lessons\n"
            "  version     the package version and, when known, the source commit of this installation\n"
            "  doctor      check the MCP endpoint, or use --local for offline build readiness"
        )
        return 0
    domain, rest = arguments[0], arguments[1:]
    if domain == "setup":
        from simplwin_project.setup import main as domain_main
    elif domain == "update":
        from simplwin_project.crestron_update import main as domain_main
    elif domain == "assets":
        from simplwin_assets.cli import main as domain_main
    elif domain == "project":
        from simplwin_project.cli import main as domain_main
    elif domain == "catalog":
        from simplwin_catalog.cli import main as domain_main
    elif domain == "author":
        from simplwin_authoring.cli import main as domain_main
    elif domain == "build":
        from simpl_compiler.product_cli import main as domain_main
    elif domain == "discover":
        from cip_discovery.crestron_discovery import main as domain_main
    elif domain == "deploy":
        from simpl_uploader.transaction_cli import main as domain_main
    elif domain == "home":
        from simplwin_home.cli import main as domain_main
    elif domain == "capability":
        from simplwin_controller.__main__ import main as domain_main
    elif domain == "ir":
        from simplwin_toolchain.ir_cli import main as domain_main
    elif domain == "toolchain":
        from simplwin_toolchain.cli import main as domain_main
    elif domain == "panel":
        from simplwin_session.panel_cli import main as domain_main
    elif domain == "session":
        from simplwin_session.cli import main as domain_main
    elif domain == "scenario":
        from simplwin_scenario.cli import main as domain_main
    elif domain == "transaction":
        from simplwin_transaction.cli import main as domain_main
    elif domain == "corpus":
        from simplwin_corpus.cli import main as domain_main
    elif domain == "render":
        from simplwin_config.cli import main as domain_main
    elif domain == "lint":
        from simplwin_controller.lint_cli import main as domain_main
    elif domain == "lessons":
        from simplwin_lessons.cli import main as domain_main
    elif domain in {"version", "--version"}:
        from simplwin_controller.doctor import version_main as domain_main
    elif domain == "doctor":
        from simplwin_controller.doctor import doctor_main as domain_main
    else:
        print(f"unknown simplwin domain: {domain}", file=sys.stderr)
        return 2
    return domain_main(rest)


if __name__ == "__main__":
    raise SystemExit(main())
