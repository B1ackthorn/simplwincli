from __future__ import annotations

import argparse
from datetime import date
import json
from pathlib import Path
import sys
from typing import Sequence

from simplwin_lessons import store


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="simplwin lessons", description="Record and read troubleshooting lessons in the folder $SIMPLWIN_LESSONS_DIR names."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    add = commands.add_parser("add", help="save a troubleshooting lesson and print its ID")
    add.add_argument("--from", dest="source", type=Path, metavar="FILE", help="import a UTF-8 Markdown lesson")
    add.add_argument("--title", help="short lesson title")
    add.add_argument("--symptom", help="what the operator observed")
    add.add_argument("--cause", help="confirmed cause of the symptom")
    add.add_argument("--check", help="how to confirm the cause")
    add.add_argument("--device", help="device family or model, if relevant")
    add.add_argument("--date", help="YYYY-MM-DD (defaults to today)")
    add.add_argument("--body", help="up to six lines of additional detail")
    listing = commands.add_parser("list", help="list lessons, newest date first")
    listing.add_argument("--filter", default="", help="case-insensitive text anywhere in the lesson")
    listing.add_argument("--json", action="store_true", help="print a JSON array")
    commands.add_parser("show", help="print a lesson as Markdown").add_argument("id", help="the lesson ID, as list shows it")
    args = parser.parse_args(argv)
    try:
        if args.command == "add":
            fields = {name: value for name, value in vars(args).items()
                      if name not in {"command", "source"} and value is not None}
            if args.source is not None:
                if fields:
                    raise ValueError("use --from FILE or individual lesson fields")
                lesson = store.read_file(args.source)
            else:
                for name in ("title", "symptom", "cause", "check"):
                    if name not in fields:
                        raise ValueError(f"missing required option: --{name}")
                fields.setdefault("date", date.today().isoformat())
                lesson = store.Lesson(**fields)
            print(store.add(lesson))
        elif args.command == "show":
            print(store.show(args.id).markdown(), end="")
        else:
            rows = store.list_lessons(args.filter)
            if args.json:
                print(json.dumps(rows, ensure_ascii=False))
            else:
                for row in rows:
                    print(f"{row['id']}  {row['date']}  {row['title']}")
    except (OSError, ValueError) as error:
        print(f"simplwin lessons: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
