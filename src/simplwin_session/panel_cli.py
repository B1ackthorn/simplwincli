from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from uuid import uuid4

from .panel import capture_screenshot


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="simplwin panel",
        description="Capture a touch panel's screen over SSH. The host key comes from $SIMPL_KNOWN_HOSTS and the login "
        "from the file $SIMPLWIN_CREDENTIAL_ENV_FILE names, or from CRESTRON_USER and CRESTRON_PASS.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    screenshot = commands.add_parser("screenshot", help="save a touch panel display as a PNG")
    screenshot.add_argument("host", help="the touch panel's address")
    screenshot.add_argument("--output", type=Path, help="a new PNG file; defaults to panel-RANDOM.png here")
    screenshot.add_argument("--target-policy", type=Path, help="the panel's target policy JSON, from simplwin deploy target-policy; refused unless it names this host")
    args = parser.parse_args(argv)
    try:
        port = 22
        if args.target_policy:
            from simpl_uploader.transaction import TargetPolicy

            policy = TargetPolicy.load(args.target_policy)
            if policy.host != args.host:
                raise ValueError("host does not match the target policy")
            policy.require_route()
            port = policy.port
        path = args.output or Path(f"panel-{uuid4().hex}.png")
        if path.exists() or path.is_symlink() or not path.parent.is_dir():
            raise ValueError("--output must name a new file in an existing directory")
        image = capture_screenshot(args.host, port=port)
        print(json.dumps(image.save(path)))
    except (OSError, ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0
