from __future__ import annotations

import json

from mcp_server.readiness import probe


def main() -> int:
    value = probe()
    print(json.dumps(value, sort_keys=True))
    return 0 if value["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
