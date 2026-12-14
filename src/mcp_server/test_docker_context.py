from __future__ import annotations

import shlex
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[2]


def _copy_sources() -> list[str]:
    sources: list[str] = []
    for raw_line in (ROOT / "src" / "mcp_server" / "Dockerfile").read_text(
        encoding="utf-8"
        ).splitlines():
        line = raw_line.strip()
        if line.startswith("COPY "):
            fields = shlex.split(line)[1:]
            if any(field.startswith("--from=") for field in fields):
                continue
            while fields and fields[0].startswith("--"):
                fields.pop(0)
            sources.extend(fields[:-1])
    return sources


def _is_unignored(source: str, rules: set[str]) -> bool:
    path = PurePosixPath(source.rstrip("/"))
    ancestors = list(path.parents)[:-1]
    for ancestor in reversed(ancestors):
        if f"!{ancestor.as_posix()}/" not in rules:
            return False

    exact = f"!{path.as_posix()}"
    recursive = [
        rule
        for rule in rules
        if rule.startswith("!")
        and rule.endswith("/**")
        and path.is_relative_to(rule[1:-3])
    ]
    if source.endswith("/"):
        return f"{exact}/" in rules and bool(recursive or f"{exact}/*.py" in rules)
    return exact in rules or bool(recursive)


def test_every_dockerfile_copy_source_is_present_in_clean_context() -> None:
    rules = {
        line.strip()
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    missing = [source for source in _copy_sources() if not (ROOT / source).exists()]
    excluded = [source for source in _copy_sources() if not _is_unignored(source, rules)]

    assert missing == []
    assert excluded == []


def test_only_access_modules_can_reenter_the_mcp_build_context():
    rules = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    mcp_rules = rules[rules.index("src/mcp_server/**") + 1:]
    access_rules = mcp_rules[mcp_rules.index("src/mcp_server/access/**") + 1:]
    assert [rule for rule in access_rules if rule.startswith("!src/mcp_server/access")] == [
        "!src/mcp_server/access/*.py",
    ]
    last_include = max(i for i, rule in enumerate(rules) if rule.startswith("!"))
    for name in ("grants.json", "basic.json", "access.jsonl", "discovery-identity.json"):
        assert f"**/{name}" in rules[last_include + 1:]
