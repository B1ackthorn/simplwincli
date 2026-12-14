from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from simplwin_assets.models import sanitized_source_uri
from simplwin_assets.sources import LayeredSecretResolver
from simplwin_fsio import create_exclusive

from .library import LibraryError
from .library_ingest import MAX_FILE_BYTES, MAX_FILES, MAX_TREE_BYTES, import_library


def commit_id(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", value):
        raise LibraryError("Git import requires a full commit SHA")
    return value.lower()


def validate_git(url, hosts, credential=None, subdir=None):
    if not isinstance(url, str) or any(ord(char) <= 32 or ord(char) == 127 for char in url):
        raise LibraryError("invalid Git repository URL")
    parsed = urlsplit(sanitized_source_uri(url))
    if (parsed.scheme not in {"https", "ssh"} or not parsed.hostname or not parsed.path.strip("/")
            or not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", parsed.netloc)
            or not re.fullmatch(r"/[A-Za-z0-9._~/+-]+", parsed.path)):
        raise LibraryError("Git source must be an HTTPS or SSH repository URL")
    if parsed.hostname not in hosts:
        raise LibraryError("Git host is outside the library source allowlist")
    if credential is not None:
        name = credential.removeprefix("vault:")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,190}", name) or any(
            part in {"", ".", ".."} for part in name.split("/")
        ):
            raise LibraryError("invalid Git credential name")
    if subdir is not None and (
        not subdir or len(subdir) > 512 or "\\" in subdir or ":" in subdir or
        PurePosixPath(subdir).is_absolute() or ".." in subdir.split("/") or any(ord(c) < 32 for c in subdir)
    ):
        raise LibraryError("Git subdir must be a relative directory within the checkout")
    return parsed


def _git_environment(root: Path, scheme: str):
    env = {"PATH": os.defpath, "HOME": str(root), "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_ATTR_NOSYSTEM": "1",
           "GIT_LFS_SKIP_SMUDGE": "1", "GIT_ALLOW_PROTOCOL": scheme}
    if os.name == "nt":
        system_root = os.environ["SystemRoot"]
        git = shutil.which("git")
        if git is None:
            raise LibraryError("Git is unavailable")
        search_path = os.pathsep.join((str(Path(git).parent), str(Path(system_root) / "System32")))
        env.update(SystemRoot=system_root, PATH=search_path, TMP=str(root), TEMP=str(root))
    return env


@contextmanager
def _transport(url, hosts, credential, subdir=None, deadline=None):
    parsed = validate_git(url, hosts, credential, subdir)
    with tempfile.TemporaryDirectory(prefix="simplwin-library-git-") as temporary:
        # The checkout's symlink check compares resolved paths, so the root must not pass through one itself.
        root = Path(temporary).resolve()
        env = _git_environment(root, parsed.scheme)
        key = root / "credential"
        if credential:
            resolver = LayeredSecretResolver(os.environ.get("SIMPLWIN_SECRET_ROOT", "/run/secrets"))
            reference = "vault:" + credential.removeprefix("vault:")
            secret = resolver.resolve(reference, multiline=parsed.scheme == "ssh")
            create_exclusive(key, (secret + "\n").encode(), durable=False)
            if parsed.scheme == "https":
                helper = root / "askpass"
                script = ('#!/bin/sh\ncase "$1" in\nUsername*) echo oauth2;;\n'
                          'Password*) exec cat "$(dirname "$0")/credential";;\n*) exit 1;;\nesac\n')
                create_exclusive(helper, script.encode(), mode=0o700, durable=False)
                env["GIT_ASKPASS"] = str(helper)
        if parsed.scheme == "ssh":
            known = os.environ.get("SIMPLWIN_LIBRARY_KNOWN_HOSTS", str(Path.home() / ".ssh" / "known_hosts"))
            command = ["ssh", "-F", os.devnull, "-l", "git", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
                       "-oStrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + shlex.quote(known)]
            command.extend(["-oIdentityAgent=none", "-i", str(key) if credential else "none"])
            env["GIT_SSH_COMMAND"] = shlex.join(command)
            env["GIT_SSH_VARIANT"] = "ssh"
        args = ["git", "-c", "protocol.allow=never", "-c", f"protocol.{parsed.scheme}.allow=always",
                "-c", "http.followRedirects=false", "-c", "credential.helper=", "-c", f"core.hooksPath={root / 'empty-hooks'}",
                "-c", "submodule.recurse=false", "-c", "gc.auto=0"]
        deadline = min(deadline or float("inf"), time.monotonic() + 120)

        def git(*arguments, optional=False, stdout=subprocess.PIPE):
            try:
                result = subprocess.run([*args, *arguments], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                        stdout=stdout, stderr=subprocess.DEVNULL, check=False,
                                        timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise LibraryError("Git library acquisition timed out") from None
            if result.returncode:
                if optional:
                    return None
                raise LibraryError("Git library acquisition failed; verify the repository, credential and pin")
            return result.stdout

        yield root, git


def resolve_ref(url, ref, *, hosts, credential=None):
    if not isinstance(ref, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9./_-]{0,255}", ref):
        raise LibraryError("invalid Git reference")
    names = [ref] if ref == "HEAD" or ref.startswith("refs/") else ["refs/heads/" + ref, "refs/tags/" + ref]
    with _transport(url, hosts, credential) as (_, git):
        output = git("ls-remote", "--", url, *names, *(name + "^{}" for name in names))
    records = {name: sha for sha, name in (line.split("\t") for line in output.decode("ascii").splitlines())}
    matches = [records.get(name + "^{}", records[name]) for name in names if name in records]
    if len(matches) != 1:
        raise LibraryError("Git reference is missing or ambiguous")
    return commit_id(matches[0])


def _check_tree(git, tree, pin, inventory):
    # Inspect blob sizes before checkout can expand a packed or sparse repository.
    with inventory.open("w+b") as stream:
        git("-C", str(tree), "ls-tree", "-r", "--format=%(objectsize)", pin, stdout=stream)
        if stream.tell() > MAX_FILES * 24:
            raise LibraryError("Git checkout exceeds its file-count limit")
        stream.seek(0)
        total = 0
        for count, line in enumerate(stream, 1):
            size = 0 if line.strip() == b"-" else int(line)
            total += size
            if count > MAX_FILES or size > MAX_FILE_BYTES or total > MAX_TREE_BYTES:
                raise LibraryError("Git checkout exceeds its file-count or byte limit")


def import_library_git(store, url, *, commit, hosts, subdir=None, credential=None, **options):
    pin = commit_id(commit)
    with _transport(url, hosts, credential, subdir, options.get("deadline")) as (root, git):
        tree = root / "tree"
        git("init", "--quiet", "--template=", "--object-format=" + ("sha256" if len(pin) == 64 else "sha1"), str(tree))
        fetch = ["-C", str(tree), "fetch", "--no-tags", "--no-recurse-submodules"]
        if git(*fetch, "--depth=1", "--", url, pin, optional=True) is None:
            git(*fetch, "--", url, "+refs/heads/*:refs/remotes/library/*", "+refs/tags/*:refs/tags/*")
        _check_tree(git, tree, pin, root / "sizes")
        git("-C", str(tree), "checkout", "--quiet", "--detach", pin)
        if git("-C", str(tree), "rev-parse", "HEAD").decode("ascii").strip() != pin:
            raise LibraryError("Git checkout disagrees with the pinned commit")
        (tree / ".git").rename(root / "repository")
        selected = tree / (subdir or ".")
        if selected.resolve() != selected or ".git" in selected.relative_to(tree).parts:
            raise LibraryError("Git subdir must be a regular directory within the checkout")
        options["version"] = options.get("version") or "g" + pin[:12]
        options["source_uri"] = options.get("source_uri") or f"git+{url}@{pin}"
        return import_library(store, selected, git_commit=pin, **options)
