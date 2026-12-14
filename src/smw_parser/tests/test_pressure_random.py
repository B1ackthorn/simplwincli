from __future__ import annotations

import random
import tempfile
from pathlib import Path
from typing import Callable

import pytest

from smw_parser import parse_smw
from smw_parser.tests import edit_smw
from smw_parser.parse_smw import (
    LossyDocumentError,
    RawBlock,
    RawDocument,
    SmwParseError,
)


PARSE_PRESSURE_SEEDS = (20260719, 20260720, 20260721)
TREE_PRESSURE_SEEDS = (20260722, 20260723, 20260724)

CASES_PER_PARSE_SEED = 200
CASES_PER_TREE_SEED = 20

MAX_SOURCE_BYTES_CEILING = 4096
MAX_REDUCER_PREDICATE_EVALS = 256

_KEY_ALPHABET = [chr(c) for c in range(0x20, 0x7F) if chr(c) not in "=[]"] + [
    chr(c) for c in range(0xA0, 0x100)
]
_VALUE_ALPHABET = [chr(c) for c in range(0x20, 0x7F)] + [
    chr(c) for c in range(0xA0, 0x100)
]


def _rand_str(rng: random.Random, alphabet: list[str], length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def _random_valid_source(rng: random.Random) -> tuple[bytes, bytes]:
    newline = rng.choice([b"\r\n", b"\n"])
    num_blocks = rng.randint(1, 4)
    parts: list[bytes] = []
    for _ in range(num_blocks):
        parts.append(b"[" + newline)
        num_fields = rng.randint(1, 6)
        for _ in range(num_fields):
            key = _rand_str(rng, _KEY_ALPHABET, rng.randint(1, 6))
            choice = rng.random()
            if choice < 0.15:
                value = ""
            elif choice < 0.35:
                value = "=" + _rand_str(rng, _VALUE_ALPHABET, rng.randint(0, 5))
            else:
                value = _rand_str(rng, _VALUE_ALPHABET, rng.randint(0, 8))
            parts.append(f"{key}={value}".encode("latin-1") + newline)
        if parts and rng.random() < 0.3:
            dup_key = _rand_str(rng, _KEY_ALPHABET, rng.randint(1, 4))
            dup_val = _rand_str(rng, _VALUE_ALPHABET, rng.randint(0, 4))
            parts.append(f"{dup_key}={dup_val}".encode("latin-1") + newline)
        parts.append(b"]" + newline)
    data = b"".join(parts)
    if rng.random() < 0.2 and data.endswith(newline):
        data = data[: -len(newline)]
    return data, newline


_MUTATION_OPS = (
    "delete_byte",
    "insert_control_byte",
    "insert_bare_newline",
    "replace_byte",
    "duplicate_chunk",
    "truncate",
    "flip_newline_style",
    "insert_delimiter",
    "insert_blank_line",
)


def _mutate_once(rng: random.Random, data: bytearray) -> bytearray:
    if not data:
        return bytearray(b"[")
    op = rng.choice(_MUTATION_OPS)
    i = rng.randrange(len(data))
    if op == "delete_byte":
        del data[i]
    elif op == "insert_control_byte":
        data.insert(i, rng.choice([0x00, 0x0D, 0x0A, 0x1B, 0x7F]))
    elif op == "insert_bare_newline":
        data.insert(i, rng.choice([0x0D, 0x0A]))
    elif op == "replace_byte":
        data[i] = rng.randrange(0x100)
    elif op == "duplicate_chunk":
        j = min(len(data), i + rng.randint(1, 8))
        chunk = data[i:j]
        data[i:i] = chunk
    elif op == "truncate":
        cut = rng.randrange(1, len(data) + 1)
        del data[cut:]
    elif op == "flip_newline_style":
        if data[i:i + 2] == b"\r\n":
            data[i:i + 2] = b"\n"
        elif data[i:i + 1] == b"\n":
            data[i:i + 1] = b"\r"
    elif op == "insert_delimiter":
        data.insert(i, rng.choice([ord("["), ord("]"), ord("=")]))
    elif op == "insert_blank_line":
        nl = b"\r\n" if b"\r\n" in bytes(data) else b"\n"
        data[i:i] = nl
    return data


def _random_mutated_source(rng: random.Random) -> bytes:
    base, _ = _random_valid_source(rng)
    data = bytearray(base)
    for _ in range(rng.randint(1, 3)):
        data = _mutate_once(rng, data)
        if len(data) > MAX_SOURCE_BYTES_CEILING:
            del data[MAX_SOURCE_BYTES_CEILING:]
    return bytes(data)


def reduce_counterexample(
    data: bytes,
    predicate: Callable[[bytes], bool],
    max_evals: int = MAX_REDUCER_PREDICATE_EVALS,
) -> tuple[bytes, int]:
    evals = 0

    def test(candidate: bytes) -> bool:
        nonlocal evals
        if evals >= max_evals:
            return False
        evals += 1
        return predicate(candidate)

    current = data
    chunk_divisor = 2
    while len(current) > 0 and evals < max_evals:
        chunk_size = max(1, len(current) // chunk_divisor)
        removed = False
        start = 0
        while start < len(current) and evals < max_evals:
            candidate = current[:start] + current[start + chunk_size:]
            if len(candidate) < len(current) and test(candidate):
                current = candidate
                chunk_divisor = max(chunk_divisor - 1, 2)
                removed = True
                break
            start += chunk_size
        if not removed:
            if chunk_divisor >= max(len(current), 1):
                break
            chunk_divisor *= 2
    return current, evals


def _strict_invariant_holds(path: Path, data: bytes) -> tuple[bool, str]:
    path.write_bytes(data)
    try:
        doc = RawDocument.parse(path)
    except SmwParseError:
        return True, "typed SmwParseError"
    except Exception as exc:  # pragma: no cover - failure path only
        return False, f"untyped exception on parse: {exc!r}"
    try:
        out = doc.to_bytes()
    except SmwParseError as exc:
        return False, f"strict parse succeeded but to_bytes() raised {exc!r}"
    except Exception as exc:  # pragma: no cover - failure path only
        return False, f"untyped exception on to_bytes(): {exc!r}"
    if out != data:
        return False, "strict parse succeeded but to_bytes() is not byte-exact"
    return True, "byte-exact"


def _tolerant_invariant_holds(path: Path, data: bytes) -> tuple[bool, str]:
    path.write_bytes(data)
    try:
        doc = RawDocument.parse(path, tolerant=True)
    except SmwParseError:
        return True, "typed SmwParseError"
    except Exception as exc:  # pragma: no cover - failure path only
        return False, f"untyped exception on tolerant parse: {exc!r}"

    if doc.lossy:
        try:
            doc.to_bytes()
        except LossyDocumentError:
            return True, "lossy: correctly refused publication"
        except SmwParseError as exc:  # pragma: no cover - failure path only
            return False, f"lossy doc raised wrong error type: {exc!r}"
        return False, "lossy tolerant document published without raising"

    try:
        out = doc.to_bytes()
    except SmwParseError as exc:
        return False, f"non-lossy tolerant parse raised on publish: {exc!r}"
    if out != data:
        return False, "non-lossy tolerant parse is not byte-exact"
    return True, "byte-exact"


def _run_pressure_case(
    tmp_path: Path,
    seed: int,
    idx: int,
    data: bytes,
    check: Callable[[Path, bytes], tuple[bool, str]],
    invariant_name: str,
) -> None:
    path = tmp_path / "case.smw"
    ok, reason = check(path, data)
    if ok:
        return

    def still_fails(candidate: bytes) -> bool:
        return not check(path, candidate)[0]

    minimized, evals = reduce_counterexample(data, still_fails)
    pytest.fail(
        "randomized pressure invariant violated\n"
        f"  seed={seed} case_index={idx} invariant={invariant_name!r}\n"
        f"  reason={reason!r}\n"
        f"  original_bytes={len(data)} original_hex={data.hex()}\n"
        f"  minimized_bytes={len(minimized)} minimized_hex={minimized.hex()}"
        f" minimized_repr={minimized!r}\n"
        f"  reducer_predicate_evals={evals} (cap={MAX_REDUCER_PREDICATE_EVALS})"
    )


def test_frozen_mixed_newline_reproducer_rejects_at_parse_not_publish(
    tmp_path: Path,
) -> None:
    data = bytes.fromhex("5b0d0a0a3d0d0a5d")
    assert data == b"[\r\n\n=\r\n]"
    path = tmp_path / "reproducer.smw"
    path.write_bytes(data)

    with pytest.raises(parse_smw.SmwFramingError):
        RawDocument.parse(path)

    doc = RawDocument.parse(path, tolerant=True)
    assert doc.lossy is True
    with pytest.raises(LossyDocumentError):
        doc.to_bytes()
    with pytest.raises(LossyDocumentError):
        doc.write(tmp_path / "reproducer-out.smw")


@pytest.mark.parametrize(
    "hexcase",
    [
        "5b0d0a0a3d0d0a5d",
        "5b0d0a413d310d0a0a5d0d0a",
        "5b0d0a0a413d310d0a5d0d0a",
    ],
)
def test_generalized_mixed_newline_family_rejects_at_parse(
    tmp_path: Path, hexcase: str
) -> None:
    data = bytes.fromhex(hexcase)
    path = tmp_path / "mixed.smw"
    path.write_bytes(data)
    with pytest.raises(parse_smw.SmwFramingError):
        RawDocument.parse(path)


def test_frozen_close_bracket_prefixed_field_line_reproducer(tmp_path: Path) -> None:
    data = b"[\n]=\n]"
    path = tmp_path / "reproducer2.smw"
    path.write_bytes(data)

    with pytest.raises(parse_smw.SmwFramingError, match="malformed field line"):
        RawDocument.parse(path)

    doc = RawDocument.parse(path, tolerant=True)
    assert doc.lossy is True
    with pytest.raises(LossyDocumentError):
        doc.to_bytes()


def test_random_strict_and_tolerant_parse_pressure(tmp_path: Path) -> None:
    for seed in PARSE_PRESSURE_SEEDS:
        rng = random.Random(seed)
        for idx in range(CASES_PER_PARSE_SEED):
            data = _random_mutated_source(rng)
            assert len(data) <= MAX_SOURCE_BYTES_CEILING
            _run_pressure_case(
                tmp_path, seed, idx, data, _strict_invariant_holds,
                "strict-success-implies-byte-exact",
            )
            _run_pressure_case(
                tmp_path, seed, idx, data, _tolerant_invariant_holds,
                "tolerant-clean-or-refuses-publication",
            )


def test_random_valid_document_pressure_always_byte_exact(tmp_path: Path) -> None:
    for seed in PARSE_PRESSURE_SEEDS:
        rng = random.Random(seed)
        for idx in range(50):
            data, _ = _random_valid_source(rng)
            assert len(data) <= MAX_SOURCE_BYTES_CEILING
            _run_pressure_case(
                tmp_path, seed, idx, data, _strict_invariant_holds,
                "valid-source-strict-byte-exact",
            )


def _build_random_tree(
    rng: random.Random, num_signals: int, num_symbols: int
) -> tuple[list[RawBlock], list[int], list[int], dict[int, int | None]]:
    blocks: list[RawBlock] = []
    sg_handles = list(range(1, num_signals + 1))
    for h in sg_handles:
        blocks.append(RawBlock([("ObjTp", "Sg"), ("H", str(h)), ("Nm", f"Sig{h}")]))

    sm_handles = list(range(1, num_symbols + 1))
    parent_of: dict[int, int | None] = {}
    for h in sm_handles:
        candidates = [x for x in sm_handles if x < h]
        parent = rng.choice(candidates) if candidates and rng.random() < 0.7 else None
        parent_of[h] = parent
        pairs: list[tuple[str, str]] = [
            ("ObjTp", "Sm"), ("H", str(h)), ("Nm", f"Sym{h}")
        ]
        if parent is not None:
            pairs.append(("PrH", str(parent)))
        for i in range(rng.randint(0, 3)):
            sg = rng.choice(sg_handles)
            kind = rng.choice(["I", "O"])
            pairs.append((f"{kind}{i + 1}", str(sg)))
        blocks.append(RawBlock(pairs))
    return blocks, sg_handles, sm_handles, parent_of


def _descendants(root: int, parent_of: dict[int, int | None]) -> set[int]:
    children: dict[int, list[int]] = {}
    for h, p in parent_of.items():
        if p is not None:
            children.setdefault(p, []).append(h)
    out = {root}
    stack = [root]
    while stack:
        h = stack.pop()
        for kid in children.get(h, []):
            if kid not in out:
                out.add(kid)
                stack.append(kid)
    return out


def test_random_sm_subtree_clone_pressure(tmp_path: Path) -> None:
    for seed in TREE_PRESSURE_SEEDS:
        rng = random.Random(seed)
        for idx in range(CASES_PER_TREE_SEED):
            num_signals = rng.randint(2, 8)
            num_symbols = rng.randint(2, 10)
            blocks, sg_handles, sm_handles, parent_of = _build_random_tree(
                rng, num_signals, num_symbols
            )
            doc = RawDocument(blocks=blocks, newline=b"\r\n")
            doc._ends_with_newline = True  # type: ignore[attr-defined]

            baseline = doc.to_bytes()
            reparsed = RawDocument.parse(_write_tmp(tmp_path, baseline))
            assert [b.pairs for b in reparsed.blocks] == [b.pairs for b in doc.blocks]

            original_pairs_before = [list(b.pairs) for b in doc.blocks]
            root_handle = rng.choice(sm_handles)
            expected_subtree = _descendants(root_handle, parent_of)

            alloc = edit_smw.HandleAllocator(doc)

            def signal_filter(h: int, name: str, _seed=seed, _idx=idx) -> bool:
                return (h + _seed + _idx) % 2 == 0

            new_root, remap, new_blocks = edit_smw.clone_sm_subtree(
                doc, alloc, root_handle,
                signal_filter=signal_filter,
                name_rewriter=lambda n: n + "_clone",
            )

            reason = f"seed={seed} case={idx} root={root_handle}"

            assert [list(b.pairs) for b in doc.blocks] == original_pairs_before, reason

            all_new_sm = set(remap.sm_map.values())
            all_new_sg = set(remap.sg_map.values())
            assert all_new_sm.isdisjoint(sm_handles), reason
            assert all_new_sg.isdisjoint(sg_handles), reason
            assert len(all_new_sm) == len(remap.sm_map), reason
            assert len(all_new_sg) == len(remap.sg_map), reason

            assert set(remap.sm_map.keys()) == expected_subtree, reason
            assert new_root == remap.sm_map[root_handle], reason

            new_sm_by_handle = {
                int(b.get("H")): b for b in new_blocks if b.obj_type == "Sm"
            }
            for old_h in expected_subtree:
                clone = new_sm_by_handle[remap.sm_map[old_h]]
                original = next(
                    b for b in doc.blocks
                    if b.obj_type == "Sm" and b.get_int("H") == old_h
                )
                for k, v in original.pairs:
                    if not parse_smw.PIN_RE.fullmatch(k):
                        continue
                    orig_sg = int(v)
                    expected = remap.sg_map.get(orig_sg, orig_sg)
                    assert clone.get(k) == str(expected), (reason, k, v)

            full_doc = RawDocument(
                blocks=list(doc.blocks) + list(new_blocks), newline=doc.newline
            )
            full_doc._ends_with_newline = True  # type: ignore[attr-defined]
            edit_smw.canonicalize_block_order(full_doc)
            data = full_doc.to_bytes()
            path = _write_tmp(tmp_path, data)
            reparsed_full = RawDocument.parse(path)
            assert [b.pairs for b in reparsed_full.blocks] == [
                b.pairs for b in full_doc.blocks
            ], reason

            once = [list(b.pairs) for b in full_doc.blocks]
            edit_smw.canonicalize_block_order(full_doc)
            twice = [list(b.pairs) for b in full_doc.blocks]
            assert once == twice, reason


def _write_tmp(tmp_path: Path, data: bytes) -> Path:
    fd, name = tempfile.mkstemp(dir=tmp_path, suffix=".smw")
    import os

    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return Path(name)


def test_reducer_is_bounded_and_minimizes_a_synthetic_predicate() -> None:
    data = bytes(range(256)) * 4
    assert len(data) <= MAX_SOURCE_BYTES_CEILING

    def predicate(candidate: bytes) -> bool:
        return b"\x41" in candidate and len(candidate) >= 2

    minimized, evals = reduce_counterexample(data, predicate)
    assert predicate(minimized)
    assert evals <= MAX_REDUCER_PREDICATE_EVALS
    assert len(minimized) <= len(data)
    assert len(minimized) <= 8, minimized
