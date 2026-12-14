"""A loop whose body can fall off its end re-stamps its own line before repeating."""

from __future__ import annotations

from simpl_compiler.splus_translate import translate_source

HEADER = '#SYMBOL_NAME "Probe"\nDIGITAL_INPUT go;\nINTEGER n;\n'


def _body(statement: str) -> list[str]:
    source = f"{HEADER}Function Main()\n{{\n    INTEGER i;\n{statement}\n}}\n"
    return [line.strip() for line in translate_source(source, stem="Probe").csharp.splitlines()]


def test_a_while_loop_ends_with_its_own_line_stamp() -> None:
    lines = _body("    WHILE (n < 3)\n    {\n        n = n + 1;\n    }")
    loop = next(i for i, line in enumerate(lines) if line.startswith("while ("))
    stamp = lines[loop - 1]
    assert stamp.startswith("__context__.SourceCodeLine")
    end = next(i for i in range(loop + 2, len(lines)) if lines[i].startswith("}"))
    assert lines[end - 1] == stamp


def test_a_loop_body_that_ends_in_return_is_not_restamped() -> None:
    lines = _body("    WHILE (n < 3)\n    {\n        n = n + 1;\n        RETURN;\n    }")
    loop = next(i for i, line in enumerate(lines) if line.startswith("while ("))
    end = next(i for i in range(loop + 2, len(lines)) if lines[i].startswith("}"))
    assert lines[end - 1] != lines[loop - 1]


def test_a_for_loop_ends_with_its_own_line_stamp() -> None:
    lines = _body("    FOR (i = 1 TO 3)\n    {\n        n = i;\n    }")
    loop = next(i for i, line in enumerate(lines) if line.startswith("for ("))
    stamp = next(line for line in reversed(lines[:loop]) if line.startswith("__context__.SourceCodeLine"))
    end = next(i for i in range(loop + 2, len(lines)) if lines[i].startswith("}"))
    assert lines[end - 1] == stamp
