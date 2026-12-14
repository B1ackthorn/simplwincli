# Contributing

Issues are welcome: bugs, a program the compiler refuses that you think it should accept, and unclear docs. Include the command, its output, your OS, your Python version and the output of `simplwin version`.

Don't attach customer programs, credentials or Crestron's files. Cut a failing program down to the smallest example you can share, or describe it.

Small fixes and doc corrections are welcome as pull requests. For anything larger, open an issue first so we can agree on it before you write it. This repository is published from the maintainer's working copy: an accepted pull request is applied there and appears here in the next update, with you credited.

One maintainer, best effort, no response time promised. You will get an answer, even if it is "not now".

## Checks

Use a fresh Python 3.12 or 3.13 virtual environment and the [build tools](FIRST-RUN.md#install). From the clone root, install the same locked dependencies as CI, including the MCP server tests.

```sh
python -m pip install --require-hashes -r requirements/requirements-product.lock \
    -r requirements/requirements-ci.lock -r src/mcp_server/requirements.lock
python -m pip install --no-deps --no-build-isolation -e .
python -m pytest -q
python release/export_check.py .
```

The last command checks the documentation against the code. Run it after changing docs, commands or the capability registry (`src/simplwin_controller/data/product_registry.json`). Tests that need Crestron's files skip and name the file. See [Optional test inputs](FIRST-RUN.md#optional-test-inputs) for how to supply them.

## Package layout

| Area | Packages |
|---|---|
| Programs and compiler | `smw_parser`, `simpl_compiler`, `simplwin_clz` (SIMPL#) |
| Projects and inputs | `simplwin_project`, `simplwin_assets`, `simplwin_toolchain`, `simplwin_catalog` |
| Editing and inspection | `simplwin_authoring`, `simplwin_config`, `simplwin_corpus`, `simplwin_artifact` |
| Processors | `simpl_uploader`, `simplwin_session`, `simplwin_scenario`, `simplwin_transaction` |
| Crestron Home | `simplwin_home` |
| Interfaces | `simplwin_controller` (what the `simplwin` command can do, and how each part runs), `mcp_server`, `ctpdbg`, `cip_discovery` |
| Shared | `simplwin_fsio` (file locks and atomic writes), `simplwin_lessons` (troubleshooting notes) |

`mcp_server` and `ctpdbg` run from a clone; the wheel does not include them.
