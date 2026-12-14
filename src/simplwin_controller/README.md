# Capability controller

`simplwin capability` lists what SimplWinCLI can do, shows how each capability runs, and runs one directly. Each
capability has a typed payload and result. Anything that touches a processor is refused unless a target policy allows it.

```bash
simplwin capability capabilities
simplwin capability route project.doctor
simplwin capability parse path/to/program.smw --summary-only
echo '{"store": "/path/to/store"}' > verify.json
simplwin capability run assets.registry.verify --payload verify.json
```

`capabilities` lists what is available. `route` shows how one capability is handled and its risk class. `run` executes it
with a JSON payload; a refused payload names the missing field.

## Editing from an intent

`program.edit.intent` turns an ordered list of operations into an edit plan, then hands the plan to the structured
editor. Its `action` field picks what happens:

| Action | Effect |
|---|---|
| `plan` (default) | Previews the change. Writes nothing and takes no output path. |
| `apply` | Writes the edited program to a new `output` file. Needs `authorize_write=true`. |
| `bundle` | Publishes the edited, locked project to a new `output`. Needs `authorize_write=true`. |

The intent schema is `simplwin.program-edit-intent/v2`, with 1 to 32 steps. A step is one of:

- `insert-stock-symbol`, `rebind-stock-pin` or `remove-stock-symbol`
- `insert-stock-symbol-policy`: insert a stock symbol under an explicit binding policy
- `insert-module`: insert a locked fixed-shape UMC, an official macro or an official SIMPL+ module
- `rebind-pin`
- `edit-device-parameter`

A symbol created by `insert-module` or `insert-stock-symbol-policy` cannot be referenced by a later step. The intent is
never an authorization: the result reports success only after the write matches the authorized request.

## Deploying

`program.deploy` takes an `action`:

- `run` (default) deploys the locked build result and `.lpz` that the caller names.
- `build-and-deploy` names no artifact. It compiles one locked SMW into a `build_output` directory that must not exist,
  checks that the published bytes are the bytes it just built, then deploys exactly those files. `lpz_path`,
  `package_path`, `build_result` and `attestation` are refused on this action.

Both actions use the same rollback-safe transaction: target policy, host key, actor, slot, lock membership, artifact
identity and pre-state are checked first, and success is reported only from the transaction's verified `committed`
state. A refused build reports `build_failed`; a refused request reports `deploy_refused`. Neither contacts the target.

For processor access, use the `simplwin deploy` and `simplwin scenario` commands.
