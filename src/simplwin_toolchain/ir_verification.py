from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

from .ir_inputs import IrInputError, ResolvedIrInputs, _json_pairs, _read, derive_ir_expectation, validate_owner_decision


def verify_selection(source, result, *, acceptance=None, reference=None):
    if acceptance is None and reference is None:
        return result
    evidence = {}
    if acceptance is not None:
        raw = _read(Path(acceptance), 256 * 1024)
        record = json.loads(raw, object_pairs_hook=_json_pairs)
        if (not isinstance(record, dict) or set(record) != {"source_sha256", "drivers"}
                or record["source_sha256"] != result.lock.source_sha256 or not isinstance(record["drivers"], dict)):
            raise IrInputError("owner acceptance does not identify this source and its driver digests")
        digests = {asset.sha256 for asset in result.lock.assets}
        for digest, decision in record["drivers"].items():
            if digest not in digests:
                raise IrInputError("owner acceptance requires a selected driver digest")
            validate_owner_decision(decision)
            evidence[digest] = {"tier": "V3", "basis": sha256(raw).hexdigest(), **decision}
    reference_proof = None
    if reference is not None:
        from .ir_reference import check_reference
        reference_proof = check_reference(source, result, reference)
    assets = []
    for asset in result.lock.assets:
        verification = asset.provenance["verification"]
        if verification["tier"] == "unverified" and asset.sha256 in evidence:
            verification = evidence[asset.sha256]
        if reference_proof and any(c.filename.casefold() == asset.filename.casefold() for c in result.expectation.commands):
            verification = {"tier": "V4", "basis": reference_proof["reference_sha256"]}
        assets.append(replace(asset, provenance={**asset.provenance, "verification": verification}))
    lock = replace(result.lock, assets=tuple(assets))
    expectation = derive_ir_expectation(source, lock, dict(result.assets))
    return ResolvedIrInputs(lock, result.assets, expectation, {**result.observations, "reference": reference_proof})
