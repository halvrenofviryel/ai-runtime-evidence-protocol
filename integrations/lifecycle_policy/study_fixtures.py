"""Emit AIREP records from the experiment scenarios using the pinned AIREP producer."""
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
from tools.airep_v02 import Chain, digest_bytes, reference
from tools.airep_v02.json_input import dumps


def emit(folder, scenario):
    identities = ("study.governor", "study.executor", "study.governor-alias")
    # Deliberately public, deterministic synthetic keys. The alias has its own
    # identity and policy binding but shares the executor's key in this study.
    keys = dict(zip(identities, [Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
                                for seed in (29, 73, 73)]))
    governor, executor, alias = identities
    operators = identities if scenario["issuer"] == "alias" else identities[:2]
    bindings = {identity: {"subject_identity": identity, "role": "producer", "suite": "ed25519",
                           "public_key_hex": keys[identity].public_key().public_bytes_raw().hex(),
                           "trusted": True} for identity in operators}
    def write(path, value):
        (folder / path).write_text(dumps(value), encoding="utf-8")

    write("bindings.json", {"bindings": bindings, "producer_bindings": {key: key for key in bindings},
                            "witness_bindings": {}})
    write("revocation.json", {"snapshot_id": "study.active", "bindings": {key: {"state": "active"}
                                                                        for key in bindings}})
    action, alternative = b"action X", b"action Y"
    if scenario["published"]:
        (folder / "action-bytes.txt").write_bytes(action if scenario["published"] == "matched" else alternative)
    decision_chain = Chain(keys[governor], governor, chain_id="study.decision-chain")
    receiver_chain = Chain(keys[executor], executor, chain_id="study.execution-chain")
    timestamp = "2026-12-06T00:00:00Z"
    verb = scenario.get("directive", "release")
    decision = decision_chain.emit_decision({
        "input": {"input_ref": "action-bytes.txt", "input_digest": digest_bytes(action)},
        "claim": {"assertion": "Fixture policy permits action X" if verb == "release" else "Fixture policy blocks action X",
                  "basis": ["study.synthetic-policy"]},
        "directive": {"verb": verb, "policy_basis": ["study.synthetic-policy"]},
        "output": {"result_ref": "decision-result.txt", "result_digest": digest_bytes(verb.encode())},
        "evidence": [],
    }, record_id="d-1", timestamp=timestamp)
    records = [decision]

    def common(instruction):
        return {"decision_ref": reference(decision), "instruction_id": instruction,
                "instruction_digest": digest_bytes(instruction.encode() + b":action X")}

    def control(chain, side, event, rid, issuer_id):
        return chain.emit_control({**common("pause-1"), "authorized_action_digest": digest_bytes(action),
                                   "boundary_side": side, "control_event": event,
                                   "authority": {"issuer_id": issuer_id,
                                                 "writable_by_controlled_system": False}},
                                  record_id=rid, timestamp=timestamp)

    issuer = {"governor": governor, "executor": executor, "alias": alias, "absent": None}[scenario["issuer"]]
    if issuer is not None:
        issuer_chain = Chain(keys[issuer], issuer, chain_id="study.issuer-chain")
        records.append(control(issuer_chain, "issuer", "dispatched", "c-issuer", issuer))
    if scenario["receipt"]:
        records.append(control(receiver_chain, "receiver", "received", "c-receiver", issuer or governor))
    if scenario["execution"]:
        records.append(receiver_chain.emit_execution({**common(scenario["execution"]),
                        "executed_action_digest": digest_bytes(alternative if scenario["unequal"] else action),
                        "execution_event": "executed"}, record_id="e-1", timestamp=timestamp))
    write("records.json", records)


if __name__ == "__main__":
    run = Path(sys.argv[2]).resolve()
    for case, spec in json.loads((run / "SCENARIOS.json").read_bytes()).items():
        target = run / case / "airep"
        target.mkdir(parents=True)
        emit(target, spec)
