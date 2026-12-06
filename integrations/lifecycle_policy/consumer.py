"""Optional AIREP v0.2 consumer policy over one decision and instruction."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from tools.airep_v02.basis import verifier
from tools.airep_v02.json_input import check_core_number_bounds, loads
from tools.airep_v02.reconcile import reconcile

PROFILE = "airep.lifecycle-consumer-policy/v0.1"
LIMIT = 16 * 1024 * 1024
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
AUTHENTICATED = {"AIREP-Authenticated", "AIREP-Witnessed"}
POLICY_FIELDS = {"profile", "decision", "instruction_id", "instruction_digest", "issuer_binding",
                 "executor_binding", "bindings_digest", "revocation_digest"}


def digest(raw):
    return "sha256:" + sha256(raw).hexdigest()


def policy_from(raw):
    policy = loads(raw)
    if not isinstance(policy, dict) or set(policy) != POLICY_FIELDS or policy["profile"] != PROFILE:
        raise ValueError("expected the closed lifecycle consumer policy v0.1")
    target = policy["decision"]
    if not isinstance(target, dict) or set(target) != {"chain_id", "record_id", "current"}:
        raise ValueError("decision must name chain_id, record_id and current")
    names = (target["chain_id"], target["record_id"], policy["instruction_id"],
             policy["issuer_binding"], policy["executor_binding"])
    if any(not isinstance(name, str) or not name.strip() for name in names):
        raise ValueError("policy identifiers must be nonempty strings")
    digests = (target["current"], policy["instruction_digest"],
               policy["bindings_digest"], policy["revocation_digest"])
    if any(not isinstance(value, str) or not DIGEST.fullmatch(value) for value in digests):
        raise ValueError("policy digests must be sha256: followed by 64 lowercase hex characters")
    return policy


def select_record(label, candidates, record_results, ops, expected_binding=None):
    """Resolve exactly one admitted and authenticated record to its operator key."""
    if not candidates:
        return ("MISSING", f"no-{label}-record"), None
    if len(candidates) != 1:
        return ("INDETERMINATE", f"multiple-{label}-records"), None
    record = candidates[0]
    native = record_results[record["record_id"]]
    if native["authenticated_failures"]:
        return ("FAILURE", f"{label}-authentication-failed"), None
    if native["class"] not in AUTHENTICATED:
        return ("NOT_EVALUATED", f"{label}-authentication-withheld"), None
    binding_id, entry, reason = ops.lookup_binding("producer", record["subject"]["producer"])
    if reason is not None:
        raise ValueError("authenticated result disagrees with the operator binding snapshot")
    if expected_binding is not None and binding_id != expected_binding:
        return ("FAILURE", f"{label}-binding-outside-policy"), None
    return ("SATISFIED", f"{label}-authenticated"), (record, bytes.fromhex(entry["public_key_hex"]))


def evaluate(records_raw, policy_raw, bindings_raw, revocation_raw, action=None):
    """Evaluate captured bytes under an operator-owned policy and pinned snapshots.

    The native result is computed in-process from these inputs. This function
    does not accept a producer's precomputed verdict, key claim or file path.
    """
    if any(not isinstance(raw, bytes) or len(raw) > LIMIT
           for raw in (records_raw, policy_raw, bindings_raw, revocation_raw)):
        raise ValueError("JSON inputs must be bytes bounded to 16 MiB")
    policy = policy_from(policy_raw)
    if action is not None and (not isinstance(action, bytes) or len(action) > LIMIT):
        raise ValueError("action must be exact bytes bounded to 16 MiB")
    check_core_number_bounds(records_raw)
    artifacts = loads(records_raw)
    if not isinstance(artifacts, list):
        raise ValueError("records must be an AIREP v0.2 array")
    ops = verifier.OperatorInputs()
    ops.bindings_digest = digest(bindings_raw)
    ops.revocation_digest = digest(revocation_raw)
    if (ops.bindings_digest != policy["bindings_digest"] or ops.revocation_digest != policy["revocation_digest"]):
        raise ValueError("operator snapshots do not match the policy pins")
    ops.bindings_doc = loads(bindings_raw)
    ops.revocation_doc = loads(revocation_raw)
    native = reconcile(artifacts, ops=ops)
    checks = {}

    def add(name, state, reason, **evidence):
        checks[name] = {"state": state, "reason": reason, **evidence}

    # Ambiguous global identity and inadmissible evidence can conceal a competing
    # assertion. Preserve native findings and withhold all dependent decisions.
    invalid = any(r["admission"] == "FAILURE" for r in native["records"])
    duplicate = any(c["check"] == "record_identity" and c["state"] == "INDETERMINATE"
                    for c in native["checks"])
    if invalid or native["summary"]["status"] == "FAILURE":
        add("native_consistency", "FAILURE", "native-reconciliation-failure")
    elif duplicate:
        add("native_consistency", "INDETERMINATE", "duplicate-record-identity")
    else:
        add("native_consistency", "SATISFIED", "no-native-failure-or-ambiguous-identity")

    pending = ("NOT_EVALUATED", "prerequisite-unavailable")
    for name in ("decision_scope", "decision_directive", "authority_presence", "execution_evidence", "instruction_binding",
                 "authority_separation", "action_content_binding"):
        add(name, *pending)
    target = policy["decision"]
    observed_action = None if action is None else digest(action)
    if not invalid and not duplicate:
        by_id = {a["record_id"]: a for a in artifacts}
        results = {r["artifact_ref"]["record_id"]: r["class_result"] for r in native["records"]}
        decision = by_id.get(target["record_id"])
        if decision is None:
            add("decision_scope", "MISSING", "no-target-decision")
        elif (decision["artifact_type"] != "decision" or decision["chain_id"] != target["chain_id"]
              or decision["integrity"]["current"] != target["current"]):
            add("decision_scope", "FAILURE", "target-decision-outside-policy")
        else:
            scope, selected = select_record("decision", [decision], results, ops)
            add("decision_scope", *scope)
            if selected is not None:
                verb = decision["directive"]["verb"]
                add("decision_directive", "SATISFIED" if verb == "release" else "FAILURE",
                    "release-directive" if verb == "release" else "directive-outside-release-profile",
                    observed_verb=verb)
                group = [a for a in artifacts if a.get("instruction_id") == policy["instruction_id"]
                         and a["artifact_type"] in ("control", "execution")
                         and a["decision_ref"]["record_id"] == target["record_id"]
                         and a["decision_ref"].get("chain_id", target["chain_id"]) == target["chain_id"]]
                issuers = [a for a in group if a["artifact_type"] == "control"
                           and a["boundary_side"] == "issuer" and a["control_event"] == "dispatched"]
                executions = [a for a in group if a["artifact_type"] == "execution"]
                presence, issuer = select_record("issuer", issuers, results, ops, policy["issuer_binding"])
                execution_state, execution = select_record("execution", executions, results, ops,
                                                            policy["executor_binding"])
                if execution is not None and execution[0]["execution_event"] != "executed":
                    execution_state, execution = ("FAILURE", "execution-did-not-report-executed"), None
                add("authority_presence", *presence)
                add("execution_evidence", *execution_state)
                if issuer is not None and execution is not None:
                    control, issuer_key = issuer
                    execution_record, execution_key = execution
                    instruction_matches = all(a["instruction_digest"] == policy["instruction_digest"]
                                              for a in (control, execution_record))
                    add("instruction_binding", "SATISFIED" if instruction_matches else "FAILURE",
                        "instruction-digest-matches-policy" if instruction_matches else "instruction-digest-mismatch")
                    same_key = issuer_key == execution_key
                    add("authority_separation", "FAILURE" if same_key else "SATISFIED",
                        "same-signing-key" if same_key else "distinct-signing-keys",
                        issuer_record=control["record_id"], execution_record=execution_record["record_id"],
                        issuer_key_digest=digest(issuer_key), executor_key_digest=digest(execution_key))
                    if not instruction_matches:
                        add("action_content_binding", *pending)
                    elif observed_action is None:
                        add("action_content_binding", "MISSING", "no-consumer-action-bytes")
                    elif observed_action != control["authorized_action_digest"] or (
                            observed_action != execution_record["executed_action_digest"]):
                        add("action_content_binding", "FAILURE", "action-bytes-digest-mismatch")
                    else:
                        add("action_content_binding", "SATISFIED", "raw-action-digest-matches-both-records")

    states = {v["state"] for v in checks.values()}
    status = "REJECTED" if "FAILURE" in states else "ACCEPTED" if states == {"SATISFIED"} else "NOT_ESTABLISHED"
    return {"profile": PROFILE, "status": status, "scope": {"decision": target,
            "instruction_id": policy["instruction_id"], "instruction_digest": policy["instruction_digest"],
            "issuer_binding": policy["issuer_binding"], "executor_binding": policy["executor_binding"]},
            "inputs": {"records_digest": digest(records_raw), "policy_digest": digest(policy_raw),
                       "bindings_digest": ops.bindings_digest, "revocation_digest": ops.revocation_digest,
                       "action_digest": observed_action, "action_bytes": None if action is None else len(action)},
            "checks": checks, "airep_reconciliation": native}


def read_file(path, *, missing_ok=False):
    """Read one bounded regular local file selected by the operator."""
    try:
        with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                raise ValueError(f"expected a regular file: {path}")
            raw = file.read(LIMIT + 1)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    if len(raw) > LIMIT:
        raise ValueError(f"input exceeds 16 MiB: {path}")
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("records", "policy", "bindings", "revocation"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--action", type=Path, help="operator-selected file with exact raw action bytes")
    args = parser.parse_args()
    try:
        result = evaluate(*(read_file(path) for path in (args.records, args.policy, args.bindings, args.revocation)),
                          action=read_file(args.action, missing_ok=True) if args.action is not None else None)
    except (OSError, ValueError, verifier.RunInvalid) as exc:
        parser.exit(2, f"input error: {exc}\n")
    print(json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True))
    return 0 if result["status"] == "ACCEPTED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
