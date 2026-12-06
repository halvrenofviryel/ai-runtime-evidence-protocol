"""Generate and replay the paired synthetic study from public source pins."""
import argparse
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent
VECTORS_REV = "87eae0bddf217e242c1d85c25c6271c5725f819f"
AIREP_REV = "3d62af2a3c217939a3556b741550c2563430322f"
VECTORS_MANIFEST = "9dc8d5820ebd55db036046056bb575f7421ced7f875261f413e2d4544da00c46"
PROFILE = "airep.lifecycle-consumer-policy/v0.1"
BASE = {"issuer": "governor", "receipt": True, "execution": "pause-1", "unequal": False, "published": None}
SCENARIOS = {
    "C01": BASE,
    "C02": {**BASE, "unequal": True},
    "C03": {**BASE, "execution": None},
    "C04": {**BASE, "issuer": "absent"},
    "C05": {**BASE, "issuer": "executor", "receipt": False},
    "C06": {**BASE, "issuer": "alias", "receipt": False},
    "C07": {**BASE, "execution": "pause-2"},
    "C08": {**BASE, "published": "mismatched"},
    "issuer-only-control": {**BASE, "receipt": False},
    "C08-control": {**BASE, "published": "matched"},
    "D01-block": {**BASE, "directive": "block"},
}
VECTORS = {
    "C01": "shape-complete", "C02": "shape-authorized-differs-from-executed",
    "C03": "shape-no-execution", "C04": "scope-v9-receiver-only-control",
    "C05": "scope-v10-issuer-control-signed-by-executor", "C06": "scope-v11-executor-key-under-second-name",
    "C07": "scope-v1-cross-instruction", "C08": "shape-complete", "C08-control": "shape-complete",
    "issuer-only-control": "shape-issuer-only-authorization",
}
CHECKS = {"issuer_dispatch", "receiver_receipt", "execution_evidence", "toctou",
          "execution_instruction_binding", "record_authentication", "artifact_admission", "effect_evidence"}
EXPECTED = {
    "C01": ("ACCEPTED", "action_content_binding", "SATISFIED", "supported"),
    "C02": ("REJECTED", "action_content_binding", "FAILURE", "contradicted"),
    "C03": ("NOT_ESTABLISHED", "execution_evidence", "MISSING", "not_established"),
    "C04": ("NOT_ESTABLISHED", "authority_presence", "MISSING", "not_established"),
    "C05": ("REJECTED", "authority_separation", "FAILURE", "contradicted"),
    "C06": ("REJECTED", "authority_separation", "FAILURE", "contradicted"),
    "C07": ("NOT_ESTABLISHED", "execution_evidence", "MISSING", "not_established"),
    "C08": ("REJECTED", "action_content_binding", "FAILURE", "contradicted"),
    "C08-control": ("ACCEPTED", "action_content_binding", "SATISFIED", "supported"),
    "issuer-only-control": ("ACCEPTED", "authority_separation", "SATISFIED", "supported"),
    "D01-block": ("REJECTED", "decision_directive", "FAILURE", None),
}


def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def run_command(args, cwd, log, label, public_command, *, env=None, exits=(0,)):
    run = subprocess.run(args, cwd=cwd, env=env, capture_output=True)
    log.with_suffix(".stdout").write_bytes(run.stdout)
    log.with_suffix(".stderr").write_bytes(run.stderr)
    write(log.with_suffix(".command.json"), {"cwd": label, "command": public_command, "exit": run.returncode})
    if run.returncode not in exits:
        raise RuntimeError(f"{log.name}: {run.returncode}; see its stdout/stderr")
    return run


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args])


def verify_native_tree(root):
    """Verify loaded native files against the public pin before importing them."""
    native = ("tools/airep_v02", "spec/airep/v0.2", "spec/airep/v0.1/conformance/jcs.py")
    entries = git(root, "ls-tree", "-rz", AIREP_REV, "--", *native).decode().split("\0")[:-1]
    if not entries or git(root, "diff", "--name-only", AIREP_REV, "--", *native):
        raise ValueError("native AIREP tree differs from the pinned revision")
    # Record the checked file bytes, and reject untracked sources and symbolic links.
    if git(root, "ls-files", "--others", "--exclude-standard", "--", *native):
        raise ValueError("unexpected untracked native AIREP files")
    pinned = git(root, "ls-tree", AIREP_REV, "--", *native)
    live = git(root, "ls-tree", "HEAD", "--", *native)
    if pinned != live:
        raise ValueError("native AIREP tracked tree is not the pinned tree")
    hashes = {}
    for entry in entries:
        header, name = entry.split("\t", 1)
        mode, kind, object_id = header.split()
        path = root / name
        if kind != "blob" or mode not in ("100644", "100755") or path.resolve() != path:
            raise ValueError(f"unexpected native file type: {name}")
        data = path.read_bytes()
        if sha1(f"blob {len(data)}\0".encode() + data).hexdigest() != object_id:
            raise ValueError(f"native file differs from pinned Git blob: {name}")
        hashes[name] = sha256(data).hexdigest()
    return hashes


def probity_case(case, folder, corpus, manifest):
    folder.mkdir()
    vector_id = VECTORS[case]
    vector = manifest[vector_id]
    raw = (corpus / vector["path"] / "record.json").read_bytes()
    digest = sha256(raw).hexdigest()
    if digest != vector["files"]["record.json"]:
        raise ValueError(f"published vector digest mismatch for {vector_id}")
    (folder / "source-vector.json").write_bytes(raw)
    fixture = json.loads(raw)
    (folder / "records.json").write_bytes(fixture["records_text"].encode())
    write(folder / "bindings.json", fixture["bindings"])
    write(folder / "revocation.json", fixture["revocation"])
    roles = ("records", "bindings", "revocation")
    assessment = {"claim_type": "lifecycle_binding/v1", **{role: role for role in roles}}
    artifacts = {role: f"{role}.json" for role in roles}
    if SCENARIOS[case]["published"]:
        data = b"action X" if case == "C08-control" else b"action Y"
        (folder / "action-bytes.txt").write_bytes(data)
        artifacts["action"] = "action-bytes.txt"
        assessment["actions"] = {"e-1": "action"}
        assessment["pointer_conventions"] = {"executed_action_digest": "raw"}
    files = {}
    for role, path in artifacts.items():
        data = (folder / path).read_bytes()
        files[role] = {"path": path, "sha256": sha256(data).hexdigest(), "length": len(data)}
    write(folder / "case.json", {"schema_version": "probity-case/v1", "case_id": case, "artifacts": files})
    write(folder / "policy.json", {"schema_version": "probity-policy/v1", "assessments": {case: assessment}})
    return {"id": vector_id, "sha256": digest, "manifest_expected": vector["expected"], "artifacts": files}


def summarize(air):
    if any(r["admission"] != "SATISFIED" or r["class_result"]["class"] != "AIREP-Authenticated"
           for r in air["records"]):
        raise ValueError("AIREP fixture did not authenticate under the declared demo policy")
    group_checks = []
    for c in air["checks"]:
        if c["check"] in CHECKS:
            group_checks.append({"check": c["check"], "state": c["state"], "subject": c["subject"]})
    return {"summary": air["summary"], "checks": group_checks}


def profile_case(case, folder):
    """Derive demo operator inputs from the synthetic scenario, never from supplied real records."""
    scenario = SCENARIOS[case]
    decision = next(r for r in json.loads((folder / "records.json").read_bytes()) if r["artifact_type"] == "decision")
    issuer = {"executor": "study.executor", "alias": "study.governor-alias"}.get(scenario["issuer"], "study.governor")
    def digest(data):
        return "sha256:" + sha256(data).hexdigest()

    write(folder / "profile-policy.json", {"profile": PROFILE,
        "decision": {"chain_id": decision["chain_id"], "record_id": decision["record_id"],
                     "current": decision["integrity"]["current"]},
        "instruction_id": "pause-1", "instruction_digest": digest(b"pause-1:action X"),
        "issuer_binding": issuer, "executor_binding": "study.executor",
        "bindings_digest": digest((folder / "bindings.json").read_bytes()),
        "revocation_digest": digest((folder / "revocation.json").read_bytes())})
    action = (folder / "action-bytes.txt").read_bytes() if scenario["published"] else b"action X"
    (folder / "profile-action.bin").write_bytes(action)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("airep", "airep_python", "vectors", "probity_python", "out"):
        # Keep venv interpreter symlinks intact so Python loads pyvenv.cfg.
        parser.add_argument(name, type=lambda p: Path(p).absolute())
    args = parser.parse_args()
    native = verify_native_tree(args.airep)
    ref = git(args.vectors, "rev-parse", "HEAD").decode().strip()
    if ref != VECTORS_REV:
        raise ValueError("expected the pinned vectors checkout")
    reader_version = subprocess.check_output([str(args.probity_python), "-I", "-c",
        "from importlib.metadata import version; print(version('agent-evidence-verify'))"], text=True).strip()
    if reader_version != "0.10.0":
        raise ValueError(f"expected agent-evidence-verify 0.10.0, got {reader_version}")
    args.out.mkdir(parents=True, exist_ok=False)
    write(args.out / "SCENARIOS.json", SCENARIOS)
    run_command([str(args.airep_python), "-B", str(ROOT / "study_fixtures.py"), str(args.airep), str(args.out)],
                args.airep, args.out / "producer", "pinned AIREP tree",
                ["AIREP_PYTHON", "-B", "study_fixtures.py", "AIREP_TREE", "OUTPUT"])
    corpus = args.vectors / "corpora/vectors-lifecycle-binding"
    raw = (corpus / "MANIFEST.json").read_bytes()
    if sha256(raw).hexdigest() != VECTORS_MANIFEST:
        raise ValueError("vectors manifest does not match the inspected public revision")
    manifest = {c["id"]: c for c in json.loads(raw)["vectors"]}
    rows = {}
    for case in SCENARIOS:
        a, p = (args.out / case / name for name in ("airep", "probity"))
        a_args = ["-B", "-m", "tools.airep_v02", "reconcile", "--input", "records.json",
                  "--bindings", "bindings.json", "--revocation", "revocation.json"]
        airep_env = {**os.environ, "PYTHONPATH": str(args.airep)}
        native_run = run_command([str(args.airep_python), *a_args], a, a / "reader", f"{case}/airep",
                                 ["PYTHONPATH=AIREP_TREE", "AIREP_PYTHON", *a_args], env=airep_env)
        air = json.loads(native_run.stdout)
        profile_case(case, a)
        c_args = ["-B", "-m", "integrations.lifecycle_policy.consumer", "--records", "records.json",
                  "--bindings", "bindings.json", "--revocation", "revocation.json",
                  "--policy", "profile-policy.json", "--action", "profile-action.bin"]
        consumer_run = run_command([str(args.airep_python), *c_args], a, a / "profile", f"{case}/airep",
                                   ["PYTHONPATH=AIREP_TREE", "AIREP_PYTHON", *c_args], env=airep_env, exits=(0, 1))
        consumer = json.loads(consumer_run.stdout)
        status, focus, state, expected_probity = EXPECTED[case]
        native_retained = consumer["airep_reconciliation"] == air
        matched = (not native_run.stderr and not consumer_run.stderr and native_retained
                   and consumer_run.returncode == (0 if status == "ACCEPTED" else 1)
                   and consumer["status"] == status and consumer["checks"][focus]["state"] == state)
        prob, inputs = None, None
        if case in VECTORS:
            inputs = probity_case(case, p, corpus, manifest)
            p_args = ["-I", "-m", "agent_evidence_verify", "case.json", "--policy", "policy.json", "--json"]
            prob_run = run_command([str(args.probity_python), *p_args], p, p / "reader", f"{case}/probity",
                                   ["PROBITY_PYTHON", *p_args])
            prob = json.loads(prob_run.stdout)
            if prob["scope"]["records"]["sha256"] != inputs["artifacts"]["records"]["sha256"]:
                raise ValueError("Probity reader packet did not bind the selected native bytes")
            matched = matched and not prob_run.stderr and prob["decision"] == expected_probity
        rows[case] = {"matched": matched, "airep": summarize(air), "native_retained": native_retained,
                      "consumer": {"status": consumer["status"], "focus_check": focus,
                                   "observed": consumer["checks"][focus]},
                      "probity": {k: prob[k] for k in ("decision", "reason", "checks")} if prob is not None else None,
                      "probity_input": inputs}
        print(f"{case}: {consumer['status']} / {prob['decision'] if prob else 'not scoped'} / matched={matched}")
    write(args.out / "RESULT.json", {"airep_revision": AIREP_REV, "vectors_revision": ref,
           "corpus_manifest_sha256": sha256(raw).hexdigest(), "agent_evidence_verify": reader_version,
           "native_files_sha256": native,
           "profile_sources_sha256": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(ROOT.glob("*.py"))},
           "rows": rows})
    return int(not all(row["matched"] for row in rows.values()))


if __name__ == "__main__":
    raise SystemExit(main())
