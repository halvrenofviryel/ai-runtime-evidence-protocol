"""Exercise the profile through the native producer and the optional CLI."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from examples.v02.run_lifecycle import key_for, lifecycle, policy
from tools.airep_v02 import Chain, digest_bytes
from tools.airep_v02.json_input import dumps

from integrations.lifecycle_policy.consumer import PROFILE, evaluate


class ConsumerTests(unittest.TestCase):
    def setUp(self):
        self.records, _ = lifecycle()
        self.bindings, self.revocation, _ = policy()
        self.action = b"local test action\n"
        decision, control = self.records[:2]
        self.selection = {
            "profile": PROFILE,
            "decision": {"chain_id": decision["chain_id"], "record_id": decision["record_id"],
                         "current": decision["integrity"]["current"]},
            "instruction_id": control["instruction_id"], "instruction_digest": control["instruction_digest"],
            "issuer_binding": "demo.governor", "executor_binding": "demo.executor",
        }
        self.resign(1, "governor", {"authorized_action_digest": digest_bytes(self.action)}, decision)
        self.records = self.records[:4]
        self.resign(2, "executor", {"authorized_action_digest": digest_bytes(self.action)})
        self.resign(3, "executor", {"executed_action_digest": digest_bytes(self.action)}, self.records[2])

    def resign(self, index, role, changes, previous=None, *, signing_role=None):
        record = self.records[index]
        native_fields = {"airep_version", "artifact_type", "chain_id", "record_id", "sequence", "subject",
                         "scope", "integrity"}
        payload = {key: value for key, value in record.items() if key not in native_fields}
        chain = Chain(key_for(signing_role or role), "demo." + role, previous=previous, chain_id=record["chain_id"])
        self.records[index] = chain.emit(record["artifact_type"], {**payload, **changes},
                                         record_id=record["record_id"], timestamp=record["subject"]["timestamp_utc"])

    def inputs(self):
        b, r = (dumps(value).encode() for value in (self.bindings, self.revocation))
        selection = {**self.selection, "bindings_digest": digest_bytes(b), "revocation_digest": digest_bytes(r)}
        return dumps(self.records).encode(), dumps(selection).encode(), b, r

    def result(self, action):
        return evaluate(*self.inputs(), action=action)

    def assert_check(self, result, name, state, reason):
        self.assertEqual((result["checks"][name]["state"], result["checks"][name]["reason"]), (state, reason))

    def test_distinct_pinned_roles_and_matching_raw_bytes(self):
        result = self.result(self.action)
        self.assertEqual(result["status"], "ACCEPTED")
        self.assertEqual(result["airep_reconciliation"]["summary"]["status"], "INCOMPLETE")
        self.assert_check(result, "action_content_binding", "SATISFIED", "raw-action-digest-matches-both-records")
        self.assert_check(result, "decision_directive", "SATISFIED", "release-directive")

    def test_block_directive_rejects_even_with_consistent_authenticated_reports(self):
        for verb in ("block", "defer", "redact", "escalate_to_human", "kill"):
            with self.subTest(verb=verb):
                self.resign(0, "governor", {"directive": {"verb": verb, "policy_basis": ["demo.local-owner"]}})
                self.resign(1, "governor", {}, previous=self.records[0])
                self.selection["decision"]["current"] = self.records[0]["integrity"]["current"]
                result = self.result(self.action)
                native = result["airep_reconciliation"]
                self.assertEqual(native["summary"]["status"], "INCOMPLETE")
                self.assertTrue(all(item["class_result"]["class"] == "AIREP-Authenticated"
                                    for item in native["records"]))
                self.assert_check(result, "authority_separation", "SATISFIED", "distinct-signing-keys")
                self.assert_check(result, "action_content_binding", "SATISFIED", "raw-action-digest-matches-both-records")
                self.assertEqual(result["status"], "REJECTED")
                self.assert_check(result, "decision_directive", "FAILURE", "directive-outside-release-profile")
                self.assertEqual(result["checks"]["decision_directive"]["observed_verb"], verb)

    def test_file_whitespace_and_absence_are_different_outcomes(self):
        changed, absent = self.result(self.action.rstrip()), self.result(None)
        self.assertEqual((changed["status"], absent["status"]), ("REJECTED", "NOT_ESTABLISHED"))
        self.assert_check(changed, "action_content_binding", "FAILURE", "action-bytes-digest-mismatch")
        self.assert_check(absent, "action_content_binding", "MISSING", "no-consumer-action-bytes")

    def test_receiver_cannot_stand_in_for_issuer(self):
        self.records.pop(1)
        result = self.result(self.action)
        self.assertEqual(result["status"], "NOT_ESTABLISHED")
        self.assert_check(result, "authority_presence", "MISSING", "no-issuer-record")

    def test_active_authenticated_but_wrong_policy_binding(self):
        self.selection["issuer_binding"] = "demo.observer"
        result = self.result(self.action)
        self.assertEqual(result["status"], "REJECTED")
        self.assert_check(result, "authority_presence", "FAILURE", "issuer-binding-outside-policy")

    def test_same_key_in_two_operator_bindings(self):
        self.bindings["bindings"]["demo.governor"]["public_key_hex"] = key_for("executor").public_key().public_bytes_raw().hex()
        self.resign(0, "governor", {}, signing_role="executor")
        self.resign(1, "governor", {"decision_ref": {"chain_id": self.records[0]["chain_id"],
                                                     "record_id": self.records[0]["record_id"]}},
                    self.records[0], signing_role="executor")
        self.selection["decision"]["current"] = self.records[0]["integrity"]["current"]
        result = self.result(self.action)
        self.assertEqual(result["status"], "REJECTED")
        self.assert_check(result, "authority_separation", "FAILURE", "same-signing-key")
        self.assert_check(result, "action_content_binding", "SATISFIED", "raw-action-digest-matches-both-records")

    def test_revocation_and_unknown_binding_do_not_authorize(self):
        self.revocation["bindings"]["demo.governor"]["state"] = "revoked"
        revoked = self.result(self.action)
        self.assertEqual(revoked["status"], "REJECTED")
        self.assert_check(revoked, "authority_separation", "NOT_EVALUATED", "prerequisite-unavailable")
        self.revocation["bindings"]["demo.governor"]["state"] = "active"
        del self.bindings["producer_bindings"]["demo.executor"]
        unknown = self.result(self.action)
        self.assertEqual(unknown["status"], "NOT_ESTABLISHED")
        self.assert_check(unknown, "execution_evidence", "NOT_EVALUATED", "execution-authentication-withheld")

    def test_invalid_signed_record_and_duplicate_identity(self):
        original = deepcopy(self.records)
        self.records[1]["integrity"]["signature"]["value"] = "00" * 64
        invalid = self.result(self.action)
        self.assertEqual(invalid["status"], "REJECTED")
        self.assert_check(invalid, "authority_presence", "FAILURE", "issuer-authentication-failed")
        self.records = [*original, original[-1]]
        duplicate = self.result(self.action)
        self.assertEqual(duplicate["status"], "NOT_ESTABLISHED")
        self.assert_check(duplicate, "native_consistency", "INDETERMINATE", "duplicate-record-identity")

    def test_one_attempt_multiple_distinct_executions_are_indeterminate(self):
        first = self.records[-1]
        fields = {"decision_ref", "instruction_id", "instruction_digest", "executed_action_digest", "execution_event"}
        second = Chain(key_for("executor"), "demo.executor", previous=first).emit_execution(
            {key: first[key] for key in fields}, record_id="demo.execution-again", timestamp=first["subject"]["timestamp_utc"])
        self.records.append(second)
        result = self.result(self.action)
        self.assertEqual(result["status"], "NOT_ESTABLISHED")
        self.assert_check(result, "execution_evidence", "INDETERMINATE", "multiple-execution-records")

    def test_wrong_signed_instruction_and_wrong_decision_pin(self):
        self.selection["instruction_digest"] = digest_bytes(b"different instruction")
        result = self.result(self.action)
        self.assert_check(result, "instruction_binding", "FAILURE", "instruction-digest-mismatch")
        self.selection["decision"]["current"] = digest_bytes(b"different decision")
        self.assert_check(self.result(self.action), "decision_scope", "FAILURE", "target-decision-outside-policy")

    def test_snapshot_drift_and_duplicate_policy_key_raise(self):
        records, policy_bytes, bindings, revocation = self.inputs()
        with self.assertRaisesRegex(ValueError, "snapshots do not match"):
            evaluate(records, policy_bytes, bindings, revocation + b" ", self.action)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            evaluate(records, policy_bytes.replace(b"{", b'{"profile":"bogus",', 1), bindings, revocation, self.action)

    def test_cli_decision_status_and_operator_path_handling(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            command = [sys.executable, "-B", "-m", "integrations.lifecycle_policy.consumer"]
            for name, data in zip(("records", "policy", "bindings", "revocation"), self.inputs()):
                file = root / name
                file.write_bytes(data)
                command += ["--" + name, str(file)]
            action = root / "action"
            cmd = command + ["--action", str(action)]
            absent = subprocess.run(cmd, capture_output=True)
            self.assertEqual((absent.returncode, json.loads(absent.stdout)["status"]), (1, "NOT_ESTABLISHED"))
            action.write_bytes(self.action)
            accepted = subprocess.run(cmd, capture_output=True)
            self.assertEqual((accepted.returncode, json.loads(accepted.stdout)["status"]), (0, "ACCEPTED"))
            link = root / "link"
            link.symlink_to(action)
            symlink = subprocess.run(command + ["--action", str(link)], capture_output=True)
            self.assertEqual((symlink.returncode, symlink.stdout), (2, b""))


if __name__ == "__main__":
    unittest.main()
