# Optional AIREP lifecycle consumer policy v0.1

This experimental consumer evaluates a single, explicitly selected Decision and
instruction using existing AIREP v0.2 artifacts. Invoke it separately from
`tools.airep_v02`. It calls the existing reconciler on the same bytes and returns
that native result alongside separate consumer checks. It adds no wire fields,
signature algorithm, assurance class or generic per-artifact `profiles` registry
entry. The consumer policy is local input, outside the signed AIREP format.

The consumer supplies a trusted policy, the AIREP producer-binding store and
revocation snapshot, a set of AIREP records, and the exact raw action file bytes.
The policy has this closed shape (replace example values with operator-selected
identities and actual full SHA-256 digests):

```json
{
  "profile": "airep.lifecycle-consumer-policy/v0.1",
  "decision": {"chain_id": "example.governance-chain", "record_id": "example.decision", "current": "sha256:<decision integrity.current>"},
  "instruction_id": "example.pause-1",
  "instruction_digest": "sha256:<expected instruction digest>",
  "issuer_binding": "example.governor",
  "executor_binding": "example.executor",
  "bindings_digest": "sha256:<exact bindings.json bytes>",
  "revocation_digest": "sha256:<exact revocation.json bytes>"
}
```

The operator owns the policy and action path. Do not derive role assignments or
the target Decision from producer-supplied metadata in a deployed consumer. The
existing AIREP operator store resolves producers to accepted, active bindings;
the profile additionally requires the issuer and executor bindings named by
policy. It compares resolved Ed25519 key bytes, including keys used under aliases.
Identity, trust-domain separation, and freshness need their own evidence or
policies.

1. Verify the input and cover the exact policy-selected Decision. The authenticated
   Decision must carry `directive.verb=release` for this profile. Other directives
   cause consumer rejection even when the reported dispatch, execution, key roles
   and action bytes otherwise satisfy their separate checks. Invalid record
   admission and any native `FAILURE` in the submitted set block acceptance.
   Duplicate record identities withhold dependent decisions. The native report
   retains its full states, including `INCOMPLETE`.
2. Require exactly one authenticated issuer-side `dispatched` Control and one
   authenticated Execution for the selected Decision and instruction. Require
   the pinned issuer/executor binding and `execution_event=executed`. A receiver
   receipt does not satisfy issuer presence. Multiple candidates stay
   indeterminate. The profile accepts one reported execution per selection.
3. Require both signed instruction digests to match policy, and require the
   issuer and executor keys to differ. Separately hash the supplied action bytes
   with raw SHA-256 and compare with **both** signed action digests. This version
   supports raw bytes only. Re-encoded JSON or whitespace changes count as changed
   bytes. Paths and URLs appearing inside artifacts are never followed.
4. The consumer result is `ACCEPTED` only if every consumer check is `SATISFIED`,
   `REJECTED` if any check reports `FAILURE`, and `NOT_ESTABLISHED` otherwise.
   A missing file reports `MISSING` when the action check is reached. Role
   separation and digest failures remain visible even when other evidence is
   absent. Acceptance is scoped to the supplied set, selected pair, and snapshots.
   It confers no execution permission and makes no claim about an Effect, receiver
   receipt, whole history, key custody or live revocation.

Run from the AIREP root with the existing beta Python dependencies:

```sh
python -B -m integrations.lifecycle_policy.consumer \
  --records records.json --policy policy.json --bindings bindings.json \
  --revocation revocation.json --action action.bin
```

Exit 0 is `ACCEPTED`. Exit 1 is an evaluated but unaccepted decision. Exit 2
is an input or setup error with no verdict, including a policy snapshot digest
mismatch. Outputs identify the input bytes by length or SHA-256 and expose
check states and reasons. Read the native reconciliation status from
`airep_reconciliation.summary.status` and the optional policy verdict from the
top-level `status`. In the paired study, both C08 and its matching-file control
report native `INCOMPLETE`. The optional policy reports `REJECTED` for C08
and `ACCEPTED` for the control.

- A satisfied `checks.action_content_binding` means the supplied file's SHA-256
  matches both signed action digests. Actual execution and the action's claimed
  effect require separate evidence.
- A satisfied `checks.authority_separation` means the issuer and executor
  records were authenticated with distinct signing keys. Whether independent
  parties controlled those keys requires separate evidence.

The CLI accepts bounded regular local files up to 16 MiB each and refuses a
final-component symbolic link. Its input paths are operator selected, not a
filesystem sandbox for untrusted callers.

The Python entry point `evaluate(records_raw, policy_raw, bindings_raw,
revocation_raw, action=None)` takes bytes and recomputes native verification.
It does not ingest externally asserted verification results. Keep this route
offline and feed trusted snapshots at the point where local policy is evaluated.

Run the focused regression tests with:

```sh
python -B -m unittest integrations.lifecycle_policy.test_consumer -v
```

The [paired study](STUDY.md) generates its own synthetic AIREP records and operator
policies, obtains the ProbityAI inputs from a pinned public corpus, and runs all
three entry points. It compares the embedded native report to a direct native
reconciliation of the same bytes. The study needs no prior run directory.

```sh
python -B -m integrations.lifecycle_policy.replay_study \
  AIREP_TREE AIREP_PYTHON VECTORS_TREE PROBITY_PYTHON NEW_OUTPUT
```
