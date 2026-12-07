# Policy checks on signed lifecycle evidence

The `agent-evidence-verify` `lifecycle_binding/v1` reader checks an authenticated
issuer's report against an authenticated execution report. ProbityAI's
[`vectors-lifecycle-binding`](https://github.com/probityai/agent-evidence-vectors/tree/87eae0bddf217e242c1d85c25c6271c5725f819f/corpora/vectors-lifecycle-binding)
suite supplied signed fixtures for the role-separation cases. Its reader also
supplied the action-byte comparison that motivated this consumer check. The
matrix collaboration began with [PR #5](https://github.com/probityai/agent-evidence-matrix/pull/5).

The experiment uses ten paired synthetic cases and one AIREP-only directive
regression. AIREP emits its own signed fixtures using `Chain`. ProbityAI reads
its own published signed vectors. The runner constructs a Probity case and
policy around those bytes, and supplies action bytes in C08 and its control.
No record is converted between protocols or re-signed for another reader.

| Case | AIREP native reconciliation | AIREP optional consumer | ProbityAI reader | Decisive condition |
| --- | --- | --- | --- | --- |
| C01 Equal digest | `INCOMPLETE` | `ACCEPTED` | `supported` | Matching signed action digests in both systems. AIREP also checks the supplied file bytes. |
| C02 Unequal digests | `FAILURE` | `REJECTED` | `contradicted` | Authorized and executed digests differ |
| C03 Missing execution | `INCOMPLETE` | `NOT_ESTABLISHED` | `not_established` | No execution in selected scope |
| C04 Missing issuer | `INCOMPLETE` | `NOT_ESTABLISHED` | `not_established` | Receiver receipt alone |
| C05 Same signing key | `INCOMPLETE` | `REJECTED` | `contradicted` | Issuer and execution use the same key |
| C06 Alias, same signing key | `INCOMPLETE` | `REJECTED` | `contradicted` | Different producer names bind the same key |
| C07 Other instruction | `INCOMPLETE` | `NOT_ESTABLISHED` | `not_established` | Execution reports a different instruction |
| C08 Changed action file | `INCOMPLETE` | `REJECTED` | `contradicted` | Action bytes differ from the signed digest |
| C08-control Matching action file | `INCOMPLETE` | `ACCEPTED` | `supported` | Same signed records as C08, matching bytes |
| issuer-only-control Distinct keys | `INCOMPLETE` | `ACCEPTED` | `supported` | Same role shape as C05/C06, distinct keys |
| D01-block | `INCOMPLETE` | `REJECTED` | Outside study | Authenticated `block` plus consistent reports and action digest |

Within each protocol, C08 and its control use identical signed records. AIREP's
native result stays `INCOMPLETE` in both cases. The optional AIREP consumer and
the ProbityAI reader each reject the changed file. A digest match establishes
that the supplied bytes match the signed digests. The action's claimed effect
requires separate evidence. Likewise, the distinct-key control establishes that
different keys signed the role records. Independent control of those keys
requires separate evidence.

The ten pairs agree under the stated mapping: `ACCEPTED` to `supported`,
`REJECTED` to `contradicted`, and `NOT_ESTABLISHED` to `not_established`. The
mapping compares the optional AIREP consumer verdict with the ProbityAI reader
verdict. The two policies have different schemas and scope. D01 checks that an
authenticated directive other than `release` fails this profile, even when
action and key checks pass. The study establishes neither general equivalence
nor independent verification, live policy enforcement, execution truth or
evidence of Effect.

## Reproduce

Use a clean AIREP checkout containing this change on the public base
`3d62af2a3c217939a3556b741550c2563430322f`. Run from its root with Linux x86_64,
Git and Python 3.12. The native AIREP dependencies come from the bundled
hash-locked wheels. The ProbityAI environment uses the matrix's public lock.

```sh
work=$(mktemp -d)
python3.12 -m venv "$work/airep-venv"
lock=spec/airep/v0.2/class-verification/offline-python-deps
"$work/airep-venv/bin/python" -m pip install --no-index --require-hashes \
  --find-links "$lock/wheels" -r "$lock/requirements.lock"

git clone https://github.com/probityai/agent-evidence-matrix "$work/matrix"
git -C "$work/matrix" checkout --detach 0257d6809f928ec94c5513c350d91330c8d0e592
git clone --branch v0.39.0 https://github.com/probityai/agent-evidence-vectors "$work/vectors"
git -C "$work/vectors" checkout --detach 87eae0bddf217e242c1d85c25c6271c5725f819f
python3.12 -m venv "$work/probity-venv"
"$work/probity-venv/bin/python" -m pip install --only-binary=:all: --require-hashes \
  -r "$work/matrix/requirements.txt"

"$work/airep-venv/bin/python" -B -m unittest integrations.lifecycle_policy.test_consumer -v
for run in first second; do
  "$work/airep-venv/bin/python" -B -m integrations.lifecycle_policy.replay_study \
    . "$work/airep-venv/bin/python" "$work/vectors" "$work/probity-venv/bin/python" "$work/$run"
done
diff -qr "$work/first" "$work/second"
```

The runner verifies the native source trees and exact working file bytes against
the AIREP commit's blob IDs. It checks the external manifest's SHA-256 and each
selected vector digest. The cited matrix pin installs `agent-evidence-verify`
0.10.0. Outputs include a `RESULT.json`, raw stdout, stderr, exit codes, exact
fixture bytes and source hashes. All signing keys generated by the study are
deterministic public test keys. The fixture policy is generated for synthetic
inputs and must not be used as an authority policy for real records.
