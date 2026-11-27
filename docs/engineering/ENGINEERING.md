# AIREP engineering guide

Active source: `/mnt/data/PHIONYX/repos/ai-runtime-evidence-protocol`. This
independent checkout combines the preserved November development source and the
established public upstream history through a normal merge. The pre-merge source
remains on a local preservation branch. The earlier temporal fixture path remains
supported alongside upstream captured-runtime source policies; retained test
records distinguish old fixture replay from newly captured observations.
The established public GitHub repository remains the canonical origin. Local
changes are reviewed on a separate branch before publication; private integration
state is excluded and existing release history is preserved.

## Architecture as implemented

AIREP is a neutral evidence-record protocol with deterministic serialization,
digests, signatures, schema/profile verification and lifecycle reconciliation.
`tools/airep_v02/producer.py` exposes the four-family Chain producer;
`json_input.py` rejects inadmissible JSON; `basis.py` loads the preserved verifier
by repository-relative paths. `verify.py` and `verify_node.mjs` provide Python and
Node adapters; `profiles.py` validates explicit profile basis identities;
`reconcile.py` derives named lifecycle facts without inventing missing evidence.
The CLI in `__main__.py` exposes generation, emit, digest, verify and reconciliation.

Decision, control, execution and effect records remain distinct. Valid signature,
trusted identity, role authorization, measured result and observed effect are
separate claims. AIREP does not grant a tool permission or prove a model's answer
true. Measurement Axioms may be attached through an explicit profile/sidecar;
never mutate the wire protocol to silently collapse native outcome namespaces.
GAC/PFL/CEDL/Viryel retain their domain/state ownership.

`integrations/` contains first-party adapters/fixtures (including Hermes,
LangGraph and Lighteval), not universal production integrations or external
endorsements. Historical verifier versions and frozen reproduction evidence have
different source/release identities. Retain those versions rather than overwrite
them when changing beta interpretation.

## Offline developer checks

Python cryptography/jsonschema and Node/Ajv are required by the existing beta
suite. Node is mandatory for parity and must not be silently skipped. The
vendored offline-node materializer verifies tarball SHA256, frozen lock SRI and
package identity before extraction; generated node_modules remain ignored.
No registry download or model call is needed for that materialization.

From repository root:

```sh
python3 -B spec/airep/v0.2/class-verification/offline-node-deps/materialize_node_modules.py
python3 -B -m unittest discover -s tests/v02 -v
```

The materializer writes only derived dependency files in the new checkout. It
removes its own previous generated target; do not point it at an original or
shared environment. The standard suite exercises Python/Node parity, four-family
records, malicious JSON/profile input and negative/unknown lifecycle behavior.
The first sandbox run hit Node `spawnSync EPERM`; raw failures remain retained.
A host execution of the unchanged offline suite is recorded separately. Consult
`evidence/consolidation/platform-project-checks.json` for exact results and scope;
no synthetic PASS replaces an execution error.

The broad `scripts/check_beta.py` can reproduce historical and beta checks in a
disposable copy. Its optional `--with-v01-typescript` path requires registry access
and was not used in this consolidation. A passing v02 suite does not imply every
external integration, frozen historical suite or customer deployment was tested.

## Review, packaging and maintenance

Review semantic wire/profile changes against the applicable specification and
negative fixtures; record source/basis/version digests and migration compatibility.
Docstrings must identify when functions merely validate shape/integrity versus
when they evaluate actual observations. Bugs should include minimized admissible
input, exact verifier/profile version, expected/observed states and reproducible
raw output without signing secrets or customer data.

Release from an explicit package inventory with existing licenses/notices,
resolved offline dependencies, source revision and test records. Test fresh
installation and replay compatibility separately. Real signing keys, live event
stores, runtime credentials and research/private planning data do not belong in
source/customer Git payloads. A checksum alone is not a trust or correctness claim.
