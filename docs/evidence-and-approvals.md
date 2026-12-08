# Evidence log and approvals

## Evidence log

```sh
cad detect -file trail.json.gz -usage usage.json -pricing pricing.json \
  -notify slack -alert-state cad-alert-state.json -evidence-log cad-evidence.jsonl
cad evidence-verify -file cad-evidence.jsonl
```

`-evidence-log` appends one JSON line per finding, and one per delivery attempt (sent, failed or suppressed; dry runs and skipped findings aren't recorded). Finding records hold everything needed to explain the decision later:
- the full finding, including contributors and event IDs;
- the policy decision, pricing version, hourly rate and forecast warnings;
- `policy_version` and `weights_version`.

Each record includes the SHA-256 hash of the record before it, so editing, deleting, inserting or reordering any record breaks the chain at that point. Verification also requires every line to be byte-for-byte what was written, so even a change that keeps a record's meaning, such as altered whitespace, is caught. `cad detect` won't append to a log that fails verification, and it doesn't re-record a finding that hasn't changed since the last run, so running it repeatedly over the same events doesn't reset approvals.

The chain is tamper-evident, not tamper-proof: anyone who can write the file could rebuild it from scratch or drop the newest records. To catch that, every alert carries its `incident_id` and the `evidence_hash` of the record behind it, which puts a copy of the chain's state in Slack or your webhook receiver. Check a hash you kept with:

```sh
cad evidence-verify -file cad-evidence.jsonl -expect-record <evidence_hash>
```

The log contains principal ARNs, source IPs and event IDs, is written `0600`, and assumes one writer at a time.

## Approvals

Approvals are **recorded decisions, not actions**: nothing in this project executes containment. They live in the evidence log, so every decision is part of the verified chain.

```sh
# Run detection with a cost source and -allow-containment so eligible findings are marked
cad detect -file trail.json.gz -usage usage.json -pricing pricing.json -allow-containment -evidence-log cad-evidence.jsonl

cad approvals -evidence-log cad-evidence.jsonl
cad approve -evidence-log cad-evidence.jsonl -incident inc_... \
  -principal arn:aws:iam::123456789012:user/ci-deploy -action deactivate-access-keys \
  -expires 4h -operator alice -reason "confirmed stolen key, owner unreachable"
cad revoke -evidence-log cad-evidence.jsonl -incident inc_... -operator alice -reason "key rotated by owner"
cad reject -evidence-log cad-evidence.jsonl -incident inc_... -operator alice -reason "scheduled load test"
```

Rules enforced:
- Only a finding the policy marked **containment eligible** can be approved or rejected; approval is never inferred from a score.
- `-principal` must repeat the incident's principal exactly, so a mistyped incident ID can't approve the wrong target.
- Only reversible actions scoped to that principal are offered: `deactivate-access-keys` and `attach-deny-all-policy`.
- Every decision needs an operator name and a reason, and approvals expire after `-expires`, at most 24h.
- **Two-person rule:** an incident is `approved` only once enough *distinct* operators have approved the same action on the same finding; until then it is `partially_approved`. The number needed is fixed in the finding record at detection time with `cad detect -approvals-required` (default 2, range 1–5), so approvers can't lower it. A second approval is refused if it uses an operator name already in the round, or comes from an OS account already in the round.
- The quorum expires with its **earliest** approval. An approval that arrives after that starts a fresh round rather than completing the old one.
- **One operator can stop it:** any single operator can reject a pending or partially approved incident, or revoke an approval round, complete or not.
- Decisions bind to one finding record. If a later run records a newer finding for the incident, it returns to `pending` for a fresh decision.
- A complete approval can't be approved again or rejected; revoke it first.
- Decisions are refused on a log that fails verification, or one that changed while the decision was being checked.

`cad approvals` reports each incident as `not_eligible`, `pending`, `partially_approved`, `approved`, `rejected`, `expired` or `revoked`, with the required count and the approvals so far.

By default identity is **not authenticated**: `operator` is what was typed, and `recorded_by` is the local OS account that ran the command. The distinct-account check stops one person approving twice from the same login, but someone with two accounts, or write access to the log, could still satisfy the quorum alone. `-approvals-required 1` turns the two-person rule off for single-operator teams; that choice is recorded in each finding.

### Signed approvals

To make operator identity real, give each operator an Ed25519 key and require signatures:

```sh
# Each operator, once. The private key goes to a new owner-only file and is never printed.
cad keygen -operator alice -out alice.key > alice.pub.json

# Collect the printed entries into operators.json: {"operators": [{"name": "alice", "public_key": "..."}, ...]}

# Require signatures for findings recorded from now on
cad detect -file trail.json.gz -ec2-pricing ec2-pricing.json -allow-containment \
  -evidence-log cad-evidence.jsonl -require-signed-approvals

cad approve -evidence-log cad-evidence.jsonl -incident inc_... -principal arn:... \
  -action deactivate-access-keys -expires 4h -reason "confirmed stolen key" \
  -key alice.key -operators operators.json
cad approvals -evidence-log cad-evidence.jsonl -operators operators.json
```

- Like the quorum, the requirement is fixed in the finding record at detection time, so approvers can't turn it off.
- An approval counts only if its signature verifies against the trusted key for the operator it names. The signature covers the action, principal, finding record, expiry, operator and reason, so none of them can be changed afterwards.
- Unsigned, forged, reused or altered approvals are ignored and reported as `unverified_approvals`. Without `-operators`, nothing verifies and the incident stays `pending`.
- Rejecting and revoking never need a key: stopping stays easy.

Protect `operators.json` like the approvals themselves: whoever can edit it decides who is trusted. Keep it somewhere the people running `cad approve` can't write, such as a repository with required reviews.
