# How detection works

This guide explains what the CloudTrail detector looks for, how it scores a
finding, and how to tune it for your environment. For what to do when an
alert arrives, see [triage.md](triage.md).

## Indicators

```sh
cad cloudtrail -file internal/cloudtrail/testdata/incident.json -only-indicators
```

This reads a CloudTrail log file in the S3 delivery format (`{"Records": [...]}`, `.json` or `.json.gz`) **offline**. It makes no AWS calls. Each record becomes a minimal event: raw request and response payloads are dropped and access key IDs are masked (`AKIA************MPLE`). Events are tagged with explainable indicators:

| Indicator | Trigger |
|---|---|
| `gpu_instance_launch` | `ec2:RunInstances` for an accelerated family (`p`, `g`, `inf`, `trn`, `dl`) |
| `bulk_instance_launch` | one `RunInstances` call requesting 10 or more instances |
| `quota_increase_request` | `servicequotas:RequestServiceQuotaIncrease` |
| `monitoring_tampering` | CloudTrail `StopLogging`/`DeleteTrail`/`UpdateTrail`/`PutEventSelectors`, GuardDuty `DeleteDetector`/`UpdateDetector` |
| `bedrock_logging_disabled` | `bedrock:DeleteModelInvocationLoggingConfiguration` |
| `bedrock_model_access_change` | Bedrock model-access requests (`PutUseCaseForModelAccess`, `CreateFoundationModelAgreement`, `PutFoundationModelEntitlement`) |
| `credential_creation` | IAM `CreateUser`, `CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile` |
| `access_denied` | `AccessDenied`, `AccessDeniedException` or `UnauthorizedOperation` errors |
| `root_activity` | calls made directly by the root user |
| `alternate_compute_launch` | compute started through ECS (`RunTask`, `CreateService`), Batch, SageMaker or Lambda instead of EC2 |
| `privilege_escalation` | `AdministratorAccess` attached to a user, role or group |

SageMaker notebook and training-job GPU types (`ml.p…`, `ml.g…`) also count as `gpu_instance_launch`. For credential-creating IAM calls the target user name is kept, so the detector can follow identities an attacker creates.

Indicators are signals for the detector to weigh, not verdicts: each one alone is often legitimate. Replay fixtures live in `internal/cloudtrail/testdata/`. Each `*.json` log has a `.golden` file holding the expected output; after an intended change, regenerate them with `go test ./internal/cloudtrail -update`.

## Findings and scores

```sh
cad detect -file internal/cloudtrail/testdata/incident.json \
  -usage examples/usage.example.json -pricing examples/pricing.example.json -allow-containment
```

`cad detect` groups a CloudTrail log's indicator events by principal, starting a new finding wherever a principal goes quiet for longer than `-window` (default 1h). Each finding gets a confidence from a noisy-OR over its evidence, `100 × (1 − Π(1 − wᵢ))`:

- each **distinct** indicator adds its weight once, so repeating it doesn't stack (weights are in `internal/detect`);
- attack chains add weight when signals appear together: `cryptojacking_chain` (GPU launch + quota increase or bulk launch), `llmjacking_chain` (Bedrock logging removed + model-access change) and `evasion_with_resource_abuse` (CloudTrail/GuardDuty tampering + GPU, bulk or Bedrock activity);
- `enumeration_burst` applies at 5 or more access-denied events, and `multi_region_gpu_launch` when GPU instances are launched in 3 or more regions;
- `privilege_escalation_with_new_credentials` applies when an administrator policy is attached and credentials are created;
- `created_identity_activity` applies when a finding includes activity by an identity the principal created (see below).

**Created identities are followed.** Attackers often create a fresh IAM user, or a new access key for an existing one, and switch to it, which would split their activity into two weak findings. When a principal successfully creates a user or issues credentials for one, that user's later activity is counted in the creator's finding and listed under `linked_principals`. On the `attack_identity_pivot` fixture this turns two findings of 68.8 and 80.4, both below the containment threshold, into one of 96.0.

Every contributor is listed with its weight and the event IDs behind it. With a cost source (`-usage`/`-pricing`, or an explicit `-hourly-rate`), each finding also gets a policy `decision`; without one, only findings are printed. On the sample incident the `ci-deploy` user scores 98.6 and is eligible for containment, while the separate root activity scores 36 and stays alert-only.

## Tuning fixtures

The weights are tuned against synthetic replay fixtures in `internal/cloudtrail/testdata/`, scored at the default thresholds: alert at 50, containment eligible at 85.

| Fixture | Scenario | Score | Band |
|---|---|---|---|
| `benign_ci_deploy` | CI role deploys a stack and two `m6i` instances | none | no finding |
| `benign_autoscaling_scaleout` | Auto Scaling launches 12 instances, twice | 25.0 | below alert |
| `benign_ml_single_gpu` | researcher starts one `g5.xlarge` | 30.0 | below alert |
| `benign_admin_onboarding` | admin creates a user and login, hits 2 denials, raises a vCPU quota | 42.4 | below alert |
| `benign_trail_maintenance` | security engineer changes trail event selectors | 45.0 | below alert |
| `benign_gpu_training_job` | quota increase, then 4 × `p4d.24xlarge` in one region | 72.0 | **alert only** |
| `attack_key_enumeration` | old key probes 8 services, all denied | 50.5 | alert only |
| `attack_cryptojacking_quiet` | quota increase, 30 GPU instances across 3 regions, no evasion | 87.4 | containment eligible |
| `attack_llmjacking` | probing, Bedrock logging deleted, model access requested | 88.9 | containment eligible |
| `attack_identity_pivot` | stolen key creates an admin user, which stops logging and launches ECS tasks and GPUs | 96.0 | containment eligible |
| `incident` | combined LLMjacking + cryptojacking + `StopLogging` | 98.6 | containment eligible |

Known limits:
- **A real GPU training job looks like the start of mining.** In CloudTrail alone it scores 72 and alerts. That's deliberate: a human confirms, and it can never reach containment. Mining across 3 or more regions is what pushes the attack fixture past 85.
- **Change to a trail's configuration scores 45**, just under the alert threshold. Alerting on every trail edit would be noisy, but tampering together with resource abuse is still caught by `evasion_with_resource_abuse`.
- The fixtures are synthetic. Add replays of your own normal activity before relying on the scores.

`TestFixtureBands` in `internal/detect` fails if any fixture changes band or has no expected band, so weight changes have to be deliberate. To add a fixture, put the log in `testdata/`, give it a band in `fixtureBands`, and run `go test ./internal/cloudtrail -update` to create its golden file.

## Suppress known workloads

A legitimate workload that keeps triggering the same indicators, like the GPU training job above, can be suppressed with a reviewed rule file:

```json
{
  "version": "2026-11-13",
  "rules": [{
    "principal": "arn:aws:iam::123456789012:user/ml-platform",
    "indicators": ["gpu_instance_launch", "quota_increase_request"],
    "reason": "ML platform trains on GPUs; reviewed by security 2026-11-13",
    "expires": "2027-02-01T00:00:00Z"
  }]
}
```

```sh
cad detect -file trail.json.gz -suppressions suppressions.json
```

Rules are narrow on purpose, because a suppressed principal is exactly what an attacker who compromises it would hide behind:
- each rule must list its indicators, give a reason and have an expiry; expired rules stop applying and are reported;
- `principal` may use `*`, but not on its own;
- `monitoring_tampering` and `bedrock_logging_disabled` can never be suppressed;
- everything removed is listed under `suppressed` in the output, and the rule file's version is stored in the evidence record.
