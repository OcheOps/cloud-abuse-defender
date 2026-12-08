# Cloud Abuse Defender

Catch stolen AWS credentials being used to run up your bill, and know what it
will cost before the invoice arrives.

Cloud Abuse Defender reads CloudTrail logs, spots the patterns of
cryptojacking and LLMjacking (GPU fleets in unused regions, monitoring
switched off, new admin users, Bedrock logging deleted), scores each finding,
projects what it will cost, and alerts you in Slack. It can also scan a Linux
host for running miners.

**What it is:** a small, auditable detector focused on cost-driven abuse. One
Go binary, no dependencies, read-only, with every score explained and every
decision recorded in a tamper-evident log.

**What it isn't:** a replacement for GuardDuty or a SIEM. It looks at a narrow
set of signals that turn into money quickly. It has **no ability to change
your AWS account**: containment can be recommended and approved, but carrying
it out is left to you.

> **Status:** early prototype (v0.1). The detection weights are tuned on
> synthetic data only. Run it in alert-only mode and check it against your own
> account before relying on it; [docs/real-account-trial.md](docs/real-account-trial.md)
> is a checklist for that.

## Quickstart

Five minutes, no AWS account needed. With Go 1.22+:

```sh
git clone https://github.com/OcheOps/cloud-abuse-defender && cd cloud-abuse-defender
make build

./bin/cad detect -file internal/cloudtrail/testdata/attack_identity_pivot.json \
  -ec2-pricing examples/ec2-pricing.example.json -allow-containment -format text
```

That replays a sample attack: a stolen key creates an admin user, which stops
CloudTrail logging and launches GPU instances and container tasks. You should
see:

```
1 finding, highest confidence first.

CONFIDENCE  DECISION                     COST     PRINCIPAL          INCIDENT
96.0        alert (forecast unreliable)  $4.00/h  user/support-tool  inc_851f4f611178c888
```

followed by the evidence behind the score and the identity it created. The
decision stays at `alert` because the example price table is older than the
30-day limit: stale prices never lead to a containment recommendation. The
prices in `examples/` are made up; [docs/pricing.md](docs/pricing.md) shows how
to build real ones from AWS.

Two more things to try:

```sh
# See the Slack message an alert would send, without sending it
./bin/cad detect -file internal/cloudtrail/testdata/incident.json -notify slack -notify-dry-run

# Score a sample host snapshot with a hidden miner
./bin/cad host-scan -file internal/host/testdata/attack_xmrig.json -format text
```

`./bin/cad help` lists every command.

## How people use it

| You want to… | Use | Guide |
|---|---|---|
| Find out what happened, after a surprise bill or a leaked key | `cad detect` on downloaded CloudTrail logs | [investigate.md](docs/investigate.md) |
| Get alerted while it happens | `cad-watch` as a service, polling CloudTrail | [deploy.md](docs/deploy.md) |
| Check a machine for a running miner | `cad host-snapshot` and `cad host-scan` | [host-scan.md](docs/host-scan.md) |
| Decide what to do about an alert | the triage guide | [triage.md](docs/triage.md) |

## Install

- **Release binaries** (Linux and macOS, amd64 and arm64) with checksums are on
  the [releases page](https://github.com/OcheOps/cloud-abuse-defender/releases).
- **From source:** `make build` (Go 1.22+), which writes `bin/cad` and
  `bin/cad-watch`.
- **Docker**, for the offline analyser only:
  `docker build -t cad . && docker run --rm -v "$PWD:/data:ro" cad detect -file /data/trail`

## Safety by design

- **Alert first.** Containment is never automatic. It needs `-allow-containment`,
  a confident finding, a projected cost above a threshold, and approval by two
  operators (optionally with signed keys). Even then, it is only recorded.
- **Read-only.** The only AWS access is `cad-watch` calling
  `cloudtrail:LookupEvents` through your own AWS CLI. No cloud keys are stored.
- **Explainable.** Every finding lists the indicators and event IDs behind its
  score, and every decision records the policy, weights and price versions it
  used.
- **Unreliable inputs make it cautious.** Stale or missing prices turn
  decisions into alerts, never into containment recommendations.
- **Minimal data leaves the machine.** Alerts carry no source IPs, access key
  IDs or command lines; secrets are masked before anything is written.

## Documentation

| Guide | Covers |
|---|---|
| [investigate.md](docs/investigate.md) | running the detector on CloudTrail logs after the fact |
| [deploy.md](docs/deploy.md) | running `cad-watch` as a service: IAM, systemd, Slack, heartbeat, regions |
| [triage.md](docs/triage.md) | what each alert and indicator means, false positives, what to do |
| [detection.md](docs/detection.md) | indicators, scoring, attack chains, tuning fixtures, suppression rules |
| [pricing.md](docs/pricing.md) | cost forecasts, importing EC2 prices from AWS, Bedrock usage |
| [alerts.md](docs/alerts.md) | Slack and webhook alerts, de-duplication, test alerts |
| [evidence-and-approvals.md](docs/evidence-and-approvals.md) | the evidence log, approvals, the two-person rule, signed approvals |
| [host-scan.md](docs/host-scan.md) | scanning Linux hosts for miners |
| [configuration.md](docs/configuration.md) | commands, config files, the settings that matter |
| [aws-watcher.md](docs/aws-watcher.md) | `cad-watch` flags, polling behaviour and limits |
| [real-account-trial.md](docs/real-account-trial.md) | a one-week checklist for validating it on your account |
| [architecture.md](docs/architecture.md), [threat-model.md](docs/threat-model.md) | design and threat model |

## Roadmap

Done: CloudTrail detection with identity following and suppression rules,
EC2 and Bedrock cost forecasts, Slack and webhook alerts with de-duplication,
a tamper-evident evidence log, two-person and signed approvals, Linux host
scanning, the `cad-watch` poller, and releases.

Next, driven by real-world use rather than new features:

- [ ] Results from trials on real accounts, and weight changes based on them
- [ ] Cross-region correlation in `cad-watch`
- [ ] Reading CloudTrail from S3 or EventBridge instead of polling
- [ ] Kubernetes, Azure and GCP integrations
- [ ] Containment execution, deliberately not built until detection is proven

See [CHANGELOG.md](CHANGELOG.md) for what changed in each version.

## Contribute

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
Real-world tuning results (without raw logs) are the most useful contribution
right now. Report security issues privately. Licensed under
[Apache 2.0](LICENSE).
