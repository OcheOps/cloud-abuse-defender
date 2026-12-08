# Configuration

## Commands

```
cad help                      list every command
cad <command> -h              list one command's flags
```

| Command | What it does |
|---|---|
| `detect` | score a CloudTrail log (file or directory) into findings, with cost, policy decision, alerts and evidence |
| `cloudtrail` | print the redacted events and indicators from a CloudTrail log |
| `host-snapshot`, `host-scan` | record and score processes on a Linux host |
| `policy` | evaluate the policy for one confidence and spend rate (simulation) |
| `pricing-import` | build an EC2 pricing table from AWS Price List output |
| `bedrock-queries`, `bedrock-usage` | build a Bedrock usage file from CloudWatch |
| `notify-test` | send one test alert |
| `evidence-verify` | verify an evidence log |
| `approvals`, `approve`, `reject`, `revoke`, `keygen` | record and review operator decisions |
| `version` | print the version and the policy and weights versions |

`cad-watch` is a separate binary; see [aws-watcher.md](aws-watcher.md).

## Config files

`detect`, `host-scan` and `policy` accept `-config <file>`, a JSON object of
flag names to values:

```json
{
  "window": "1h",
  "hours": 24,
  "threshold": 100,
  "min-confidence": 85,
  "notify-min-confidence": 50,
  "alert-suppress-for": "24h",
  "max-pricing-age": "720h"
}
```

- Names are the flag names without the dash. Durations are strings like
  `"90m"` or `"720h"`, booleans are `true`/`false`.
- A flag on the command line wins over the file.
- An unknown name is an error, so a typo can't silently leave a setting at its
  default.

[`examples/cad.example.json`](../examples/cad.example.json) is the file above.
`cad-watch -config` passes it to every detector run.

## The settings that matter most

| Setting | Default | Effect |
|---|---|---|
| `min-confidence` | 85 | confidence a finding needs before containment can be recommended |
| `threshold` | 100 | projected cost (USD over `hours`) a finding needs before containment can be recommended |
| `hours` | 24 | forecast horizon for the projected cost |
| `allow-containment` | off | without it, every decision is alert-only |
| `notify-min-confidence` | 50 | confidence a finding needs before it is sent as an alert |
| `window` | 1h | a principal's activity separated by more than this becomes separate findings |
| `alert-suppress-for` | 24h | how long an unchanged alert stays quiet before a reminder |
| `max-pricing-age` | 720h | price tables older than this make forecasts unreliable (alert-only) |
| `approvals-required` | 2 | distinct operators needed to approve containment |
| `require-signed-approvals` | off | approvals only count when signed with a trusted key |

Lowering `notify-min-confidence` gets you more alerts, mostly false positives;
raising `min-confidence` or `threshold` makes containment recommendations
rarer. Change one at a time and watch the effect for a week.

## Environment

| Variable | Used by | Meaning |
|---|---|---|
| `CAD_WEBHOOK_URL` | `detect`, `host-scan`, `notify-test`, `cad-watch` | where alerts are sent; HTTPS only, never printed |
| `AWS_*` | `cad-watch` (through the AWS CLI) | credentials and profile for the read-only CloudTrail calls |

The webhook URL is deliberately not a flag or config setting: flags end up in
shell history and process lists.

## Output

Every command prints JSON by default. `detect` and `host-scan` also take
`-format text` for a short summary meant for people. JSON is the complete
record; keep it, or an evidence log, with any incident.
