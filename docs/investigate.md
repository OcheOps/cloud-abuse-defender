# Investigating CloudTrail logs

Use this guide after the fact: a surprise bill, a leaked key, a GuardDuty
finding you want context for. Everything here runs offline on log files you
download, with no access to the AWS account itself.

## 1. Get the logs

CloudTrail delivers logs to an S3 bucket, one file about every five minutes
per region. Copy the days you care about:

```sh
aws s3 sync s3://<trail-bucket>/AWSLogs/<account-id>/CloudTrail/ ./trail \
  --exclude '*' --include '*/2026/11/03/*' --include '*/2026/11/04/*'
```

Include every region: activity in a region you don't normally use is one of
the strongest signs of abuse. The tool reads the files as they are (`.json.gz`
is fine) and skips `CloudTrail-Digest` files.

If the account has no trail, CloudTrail still keeps the last 90 days of
management events, readable through `LookupEvents`. `cad-watch -once` with a
long `-lookback` and `-correlate` (for example `720h` each) reads them one
region at a time. It is slow, about 100 events a second because AWS limits the
call rate, and holds at most 50,000 events, so read a few days at a time on a
busy account. See [aws-watcher.md](aws-watcher.md).

## 2. Get prices

Build an EC2 price table for the regions in the logs, as described in
[pricing.md](pricing.md). If you skip this, findings are still scored but carry
no cost.

## 3. Run the detector

```sh
cad detect -file ./trail -ec2-pricing ec2-pricing.json -allow-containment -format text
```

`-file` takes a single log file or a directory of them. With `-format text`
you get one table of findings, highest confidence first:

```
2 findings, highest confidence first.

CONFIDENCE  DECISION               COST       PRINCIPAL       INCIDENT
98.6        recommend_containment  $600.01/h  user/ci-deploy  inc_5df22e5de994d3cb
36.0        alert                  $0.00/h    root            inc_c3712a8701bff6ef
```

followed by a short block per finding with its evidence, time range, regions
and any identities it created.

- **Confidence** is how strongly the activity looks like abuse, 0–100.
  [detection.md](detection.md) explains the scoring.
- **Decision** is the policy's view: `recommend_containment` means both the
  confidence and the projected cost passed their thresholds. It is a
  recommendation; nothing is changed.
- **Cost** is the hourly rate of what the finding launched, assuming it all
  kept running.

For every detail (contributing event IDs, source IPs, the price of each launch)
drop `-format text` to get JSON, which is also what to keep with an incident
record.

## 4. Look at the events behind a finding

```sh
cad cloudtrail -file ./trail -only-indicators > events.json
```

prints each event that carried an indicator, with access key IDs masked. The
`event_ids` in a finding's JSON point to these events, and to the raw records
in the original log files if you need the full request.

## 5. Keep a record

To keep a tamper-evident record of what you found, add an evidence log:

```sh
cad detect -file ./trail -ec2-pricing ec2-pricing.json -allow-containment -evidence-log incident-2026-11-04.jsonl
cad evidence-verify -file incident-2026-11-04.jsonl
```

See [evidence-and-approvals.md](evidence-and-approvals.md).

## Interpreting what you see

[triage.md](triage.md) covers each indicator, common false positives and what
to check next. Two things to remember during an investigation:

- **Scores are tuned on synthetic data.** A high score is a reason to look, not
  proof. A legitimate GPU training job scores 72.
- **No finding is not an all-clear.** The detector sees management events only.
  It can't see what ran inside an instance, Bedrock model calls (unless you
  add the usage workflow in [pricing.md](pricing.md)), or S3 data access.
