# One-week trial on a real account

Everything in this project has been tested on synthetic data. Before trusting
it, run it against a real account for a week in alert-only mode and write down
what happens. This is the checklist.

## Setup (day 0)

- [ ] Pick an account with real activity: CI deploys, people, ideally some GPU
      or Bedrock use. A busy test account is fine.
- [ ] Build an EC2 price table from AWS ([pricing.md](pricing.md)).
- [ ] Deploy `cad-watch` for every enabled region ([deploy.md](deploy.md)),
      **without** `-allow-containment`, so every decision is alert-only.
- [ ] `cad notify-test` reaches the channel.
- [ ] Replay the last 7–30 days of logs offline as a baseline:
      `cad detect -file ./trail -ec2-pricing ec2-pricing.json -format text`
      ([investigate.md](investigate.md)).

## Each day

- [ ] Heartbeat files are fresh for every region.
- [ ] For each alert, record: principal, confidence, top indicators, and
      whether it was **real**, **expected** (legitimate but correctly unusual)
      or **noise** (shouldn't have alerted).
- [ ] Note anything you expected to alert on that didn't.

## End of the week

Answer these:

1. **Volume**: how many alerts a day? More than a handful means the alert
   threshold or the weights need work.
2. **Noise**: which indicators produced the false positives? Are they the
   expected ones (GPU training, autoscaling) or something new?
3. **Misses**: anything that should have alerted and didn't?
4. **Cost**: were projected costs in the right range compared with the bill?
5. **Operations**: did the watcher stay up? Any AWS rate limiting
   (`ThrottlingException` in the journal)?

## Turning results into changes

- Recurring legitimate workloads → narrow, expiring suppression rules.
- An indicator that is noisy everywhere → lower its weight, add a fixture from
  your (anonymised) pattern to `internal/cloudtrail/testdata/`, and update
  `fixtureBands`. The tests make weight changes deliberate.
- A miss → a new indicator or chain, with a fixture that shows it.
- Share what you learn, without raw logs, as an issue. Real-world tuning data
  is what this project needs most.
