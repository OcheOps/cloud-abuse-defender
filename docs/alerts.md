# Alerts

Preview the payloads without sending anything:

```sh
cad detect -file internal/cloudtrail/testdata/incident.json -notify slack -notify-dry-run
```

To deliver, put the webhook URL in `CAD_WEBHOOK_URL` and choose a format:

```sh
CAD_WEBHOOK_URL='https://hooks.slack.com/services/...' cad detect -file trail.json.gz -notify slack
```

- `-notify slack` posts a Slack incoming-webhook message; `-notify webhook` posts the generic JSON schema `cad.alert.v1`.
- Only findings at or above `-notify-min-confidence` (default 50) are sent; the rest are listed as `skipped_below_threshold`.
- The URL is read **only** from the environment, because flags end up in shell history and process lists. It must be `https`, and it is never printed, including in error messages.
- Alerts include the principal, accounts, regions, time range, confidence, evidence names and weights, and the policy decision. Source IPs, user agents, access key IDs and event IDs stay out of third-party chat tools.
- 429 and 5xx responses are retried up to 3 times with backoff; other errors fail immediately.
- If any delivery fails, findings are still printed, each notification's status is in the output, and the command exits 1.

Alerts are informational: every message says no action has been taken and containment needs operator approval.

## De-duplication

Add `-alert-state <file>` so repeated runs over the same or overlapping logs don't re-send alerts:

```sh
CAD_WEBHOOK_URL='https://hooks.slack.com/services/...' cad detect -file trail.json.gz -notify slack -alert-state cad-alert-state.json
```

A finding matches an earlier alert when it's the same principal and the time ranges overlap or are within `-window` of each other, so a longer replay of the same incident still matches. Each matching finding gets a `verdict`:

| Verdict | When | Result |
|---|---|---|
| `new` | no earlier alert covers it | sent |
| `escalated` | confidence rose, or the policy decision changed | sent, titled "Escalated:" |
| `reminder` | unchanged, but the last send is older than `-alert-suppress-for` (default 24h) | sent, titled "Reminder:" |
| `duplicate` | unchanged and recent | not sent (`suppressed_duplicate`) |

Only delivered alerts are recorded, so a failed send is retried on the next run, and dry runs never write the file. The file is written atomically with `0600` permissions, keeps 30 days of history, and contains principal ARNs, so treat it as sensitive. A corrupt state file stops the run instead of being silently reset. It assumes one writer at a time: two runs sharing a file at once may both send.

## Check that alerts arrive

Before relying on alerts, send one test message:

```sh
CAD_WEBHOOK_URL='https://hooks.slack.com/services/...' cad notify-test -notify slack
```

It is clearly marked as a test and names no principal. A non-zero exit means it
was not delivered, with the reason (for example `HTTP 403` for a revoked Slack
webhook). Run it again after changing the webhook, and consider running it
weekly: a webhook that has been disabled fails silently until the day you need
it.
