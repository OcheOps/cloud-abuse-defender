# Running the monitor

This guide sets up `cad-watch` as a long-running service that polls CloudTrail,
scores what it finds, and sends Slack alerts. It assumes one Linux machine with
systemd, such as a small VM. Nothing here gives the tool any ability to change
your AWS account: it reads CloudTrail and writes files on its own machine.

Budget about an hour. At the end you should have a test alert in Slack and a
heartbeat file that updates every few minutes.

## 1. Install the binaries

Download a release archive and check it, or build from source:

```sh
# From a release (replace the version and platform)
curl -LO https://github.com/OcheOps/cloud-abuse-defender/releases/download/v0.1.0/cloud-abuse-defender_v0.1.0_linux_amd64.tar.gz
curl -LO https://github.com/OcheOps/cloud-abuse-defender/releases/download/v0.1.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
tar xzf cloud-abuse-defender_v0.1.0_linux_amd64.tar.gz
sudo install -m 0755 cloud-abuse-defender_v0.1.0_linux_amd64/cad cloud-abuse-defender_v0.1.0_linux_amd64/cad-watch /usr/local/bin/

# Or from source (Go 1.22+)
make build && sudo install -m 0755 bin/cad bin/cad-watch /usr/local/bin/
```

`cad-watch` calls the AWS CLI, so install that too (`aws --version`).

## 2. Create a user and the config directory

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cad
sudo install -d -m 0750 -o root -g cad /etc/cad
```

## 3. Give it read-only AWS access

Create an IAM user or role with only this policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": ["cloudtrail:LookupEvents"], "Resource": "*" }
  ]
}
```

On EC2, attach it through an instance profile and you're done. Elsewhere, put
the credentials in files under `/etc/cad` (the service can't read home
directories):

```sh
sudo install -m 0640 -o root -g cad /dev/null /etc/cad/aws-credentials
sudo install -m 0640 -o root -g cad /dev/null /etc/cad/aws-config
# Then add a [cad-readonly] profile to both files with your editor.
```

## 4. Configure

```sh
sudo install -m 0640 -o root -g cad examples/deploy/cad-watch.env.example /etc/cad/cad-watch.env
sudo install -m 0640 -o root -g cad examples/cad.example.json /etc/cad/cad.json
```

Edit `/etc/cad/cad-watch.env` and set `CAD_WEBHOOK_URL` to your Slack incoming
webhook. Remove the `AWS_*` lines if you use an instance profile.

`/etc/cad/cad.json` holds detector settings; the defaults are a reasonable
start. See [configuration.md](configuration.md) for each one.

Build a real EC2 price table as described in [pricing.md](pricing.md) and
install it as `/etc/cad/ec2-pricing.json`. Without it, findings still alert but
carry no cost and never become containment eligible.

## 5. Check alerts reach Slack

```sh
sudo -u cad env $(sudo cat /etc/cad/cad-watch.env | xargs) cad notify-test -notify slack
```

You should see "Cloud Abuse Defender: test alert" in the channel. Don't go
further until you do.

## 6. Start the watcher

```sh
sudo cp examples/deploy/cad-watch@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cad-watch@us-east-1
journalctl -u cad-watch@us-east-1 -f
```

The text after `@` is the region. The unit keeps its alert state, evidence log
and heartbeat in `/var/lib/cad/<region>/`, readable by the `cad` user only.

### More regions

Start one instance per region you want to watch:

```sh
sudo systemctl enable --now cad-watch@us-west-2 cad-watch@eu-west-1
```

Each region has its own state and evidence files. Regions are scored
separately, so an attacker active in two regions produces two findings, which
is one reason to watch regions you don't normally use: activity there is the
signal. Running one instance for every enabled region is the safe default.

## 7. Notice when it stops

A monitor that has silently stopped is worse than none. The watcher writes the
time of its last successful poll to `/var/lib/cad/<region>/heartbeat`. Alert
if it is older than three poll intervals, for example from cron on the same
machine:

```sh
*/10 * * * * root for f in /var/lib/cad/*/heartbeat; do [ -n "$(find "$f" -mmin -20)" ] || logger -p user.err "cad-watch heartbeat stale: $f"; done
```

Route that log line to whatever pages you, or replace `logger` with a command
that posts to a second channel. Also run `cad notify-test` weekly, since a
revoked webhook fails silently until an alert is due.

## Day to day

- **Alerts** arrive in Slack. [triage.md](triage.md) explains what to do with
  each one.
- **Evidence** accumulates in `/var/lib/cad/<region>/evidence.jsonl`. Check it
  with `cad evidence-verify -file ...`, and back it up: it is the record of
  what was detected and decided.
- **Approvals** for containment are recorded with `cad approve` against the
  evidence log; see [evidence-and-approvals.md](evidence-and-approvals.md).
  Nothing executes them.
- **Prices**: rebuild `/etc/cad/ec2-pricing.json` monthly. A table older than
  30 days makes every decision alert-only.
- **Upgrades**: replace the binaries and `sudo systemctl restart
  'cad-watch@*'`. The in-memory event buffer refills from the next poll.

## What it can't see

The watcher reads CloudTrail management events in one region through
`LookupEvents`. It doesn't see Bedrock token usage, S3 or Lambda data events,
or anything inside your instances. See [aws-watcher.md](aws-watcher.md) for the
full list of limits, and [host-scan.md](host-scan.md) for checking inside a
machine.
