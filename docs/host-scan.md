# Scanning a Linux host for cryptominers

```sh
cad host-snapshot > snapshot.json     # run on the host; root sees every process
cad host-scan -file snapshot.json -min-confidence 50
```

`host-snapshot` only **reads** `/proc`. It records each process's name, executable, command line, owner and CPU use over a 2-second sample (`-sample`), plus outbound TCP connections from `/proc/net/tcp{,6}`. It never signals or changes a process. Values that look like secrets (`--password=…`, `--token x`, `-p x`, `API_KEY=…`, `user:pass@` in URLs) are masked before the snapshot is written. Run it as root to see every process; without root, other users' executables and connections are left out.

For a quick read, add `-format text`:

```sh
cad host-scan -file snapshot.json -format text
```

`host-scan` scores each process with the same noisy-OR method as the CloudTrail detector:

| Indicator | Weight | Trigger |
|---|---|---|
| `stratum_url` | 0.80 | `stratum+tcp://` or `stratum+ssl://` on the command line |
| `miner_process_name` | 0.70 | known miner names (xmrig, kdevtmpfsi, kinsing, t-rex, lolminer, …) |
| `miner_arguments` | 0.50 | `--donate-level`, `--randomx…`, `--cpu-max-threads-hint`, or `-a`/`--algo` with a mining algorithm |
| `mining_pool_domain` | 0.50 | well-known pool domains on the command line |
| `mining_pool_port` | 0.35 | a connection to a common pool port (3333, 4444, 5555, 7777, 14433, 14444, …) |
| `deleted_executable` | 0.30 | the binary was deleted after starting |
| `temp_dir_executable` | 0.30 | runs from `/tmp`, `/dev/shm` or `/var/tmp` |
| `high_cpu` | 0.15 | 90% or more of one core |

Tuning fixtures in `internal/host/testdata/`:

| Fixture | Top score |
|---|---|
| `benign_web_server` (nginx, postgres, node) | no finding |
| `benign_ml_training` (python at 780% CPU) | 15.0 |
| `benign_go_build` (test binary from `/tmp` at high CPU) | 40.5 |
| `attack_renamed_miner` (`/dev/shm/.kworkerds` to supportxmr) | 85.1 |
| `attack_kinsing` (`kdevtmpfsi` in `/tmp` to port 4444) | 88.4 |
| `attack_xmrig` (deleted `/tmp/.x/xmrig`, stratum to port 3333) | 99.2 |

Generic signals are weighted low on purpose: builds run from `/tmp` and package upgrades leave deleted binaries running, so neither alone reaches the alert threshold of 50. A test locks the scores, and another fails if the weights change without bumping `host.WeightsVersion`. `host-scan` takes the same `-notify`, `-alert-state` and `-evidence-log` flags as `detect`. Host alerts carry the host, process name, PID and indicator names; the command line and executable path stay in the scan output and evidence log.

## Run it regularly

`host-snapshot` takes two seconds and needs no network, so it suits cron. For
example, every 15 minutes, alerting through the same Slack channel as the
CloudTrail watcher:

```sh
*/15 * * * * root CAD_WEBHOOK_URL=... /usr/local/bin/cad host-snapshot > /var/lib/cad/host/snapshot.json && \
  /usr/local/bin/cad host-scan -file /var/lib/cad/host/snapshot.json -notify slack \
  -alert-state /var/lib/cad/host/alert-state.json -evidence-log /var/lib/cad/host/evidence.jsonl
```

Keep the webhook URL in a root-only environment file rather than the crontab
itself where your cron supports it. The snapshot holds command lines (with
secrets masked), so keep the directory readable by root only.
