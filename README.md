# home-siem-lab
![sigma-check](https://github.com/Megh089/home-siem-lab/actions/workflows/sigma-check.yml/badge.svg)

A working Linux SIEM built on a laptop. Ingests host telemetry (process execution, identity file changes, systemd unit changes, file integrity) into Elasticsearch, queryable in real time through Kibana. Built to practice **detection engineering**: writing rules that catch attacker behavior in log data, then testing them against evasions instead of trusting them.

![Credential access detected in Kibana](screenshots/credential-access-demo.png)

Above: Kibana Discover showing a `whoami` → `sudo whoami` → `ls /etc/shadow` → `sudo cat /etc/shadow` sequence captured by Auditbeat in real time. A common post-compromise pattern where an attacker enumerates their privileges and dumps password hashes for offline cracking.

## Results at a glance

- **5 detection rules mapped to 5 ATT&CK techniques** (4 single-event rules and 1 correlation rule), checked on every push by CI (`sigma check`).
- **11 test cases** (Atomic Red Team plus hand-built evasions), with all five techniques detected. Testing found three problems: a rule that could not match anything (wrong field names), a persistence rule that missed `mv` and `ln -s`, and a shell rule that cannot see interactive pipelines (closed with a correlation rule).
- **Untuned baseline:** 29 of 36 shadow-rule alerts (81%) in the first 72 hours were system activity (package tooling, desktop authentication); the rest were my own tests. A 14-day measurement is running before any tuning.
- **Automated pipeline:** rules converted with sigma-cli, run every 5 minutes against Elasticsearch, alerts stored in `siem-alerts` and shown on a Kibana dashboard.

## What it does

- Collects Linux syscall audit events, identity file writes, systemd unit file changes, and file integrity events from the host.
- Streams them into Elasticsearch via Auditbeat.
- Provides real-time querying and dashboards through Kibana.
- Ships Sigma detection rules mapped to MITRE ATT&CK, each tested against the telemetry it depends on.
- Replays recorded UAV flights through a GPS-spoofing detector (separate repo, `gps-spoof-detection`) and stores its alerts next to the host alerts, marked as replays (`scripts/gnss_replay.py`).

Architecture: see [docs/architecture.md](docs/architecture.md).

## Stack

| Component | Version | Role |
|---|---|---|
| Elasticsearch | 8.19.26 | Log datastore |
| Kibana | 8.19.26 | Query UI + dashboards |
| Auditbeat | 8.19.26 (package held) | Host log shipper |
| Linux auditd (via Auditbeat) | kernel | Syscall + file audit |
| Docker Engine | 29.6.2 | Runs Elastic + Kibana |
| Host OS | Linux Mint 22.3 (Ubuntu 24.04 base) | Endpoint |

## Dashboard

![Alert dashboard](screenshots/dashboard.png)

Alerts written by the scheduled rule runner (`scripts/run_rules.py`, every 5 minutes) into the `siem-alerts` index. Most alerts come from the shadow-access rule, which makes it the first tuning target (see `notes/fp-baseline-2026-12-12.md`); tuning waits for the end of the 14-day measurement.

To import the dashboard: Kibana, Stack Management, Saved Objects, Import, then choose `config/kibana/dashboard.ndjson`.

## ATT&CK coverage

| Technique | Tactic | Rule | How it was tested |
|---|---|---|---|
| T1003.008 OS Credential Dumping: /etc/passwd and /etc/shadow | Credential Access | `lnx_shadow_file_read.yml` | Atomic tests #1, #4, #5. The original rule could not match any of them (wrong field names) and was rewritten |
| T1059.004 Command and Scripting Interpreter: Unix Shell | Execution | `lnx_susp_shell_execution.yml` | `bash -c` pipeline detected; the same pipeline typed interactively is missed by this rule |
| T1140 Deobfuscate/Decode Files or Information | Stealth | `lnx_decode_pipe_shell.yml` (correlation) | Both decode-to-shell pipelines detected; a decode with no shell did not alert |
| T1136.001 Create Account: Local Account | Persistence | `lnx_new_user_created.yml` | Atomic test #1 |
| T1543.002 Create or Modify System Process: Systemd Service | Persistence, Privilege Escalation | `lnx_systemd_persistence.yml` | Four ways of planting a unit file (`tee`, `cp`, `mv`, `ln -s`) |

Generated from the `attack.*` tags in `rules/` by `scripts/make_navigator_layer.py`; load `docs/attack-layer.json` in the ATT&CK Navigator (Open Existing Layer, Upload from local) to see it on the matrix. Five techniques on one Linux host: the coverage of a lab, not a claim about general detection coverage.

## Detection coverage

| Rule | ATT&CK | Telemetry | Status |
|---|---|---|---|
| `lnx_shadow_file_read.yml` | T1003.008 | auditd watch on `/etc/shadow` | Rewritten after Atomic test #1 (see below) |
| `lnx_susp_shell_execution.yml` | T1059.004 | auditd `execve` | Validated (Week 2) |
| `lnx_new_user_created.yml` | T1136.001 | auditd `execve` | Validated (Week 2) |
| `lnx_systemd_persistence.yml` | T1543.002 | auditd watch on systemd unit directories | Validated, with evasion tests (below) |
| `lnx_decode_pipe_shell.yml` | T1059.004, T1140 | auditd `execve`, correlated on parent PID within 2 s | Validated (2 positives, 1 negative) |

## Case study: T1543.002 systemd persistence

This rule was blocked for weeks. The original version read events from Auditbeat's `file_integrity` module, which records *that* a file changed but not *which process changed it*, so a filter that excluded `apt`/`dpkg` could never match anything.

The fix was to watch the unit directories with auditd instead:

```
-w /etc/systemd/system/     -p wa -k systemd_persistence
-w /usr/lib/systemd/system/ -p wa -k systemd_persistence
-w /etc/systemd/user/       -p wa -k systemd_persistence
```

auditd events carry the writing process (`process.executable`) and the logged-in user (`user.audit.name`), which stays the original account even through `sudo`.

I then tested four ways of planting a unit file, since an attacker will not necessarily use the one the rule was written for:

| Method | Command | `event.action` | Detected |
|---|---|---|---|
| Write | `sudo tee /etc/systemd/system/x.service` | `opened-file` | Yes |
| Copy | `sudo cp /tmp/x.service /etc/systemd/system/` | `opened-file` | Yes |
| Move | `sudo mv /tmp/x.service /etc/systemd/system/` | `renamed` | Yes (after fix) |
| Symlink | `sudo ln -s /tmp/x.service /etc/systemd/system/` | `symlinked` | Yes (after fix) |

Examining the `mv` and `ln -s` events showed two things the first version of the rule missed: they use different `event.action` values, and for a rename `file.path` holds the *source* while the destination appears only in `auditd.paths.name`. The rule now matches all three actions on `auditd.paths.name`.

## Atomic Red Team validation

Predictions are written before running each test; results are filled in afterwards. Test timestamps are logged in [`notes/atomic-test-log.csv`](notes/atomic-test-log.csv) so they can be excluded from the false-positive measurement.

| Rule | Atomic test | Predicted | Result |
|---|---|---|---|
| T1003.008 | #1 Access /etc/shadow | Detected | **Original rule missed it**: it used raw auditd field names that are not in the index. Detected after rewrite. |
| T1003.008 | #4 Standard bin that is not `cat` | Detected | Detected. Process `ed` opened the file. Command adapted: `printf` replaces `echo -e` because Mint sh is dash. |
| T1003.008 | #5 Shell builtins | Detected | Detected. The shell itself (`sh`) opened the file, so the rule cannot depend on a named tool. |
| T1136.001 | #1 Create a user on Linux | Detected | Detected. `useradd` matched with audit user attribution. The same command also fired the shadow-access rule (4 events: opened + renamed, for useradd and userdel), so account tools are an expected source of shadow alerts. |
| T1059.004 | Hand-built `bash -c "... \| base64 -d \| sh"` | Detected | Detected. bash was recorded with the full pipeline in its arguments; the base64 child process was recorded as a separate event. |
| T1059.004 | Same pipeline typed interactively | Missed | Missed, as predicted. Both processes were collected (base64 and sh, same parent PID, same millisecond) but no single event holds the pipeline, so a single-event rule cannot match. A correlation rule on parent PID closes this gap (see the follow-up below). |

**Follow-up on the interactive miss:** both processes were collected (same parent PID, same millisecond), but no single event held the pipeline. A correlation rule on parent PID within 2 seconds (`lnx_decode_pipe_shell.yml`) now detects it. Checked against both runs (2 of 2 detected) and against a decode with no shell (0 of 1 alerted); no alerts on the 46 other `base64 -d` events in the 10-hour window.


## Operational notes

- **Version drift.** An unattended `apt` upgrade moved Auditbeat to 8.19.x while Elasticsearch and Kibana were still 8.15.3. Caught from the version in the index names; fixed by upgrading the stack to 8.19.26 and running `apt-mark hold auditbeat`.
- **Choose the telemetry source for the question you are asking.** `file_integrity` answers "did this file change"; auditd answers "who changed it and how".
- **Restart policy.** The stack was found stopped between sessions, so both services now use `restart: unless-stopped` and the lab comes back on its own after a reboot.
- **Known benign sources, not yet excluded.** Linux Mint cache refresh runs `base64 -d` as `_apt` (9 per run), and apt runs `dpkg-preconfigure` (perl), which opens `/etc/shadow`. Tuning is deferred until the 14-day run ends so the before/after comparison is honest.
- **Taxonomy drift.** ATT&CK v19 (April 2026) split Defense Evasion into Stealth and Defense Impairment. `sigma check` flagged the old tag on the decode-pipe rule, which now uses `attack.stealth` (T1140 is a Stealth technique).
- **Ingestion is not instant.** An interactive test looked like a missed detection until a recheck showed the events had only been indexed late. Wait at least 60 seconds before concluding a miss.
- **False positive found before the measurement began.** cron opens `/etc/shadow` about every 30 minutes (PAM session checks). Excluded by executable path (`/usr/sbin/cron`) rather than process name, since a process name can be faked. Filtering by name for the other legitimate processes has the same weakness; switching them to executable paths is on the list.

## Reproduce

```bash
git clone https://github.com/Megh089/home-siem-lab.git
cd home-siem-lab

# Bring up Elastic + Kibana
docker compose up -d

# Install Auditbeat on the host (see docs/setup.md for full steps)
sudo cp config/auditbeat.yml /etc/auditbeat/auditbeat.yml
sudo auditbeat setup --dashboards
sudo systemctl enable --now auditbeat
sudo apt-mark hold auditbeat   # keep Auditbeat in step with the Elastic stack version

# Verify
curl -s 'http://localhost:9200/_cat/indices/auditbeat-*?v'
# Open http://localhost:5601 in a browser
```

## Roadmap

- [x] Week 1: Elastic + Kibana + Auditbeat running, host telemetry visible in Kibana
- [x] Week 2: 4 Sigma detection rules written and validated, including systemd persistence (T1543.002) with evasion tests
- [x] Atomic Red Team validation of the credential access, user creation, and shell execution rules
- [x] Week 3: Kibana dashboard on the siem-alerts index (alerts over time, by rule, by ATT&CK technique, top source processes)
- [ ] Week 4: False-positive measurement over 2 weeks of real endpoint activity, tuning, write-up (**in progress**: started 2026-12-12, ends 2026-12-26 or at 240 collected hours, whichever is later; see notes/measurement.md)
- [ ] Enable Elasticsearch security (auth + TLS)

## Limitations

This is a lab, not a production deployment. Called out honestly:

- **Single endpoint.** A real SIEM aggregates thousands of hosts. Detection tuning at N=1 doesn't reveal fleet-wide false positive patterns.
- **Security disabled on Elasticsearch.** `xpack.security.enabled=false` means no auth and no TLS. Bound to 127.0.0.1 only, but any production deployment would enable security and use certificates.
- **Single-node cluster** → indices are yellow, not green (no replicas possible). Fine for a lab; would violate resiliency requirements in production.
- **Synthetic attacks.** Detections are validated against manual commands and Atomic Red Team simulations, not real intrusions. Real attacker behavior varies.
- **Host-based Auditbeat.** The shipper runs on the host, not in Docker, because syscall auditing requires kernel access. This limits portability of the setup.
- **Audit watches are not recursive.** Symlinks created by `systemctl enable` inside `*.wants/` subdirectories are not covered by the persistence rule; only files placed directly in the watched directories are.
- **Path matching is broad.** The persistence rule matches on `auditd.paths.name`, which also contains parent directories and link targets, so some benign renames or links may match. This will be measured during the false-positive run.
- **The correlation rule is not run by the scheduler yet.** The four single-event rules run every 5 minutes through `scripts/run_rules.py` (sigma-cli conversion, Elasticsearch query, deduplicated alerts in `siem-alerts`). The decode-pipe correlation rule is validated with `scripts/correlate_decode_shell.py`; the EQL conversion loses its 2-second window, so it is not scheduled.
