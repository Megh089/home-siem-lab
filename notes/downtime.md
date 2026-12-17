# Collection gaps (hours with zero Auditbeat events)

Source: hourly event counts from Elasticsearch, window 2026-12-10 23:00Z to 2026-12-11 22:59Z.

| Gap (UTC) | Local (EST) | Cause |
|---|---|---|
| 2026-12-11 01:00-04:59 | 2026-12-10 20:00-23:59 | Not investigated |
| 2026-12-11 09:00-20:59 | 2026-12-11 04:00-15:59 | Stack not running; containers had no restart policy at the time |

Events during these gaps were not collected (Auditbeat's queue is in memory only).
Fixes since: restart policy `unless-stopped` on both containers; docker enabled at boot.
- 2026-12-11 23:07:58 local time: planned reboot to test the restart policy. Containers and Auditbeat came back without manual action.
- 2026-12-15 02:47 to 2026-12-16 19:44 EST: laptop powered off (about 42 h; `last -x` records). Containers and Auditbeat restarted unaided at boot; no out-of-memory kill found (dmesg clean, Docker OOMKilled=false); the runner logged a connection error at boot before Elasticsearch was ready and recovered.
- Hourly histogram on 2026-12-16: 87 of the previous 121 hours had no events. The 42 h shutdown explains part of that; the other gaps are consistent with the laptop being off or suspended but were not checked one by one.
- From 2026-12-16 the measurement is reported in hours of collected data (scripts/coverage.py), not calendar days. End: 2026-12-26 or 240 collected hours, whichever is later. Sleep disabled while plugged in.
