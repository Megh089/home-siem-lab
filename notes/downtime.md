# Collection gaps (hours with zero Auditbeat events)

Source: hourly event counts from Elasticsearch, window 2026-12-10 23:00Z to 2026-12-11 22:59Z.

| Gap (UTC) | Local (EST) | Cause |
|---|---|---|
| 2026-12-11 01:00-04:59 | 2026-12-10 20:00-23:59 | Not investigated |
| 2026-12-11 09:00-20:59 | 2026-12-11 04:00-15:59 | Stack not running; containers had no restart policy at the time |

Events during these gaps were not collected (Auditbeat's queue is in memory only).
Fixes since: restart policy `unless-stopped` on both containers; docker enabled at boot.
- 2026-12-11 23:07:58 local time: planned reboot to test the restart policy. Containers and Auditbeat came back without manual action.
