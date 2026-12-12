# 14-day false-positive measurement
- Start: 2026-12-12T04:11:02Z
- End (planned): 2026-12-26T04:11:02Z
- Auditbeat config: config/auditbeat.yml at commit 9bc1fa3, frozen for the run
- Deployed config sha256: 27be041bbd2cd3e71ee64a72bf2399b705c801ccd4c8e831e571c06abbf6b214
- Rule logic can be tuned after collection, because analysis runs on stored events
- Any attack test during the window must be logged with mark() in notes/atomic-test-log.csv so it can be excluded
- Collection gaps: see notes/downtime.md
- Runner scheduled via cron (every 5 min) on 2026-12-12; it adds a small number of its own process events to the data.
