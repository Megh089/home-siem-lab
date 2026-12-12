# Shadow-access rule: untuned baseline (72 h window, measured 2026-12-12)

36 events matched `lnx_shadow_file_read.yml`; 7 were my own Atomic tests.
29 of 36 (81%) were system activity, with no tuning applied.

| Executable | Events | Audit user | Source |
|---|---|---|---|
| /usr/lib/polkit-1/polkit-agent-helper-1 | 10 | none | hypothesis: desktop password prompts |
| /usr/bin/perl | 9 | none | unidentified, under investigation |
| /usr/sbin/lightdm | 6 | none | hypothesis: login / lock-screen authentication |
| /usr/lib/systemd/systemd-executor | 4 | 2 none, 2 trex | hypothesis: service/session setup |
| /usr/sbin/useradd, /usr/sbin/userdel | 4 | trex | Atomic T1136.001 test |
| /usr/bin/cat, /usr/bin/dash, /usr/bin/ed | 3 | trex | Atomic T1003.008 tests |

Tuning is deferred until the 14-day run ends, so the before/after comparison uses the full window.
Rule: do not exclude general-purpose interpreters (perl) wholesale; narrow by command line instead.

## Update (2026-12-12, later)
- `perl` (9 matches): all are `/usr/bin/perl /usr/sbin/dpkg-preconfigure --apt`, run during apt operations. Narrowing will use the command line, not the executable, so a `perl -e` reading the file still alerts.
- `_apt` running `base64 -d` is Linux Mint's cache refresh: every hour with such events also had `mint-refresh-cache` runs, at exactly 9 `base64 -d` per run (hourly comparison over 72 h).
- Tuning is still deferred to the end of the 14-day window.
