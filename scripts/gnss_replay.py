#!/usr/bin/env python3
"""Replay recorded UAV flights through the GPS-spoofing detector and write
alerts to the siem-alerts index, clearly marked as replays.

This runs detect_anomalies.py from the gps-spoof-detection repo and parses its
per-flight verdict lines. It is a bridge between two repos; importing the
detector directly would be less brittle.

usage: gnss_replay.py [--repo DIR] [--root DATASET_DIR] [--python PATH] [--dry-run]
"""
import argparse
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ES = "http://localhost:9200"
INDEX = "siem-alerts"
LINE = re.compile(r"(\S+)\s+truth=(\w+)\s+->\s+(clean|ATTACK)\s*(?:@(\d+)s)?\s*"
                  r"\(thr=([0-9.]+),\s*(\d+)% flagged\)")


def es_create(doc_id, body):
    req = urllib.request.Request(
        f"{ES}/{INDEX}/_create/{urllib.parse.quote(doc_id, safe='')}",
        data=json.dumps(body).encode(), method="PUT",
        headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req).read()


def main():
    home = os.path.expanduser("~")
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=os.path.join(home, "gps-spoof-detection"))
    ap.add_argument("--root", default=os.path.join(home, "Documents", "UAVAttackData"))
    ap.add_argument("--python", default=os.path.join(home, ".venvs", "gnss", "bin", "python"))
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    proc = subprocess.run(
        [args.python, os.path.join(args.repo, "src", "detect_anomalies.py"), "--root", args.root],
        capture_output=True, text=True, cwd=args.repo)
    if proc.returncode != 0:
        raise SystemExit("detector failed:\n" + proc.stderr[-800:])

    flights = [m.groups() for m in map(LINE.search, proc.stdout.splitlines()) if m]
    if not flights:
        raise SystemExit("no flight lines parsed; the detector output format may have changed")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    written = skipped = 0
    for name, truth, verdict, onset, thr, flagged in flights:
        correct = (truth == "spoof") == (verdict == "ATTACK")
        print(f"{name:45s} truth={truth:7s} verdict={verdict:6s} onset={onset or '-':>5}s correct={correct}")
        if verdict != "ATTACK" or args.dry_run:
            continue
        doc = {
            "@timestamp": now,
            "event": {"kind": "alert"},
            "rule": {"id": "gnss-spoof-ekf-divergence",
                     "name": "GNSS spoofing: GPS vs EKF divergence (replayed flight)",
                     "level": "high",
                     "file": "gps-spoof-detection/src/detect_anomalies.py"},
            "threat": {"technique": {"id": []}},
            "alert": {"detected_at": now, "mode": "replay"},
            "gnss": {"flight": name, "truth": truth, "verdict": verdict,
                     "onset_s": int(onset), "threshold": float(thr),
                     "flagged_pct": int(flagged), "dataset": "UAV Attack Dataset"},
        }
        try:
            es_create(f"gnss-{name}", doc)
            written += 1
        except urllib.error.HTTPError as e:
            if e.code != 409:  # 409 = already recorded
                raise
            skipped += 1
    print(f"{len(flights)} flights parsed; {written} alert(s) written, {skipped} already recorded"
          + (" (dry run, nothing written)" if args.dry_run else ""))


if __name__ == "__main__":
    main()
