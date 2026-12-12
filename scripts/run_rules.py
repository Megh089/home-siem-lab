#!/usr/bin/env python3
"""Run converted Sigma rules against Elasticsearch and write alerts to siem-alerts.

Run with the sigma venv's Python (it has PyYAML and the sigma CLI next to it):
    ~/.venvs/sigma/bin/python scripts/run_rules.py [--since 15m] [--dry-run]

Alert IDs are <rule id>_<source event id>, so overlapping runs never duplicate.
Correlation rules are skipped here (the Lucene backend cannot express them).
"""
import argparse
import glob
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

import yaml

ES = "http://localhost:9200"
SIGMA = os.path.join(os.path.dirname(sys.executable), "sigma")
RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules")
ALERT_INDEX = "siem-alerts"
FIELDS = ["@timestamp", "host.name", "user.audit.name", "user.name", "process.name",
          "process.executable", "process.args", "process.title", "file.path",
          "auditd.paths.name", "event.action"]


def es(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(ES + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as resp:
        return json.load(resp)


def convert(path):
    proc = subprocess.run([SIGMA, "convert", "-t", "lucene", "--without-pipeline", path],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        lines = proc.stderr.strip().splitlines()
        return None, (lines[-1] if lines else "conversion failed")
    lines = [ln for ln in proc.stdout.splitlines()
             if ln.strip() and not ln.lstrip().startswith("Parsing Sigma rules")]
    if not lines:
        return None, "converter produced no query"
    return lines[-1].strip(), None


def techniques(tags):
    found = []
    for tag in tags or []:
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", tag)
        if m:
            found.append(m.group(1).upper())
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", default="15m", help="look-back window, e.g. 15m, 24h, 3d")
    ap.add_argument("--dry-run", action="store_true", help="count matches, write nothing")
    args = ap.parse_args()
    detected_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    for path in sorted(glob.glob(os.path.join(RULES_DIR, "*.yml"))):
        name = os.path.basename(path)
        docs = list(yaml.safe_load_all(open(path)))
        if any("correlation" in d for d in docs):
            print(f"{name}: skipped (correlation rule)")
            continue
        meta = docs[0]
        query, err = convert(path)
        if err:
            print(f"{name}: conversion failed: {err}")
            continue
        body = {
            "size": 1000, "sort": [{"@timestamp": "asc"}], "_source": False, "fields": FIELDS,
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": f"now-{args.since}"}}},
                {"query_string": {"query": query, "analyze_wildcard": True}},
            ]}},
        }
        hits = es("POST", "/auditbeat-*/_search", body)["hits"]["hits"]
        new = 0
        if not args.dry_run:
            for h in hits:
                f = h["fields"]
                alert = {
                    "@timestamp": f["@timestamp"][0],
                    "event": {"kind": "alert"},
                    "rule": {"id": meta["id"], "name": meta["title"],
                             "level": meta.get("level"), "file": name},
                    "threat": {"technique": {"id": techniques(meta.get("tags"))}},
                    "alert": {"detected_at": detected_at},
                    "source_event": {"index": h["_index"], "id": h["_id"],
                                     **{k: v for k, v in f.items() if k != "@timestamp"}},
                }
                doc_id = f"{meta['id']}_{h['_id']}"
                try:
                    es("PUT", f"/{ALERT_INDEX}/_create/{doc_id}", alert)
                    new += 1
                except urllib.error.HTTPError as e:
                    if e.code != 409:  # 409 = already recorded
                        raise
        label = "match(es)" if args.dry_run else f"new alert(s), {len(hits) - new} already recorded"
        shown = len(hits) if args.dry_run else new
        print(f"{name}: {shown} {label} in the last {args.since}")


if __name__ == "__main__":
    main()
