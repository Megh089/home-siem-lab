#!/usr/bin/env python3
"""Hours with collected Auditbeat events per local day since the measurement start.

usage: coverage.py [START_ISO]    (default 2026-12-12T04:11:02Z)
An hour counts as covered if it contains at least one event, so the first and
last hours of a session are counted in full.
"""
import json
import sys
import urllib.request
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

START = sys.argv[1] if len(sys.argv) > 1 else "2026-12-12T04:11:02Z"
tz = ZoneInfo("America/Toronto")
query = {"size": 0, "query": {"range": {"@timestamp": {"gte": START}}},
         "aggs": {"h": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h", "min_doc_count": 1}}}}
req = urllib.request.Request("http://localhost:9200/auditbeat-*/_search", json.dumps(query).encode(),
                             {"Content-Type": "application/json"})
buckets = json.load(urllib.request.urlopen(req))["aggregations"]["h"]["buckets"]
per_day = {}
for b in buckets:
    day = datetime.fromtimestamp(b["key"] / 1000, tz=timezone.utc).astimezone(tz).date()
    per_day[day] = per_day.get(day, 0) + 1
start = datetime.fromisoformat(START.replace("Z", "+00:00"))
elapsed = (datetime.now(timezone.utc) - start).total_seconds() / 3600
total = sum(per_day.values())
for day in sorted(per_day):
    print(day, "%2d h" % per_day[day])
print(f"\n{total} hours with events out of {elapsed:.0f} elapsed ({100 * total / elapsed:.0f}% coverage)")
