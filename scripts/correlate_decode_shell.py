#!/usr/bin/env python3
"""Correlation check for rules/lnx_decode_pipe_shell.yml.

Alerts when a base64 decode and a shell are executed by the same parent PID
on the same host within WINDOW seconds.

usage: correlate_decode_shell.py [minutes]
"""
import json
import sys
import urllib.request
from datetime import datetime, timedelta

minutes = sys.argv[1] if len(sys.argv) > 1 else "15"
WINDOW = timedelta(seconds=2)
FIELDS = ["@timestamp", "process.name", "process.args", "process.pid",
          "process.parent.pid", "user.audit.name", "host.name"]


def es(query, size=1000):
    body = {"size": size, "sort": [{"@timestamp": "asc"}], "_source": False,
            "fields": FIELDS, "query": query}
    req = urllib.request.Request(
        "http://localhost:9200/auditbeat-*/_search",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    return [h["fields"] for h in json.load(urllib.request.urlopen(req))["hits"]["hits"]]


def first(f, key):
    return f.get(key, ["-"])[0]


def ts(f):
    return datetime.strptime(first(f, "@timestamp"), "%Y-%m-%dT%H:%M:%S.%fZ")


since = {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}}
base = [since, {"term": {"event.module": "auditd"}}, {"term": {"event.action": "executed"}}]

decodes = es({"bool": {"filter": base + [
    {"term": {"process.name": "base64"}},
    {"terms": {"process.args": ["-d", "--decode"]}},
]}})

alerts = []
if decodes:
    ppids = sorted({first(d, "process.parent.pid") for d in decodes})
    shells = es({"bool": {"filter": base + [
        {"terms": {"process.name": ["sh", "bash", "dash"]}},
        {"terms": {"process.parent.pid": ppids}},
    ]}})
    for d in decodes:
        for s in shells:
            if (first(s, "process.parent.pid") == first(d, "process.parent.pid")
                    and first(s, "host.name") == first(d, "host.name")
                    and abs(ts(s) - ts(d)) <= WINDOW):
                alerts.append((d, s))

print(f"decode-pipe-shell: {len(alerts)} alert(s) in the last {minutes} min "
      f"({len(decodes)} base64 decode event(s) examined)")
for d, s in alerts:
    print(f"{first(d, '@timestamp')} | user={first(d, 'user.audit.name')} | "
          f"parent_pid={first(d, 'process.parent.pid')} | "
          f"decode: {' '.join(map(str, d.get('process.args', [])))} | "
          f"shell: {first(s, 'process.name')}")
