#!/usr/bin/env python3
"""List executed-process events for one process name (debugging helper).

Only events with a logged-in audit user are shown, which hides system noise
such as the Elasticsearch container healthcheck.

usage: proc_hits.py <process.name> [minutes]
"""
import json
import sys
import urllib.request

if len(sys.argv) < 2:
    sys.exit("usage: proc_hits.py <process.name> [minutes]")
name = sys.argv[1]
minutes = sys.argv[2] if len(sys.argv) > 2 else "15"
FIELDS = ["@timestamp", "process.name", "process.args", "process.pid",
          "process.parent.pid", "user.audit.name"]
query = {
    "size": 50,
    "sort": [{"@timestamp": "asc"}],
    "_source": False,
    "fields": FIELDS,
    "query": {"bool": {"filter": [
        {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
        {"term": {"event.module": "auditd"}},
        {"term": {"event.action": "executed"}},
        {"term": {"process.name": name}},
        {"exists": {"field": "user.audit.name"}},
    ]}},
}
req = urllib.request.Request(
    "http://localhost:9200/auditbeat-*/_search",
    data=json.dumps(query).encode(),
    headers={"Content-Type": "application/json"},
)
hits = json.load(urllib.request.urlopen(req))["hits"]["hits"]
print(f"{name}: {len(hits)} executed event(s) in the last {minutes} min")
for h in hits:
    f = h["fields"]
    print(" | ".join(" ".join(str(v) for v in f.get(k, ["-"])) for k in FIELDS))
