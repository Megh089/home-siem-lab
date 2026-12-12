#!/usr/bin/env python3
"""Walk up the process tree for a PID using stored exec events.

usage: ancestry.py <pid> <timestamp>
  timestamp: ISO time of the child event (e.g. 2026-12-12T04:18:58.034Z).
  Only exec events at or before it are used, which avoids PID-reuse mix-ups.
"""
import json
import sys
import urllib.request

if len(sys.argv) != 3:
    sys.exit(__doc__)
pid, ts = sys.argv[1], sys.argv[2]
FIELDS = ["@timestamp", "process.name", "process.args", "process.pid",
          "process.parent.pid", "user.name"]

for depth in range(12):
    query = {
        "size": 1,
        "sort": [{"@timestamp": "desc"}],
        "_source": False,
        "fields": FIELDS,
        "query": {"bool": {"filter": [
            {"term": {"event.module": "auditd"}},
            {"term": {"event.action": "executed"}},
            {"term": {"process.pid": int(pid)}},
            {"range": {"@timestamp": {"gte": f"{ts}||-1h", "lte": ts}}},
        ]}},
    }
    req = urllib.request.Request(
        "http://localhost:9200/auditbeat-*/_search",
        data=json.dumps(query).encode(),
        headers={"Content-Type": "application/json"},
    )
    hits = json.load(urllib.request.urlopen(req))["hits"]["hits"]
    indent = "  " * depth
    if not hits:
        print(f"{indent}pid {pid}: no exec event stored in the hour before the child (parent forked without exec, or was already running)")
        break
    f = hits[0]["fields"]

    def get(k):
        return " ".join(str(v) for v in f.get(k, ["-"]))

    print(f"{indent}pid {pid} | {get('process.name')} | {get('process.args')} | user {get('user.name')} | {get('@timestamp')}")
    pid, ts = get("process.parent.pid"), get("@timestamp")
    if pid in ("-", "0", "1"):
        break
