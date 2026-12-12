#!/usr/bin/env python3
"""Print events matching the T1003.008 shadow-read rule logic in the last N minutes."""
import json
import sys
import urllib.request

minutes = sys.argv[1] if len(sys.argv) > 1 else "15"
FIELDS = ["@timestamp", "event.action", "process.name", "process.title", "user.audit.name"]
query = {
    "size": 50,
    "sort": [{"@timestamp": "asc"}],
    "_source": False,
    "fields": FIELDS,
    "query": {"bool": {
        "filter": [
            {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
            {"term": {"event.module": "auditd"}},
            {"term": {"event.outcome": "success"}},
            {"bool": {"should": [
                {"term": {"file.path": "/etc/shadow"}},
                {"term": {"auditd.paths.name": "/etc/shadow"}},
            ], "minimum_should_match": 1}},
        ],
        "must_not": [
            {"terms": {"process.name": ["sshd", "unix_chkpwd", "systemd", "login", "sudo"]}},
            {"term": {"process.executable": "/usr/sbin/cron"}},
        ],
    }},
}
req = urllib.request.Request(
    "http://localhost:9200/auditbeat-*/_search",
    data=json.dumps(query).encode(),
    headers={"Content-Type": "application/json"},
)
hits = json.load(urllib.request.urlopen(req))["hits"]["hits"]
print(f"{len(hits)} match(es) in the last {minutes} min")
for h in hits:
    f = h["fields"]
    print(" | ".join(str(f.get(k, ["-"])[0]) for k in FIELDS))
