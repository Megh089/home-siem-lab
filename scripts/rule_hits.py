#!/usr/bin/env python3
"""Run the logic of a detection rule against Elasticsearch and print matches.

usage: rule_hits.py <shadow|useradd> [minutes]
"""
import json
import sys
import urllib.request

FIELDS = ["@timestamp", "event.action", "process.name", "process.args", "user.audit.name"]

RULES = {
    # lnx_shadow_file_read.yml (T1003.008)
    "shadow": {
        "filter": [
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
    },
    # lnx_new_user_created.yml (T1136.001)
    "useradd": {
        "filter": [
            {"term": {"event.module": "auditd"}},
            {"term": {"event.action": "executed"}},
            {"term": {"event.outcome": "success"}},
            {"terms": {"process.name": ["useradd", "adduser"]}},
        ],
        "must_not": [],
    },
    # lnx_susp_shell_execution.yml (T1059.004)
    "shell": {
        "filter": [
            {"term": {"event.module": "auditd"}},
            {"term": {"event.action": "executed"}},
            {"terms": {"process.name": ["bash", "sh"]}},
            {"bool": {"should": [
                {"wildcard": {"process.args": {"value": "*" + pat + "*", "case_insensitive": True}}}
                for pat in ("base64 -d", "base64 --decode", "| bash", "| sh", "curl -s")
            ], "minimum_should_match": 1}},
        ],
        "must_not": [
            {"wildcard": {"process.args": {"value": "*_cluster/health*"}}},
        ],
    },
    # diagnostic only: base64 processes (shows pipeline parts that run as separate processes)
    "base64": {
        "filter": [
            {"term": {"event.module": "auditd"}},
            {"term": {"event.action": "executed"}},
            {"term": {"process.name": "base64"}},
        ],
        "must_not": [],
    },
}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in RULES:
        sys.exit("usage: rule_hits.py <" + "|".join(RULES) + "> [minutes]")
    name = sys.argv[1]
    minutes = sys.argv[2] if len(sys.argv) > 2 else "15"
    rule = RULES[name]
    query = {
        "size": 50,
        "sort": [{"@timestamp": "asc"}],
        "_source": False,
        "fields": FIELDS,
        "query": {"bool": {
            "filter": [{"range": {"@timestamp": {"gte": f"now-{minutes}m"}}}] + rule["filter"],
            "must_not": rule["must_not"],
        }},
    }
    req = urllib.request.Request(
        "http://localhost:9200/auditbeat-*/_search",
        data=json.dumps(query).encode(),
        headers={"Content-Type": "application/json"},
    )
    hits = json.load(urllib.request.urlopen(req))["hits"]["hits"]
    print(f"{name}: {len(hits)} match(es) in the last {minutes} min")
    for h in hits:
        f = h["fields"]
        print(" | ".join(" ".join(str(v) for v in f.get(k, ["-"])) for k in FIELDS))


if __name__ == "__main__":
    main()
