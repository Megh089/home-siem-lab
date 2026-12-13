#!/usr/bin/env python3
"""Generate an ATT&CK Navigator layer from the attack.tXXXX tags in rules/*.yml.

Run with the sigma venv's Python (it has PyYAML):
    ~/.venvs/sigma/bin/python scripts/make_navigator_layer.py
Output: docs/attack-layer.json
"""
import glob
import json
import os
import re
from collections import defaultdict

import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
COLOR = "#31a354"

covered = defaultdict(list)
for path in sorted(glob.glob(os.path.join(ROOT, "rules", "*.yml"))):
    name = os.path.basename(path)
    with open(path) as fh:
        for doc in yaml.safe_load_all(fh):
            if not doc:
                continue
            for tag in doc.get("tags") or []:
                m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", tag)
                if m:
                    covered[m.group(1).upper()].append(f'{doc["title"]} ({name})')

techniques = [
    {"techniqueID": tid, "color": COLOR, "enabled": True,
     "comment": "Detected by: " + "; ".join(sorted(set(rules)))}
    for tid, rules in sorted(covered.items())
]

layer = {
    "name": "home-siem-lab detection coverage",
    "versions": {"attack": "20", "navigator": "5.1.0", "layer": "4.5"},
    "domain": "enterprise-attack",
    "description": "Techniques with at least one Sigma rule in home-siem-lab, generated from rule tags.",
    "filters": {"platforms": ["Linux"]},
    "sorting": 0,
    "layout": {"layout": "side", "aggregateFunction": "average", "showID": True,
               "showName": True, "showAggregateScores": False, "countUnscored": False,
               "expandedSubtechniques": "all"},
    "hideDisabled": False,
    "techniques": techniques,
    "gradient": {"colors": ["#ffffff", COLOR], "minValue": 0, "maxValue": 100},
    "legendItems": [{"label": "Covered by at least one validated rule", "color": COLOR}],
    "showTacticRowBackground": False,
    "tacticRowBackground": "#dddddd",
    "selectTechniquesAcrossTactics": True,
    "selectSubtechniquesWithParent": False,
    "selectVisibleTechniques": False,
}

out = os.path.join(ROOT, "docs", "attack-layer.json")
with open(out, "w") as fh:
    json.dump(layer, fh, indent=2)
print(f"{len(techniques)} techniques written to docs/attack-layer.json")
for t in techniques:
    print(" ", t["techniqueID"], "-", t["comment"])
