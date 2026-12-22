#!/usr/bin/env bash
# Fetch the Manager deception rule library (tag filter) into the FireEye
# realworld benchmark fixture format (/tmp/fe-rules-2303.json).
#
# Usage: MANAGER_API_KEY=ast_... ./scripts/fetch_fe_rules.sh [out_path] [base_url]
# The API key is read from the environment only; never hardcode it here.
set -euo pipefail

OUT="${1:-/tmp/fe-rules-2303.json}"
BASE="${2:-https://127.0.0.1:65441}"
: "${MANAGER_API_KEY:?MANAGER_API_KEY must be set}"

python3 - "$OUT" "$BASE" <<'PY'
import json, os, ssl, sys, urllib.request

out, base = sys.argv[1], sys.argv[2]
key = os.environ["MANAGER_API_KEY"]
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

items, page, page_size = [], 1, 100
total = None
while True:
    req = urllib.request.Request(
        f"{base}/antiscan/v1/rules/by-tag-type/deception",
        data=json.dumps({"page": page, "page_size": page_size}).encode(),
        headers={
            "Authorization": f"Bearer {key}",
            "Origin": base,
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
        body = json.load(resp)
    if body.get("code") != 200:
        sys.exit(f"API error: {body}")
    data = body["data"]
    total = data["total"]
    items.extend(data["items"])
    if len(items) >= total or not data["items"]:
        break
    page += 1

# Bench fixture shape: []benchLibraryItem (see realworld_bench_test.go)
fixture = []
for it in items:
    groups = []
    for g in it.get("groups") or []:
        groups.append({
            "logic": g.get("logic", "OR"),
            "rules": {
                field: {
                    "type": fr.get("type"),
                    "data": fr.get("data") or [],
                    "negate": bool(fr.get("negate")),
                }
                for field, fr in (g.get("rules") or {}).items()
            },
        })
    fixture.append({
        "rule_id": it["rule_id"],
        "and": bool(it.get("and")),
        "enabled": bool(it.get("enabled", True)),
        "priority": it.get("priority"),
        "event_type": it.get("event_type", ""),
        "groups": groups,
    })

with open(out, "w") as f:
    json.dump(fixture, f, ensure_ascii=False)
print(f"wrote {out}: {len(fixture)} rules (total={total})")
PY
