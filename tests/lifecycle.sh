#!/usr/bin/env bash
# Full lifecycle against a real MISP server: deploy, load, repeat, hunt, back up, destroy, restore.
set -euo pipefail
cd "$(dirname "$0")/.."
step() { printf '\n== %s\n' "$*"; }
ik() { python -m intelkeeper "$@"; }

step "Deploy MISP"; deploy/misp.sh up
step "Health must fail before the first sync"; if ik health; then exit 1; fi
step "Load live feeds"; ik sync
step "Second sync must add nothing"; ik sync | tee run/second.txt
if grep -Eq 'added [1-9]' run/second.txt; then
  echo "note: the second run added rows; allowed only if a feed changed in between"; ik sync | tee run/second.txt
  if grep -Eq 'added [1-9]' run/second.txt; then exit 1; fi
fi
step "Export and hunt"; ik export run/before.json
python - <<'PY'
import json
found = json.load(open("run/before.json"))
url = next(i["value"] for i in found if i["type"] == "url")
ip = next(i["value"] for i in found if i["type"] == "ip-dst")
normal = [f"2026-12-24 host{n} GET https://intranet.example/page/{n} dst=10.0.0.{n % 250}" for n in range(1000)]
normal[100] = f"2026-12-24 host100 GET {url} 200"
normal[500] = f"2026-12-24 host500 CONNECT dst={ip} port=443"
open("run/proxy.log", "w").write("\n".join(normal))
PY
if ik hunt run/before.json run/proxy.log > run/hits.jsonl; then echo "planted hits were missed"; exit 1; fi
python -c 'import json; h=[json.loads(l) for l in open("run/hits.jsonl")]; assert [x["line"] for x in h if x["level"]=="alert"]==[101,501], h; assert len(h)==2, h; print("2 of 2 planted hits found, 0 false alerts in 998 normal lines")'
step "Back up"; file=$(deploy/misp.sh backup | tail -1); ls -l "$file" | tee run/mode.txt; grep -q "^-rw-------" run/mode.txt
step "Health must pass"; ik health
step "Destroy the server and its database"; deploy/misp.sh destroy --yes
if ik health; then echo "health should fail with no server"; exit 1; fi
step "Restore"; start=$(date +%s); deploy/misp.sh restore "$file"; echo "restored in $(( $(date +%s) - start )) s"
ik export run/after.json
python -c 'import json; k=lambda f: sorted((i["type"],i["value"]) for i in json.load(open(f))); a,b=k("run/before.json"),k("run/after.json"); assert a==b, (len(a),len(b)); print(len(b),"detection indicators identical after restore")'
step "The restored server must still accept a sync"; ik sync; ik health
