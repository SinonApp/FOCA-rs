#!/bin/bash
# run.sh <tag> <steps.mjs> [extra shoot args]; prints log of tag
tag=$1; st=$2; shift 2
[[ $tag =~ ^[A-Za-z0-9_.-]+$ ]] || { echo "run.sh: tag must match [A-Za-z0-9_.-]+" >&2; exit 2; }
out=/tmp/$tag.out
cd "$PWD" && ./qa/shoot.sh --routes /welcome --out qa/scenarios/review-ux-round2 --w 393 --fs 1.3 --steps "$PWD/qa/scenarios/review-ux-round2/$st" "$@" > "$out" 2>&1
grep "^$tag " "$out" | python3 -c "
import json,sys
t=sys.stdin.read(); t=t[t.index(' ')+1:]
d=json.loads(t)
print(d.get('R'))
for l in d['log']: print(json.dumps(l,ensure_ascii=False)[:400])
"
python3 - "$out" <<'PY'
import json, sys
t = open(sys.argv[1]).read()
i = t.rfind('{\n "errors"')
print('ERRORS', json.loads(t[i:])['errors'] if i >= 0 else t[-500:])
PY
