#!/bin/bash
# mont.sh <dir> <prefix> [per]: builds a montage of screenshots in qa/routes.txt order.
D=$1; P=$2; N=${3:-4}
# The prefix ends up in an rm glob: a plain name only, never empty.
[[ $P =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]] || { echo "mont.sh: prefix must match [A-Za-z0-9][A-Za-z0-9_-]*" >&2; exit 2; }
[[ $N =~ ^[1-9][0-9]*$ ]] || { echo "mont.sh: per must be a positive number" >&2; exit 2; }
[ -d "$D" ] || { echo "mont.sh: no directory $D" >&2; exit 2; }
mkdir -p mont && rm -f -- mont/"${P}"_[0-9][0-9].png
files=()
for r in $(tr ',' ' ' < "$PWD/qa/routes.txt"); do n=$(echo "$r" | sed -E 's/[^A-Za-z0-9_]+/_/g; s/^_|_$//g'); f=$(ls "$D/${n}"_*.png 2>/dev/null | head -1); [ -n "$f" ] && files+=("$f"); done
i=0; k=0
while [ $i -lt ${#files[@]} ]; do montage "${files[@]:$i:$N}" -tile "${N}x1" -geometry 393x+6+0 -background '#808080' "mont/${P}_$(printf %02d $k).png"; i=$((i+N)); k=$((k+1)); done
ls mont/"${P}"_* | wc -l
