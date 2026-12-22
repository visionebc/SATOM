#!/usr/bin/env bash
# Regenerate the architecture figures of docs/overview.md §2 from the code.
# usage: scripts/architecture/build.sh [REPO_ROOT]   (needs python3 + node >= 18 + npm)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="${1:-$(cd "$here/../.." && pwd)}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

python3 -I "$here/importgraph.py" "$root" > "$work/graph.json"
python3 -I "$here/gen_dot.py" "$work/graph.json" "$work/out" > /dev/null
(cd "$work" && npm init -y > /dev/null && npm install --silent @hpcc-js/wasm-graphviz@1 > /dev/null)
cp "$here/render.mjs" "$work/" && (cd "$work" && node render.mjs out > /dev/null)

for f in runtime code-layers code-domains; do
  sed 's/font-family="Helvetica,sans-Serif"/font-family="Inter, Helvetica, Arial, sans-serif"/g' \
    "$work/out/$f.svg" > "$root/docs/img/architecture-$f.svg"
done
cp "$work/out/code-dsm.svg" "$root/docs/img/architecture-code-dsm.svg"
cp "$work/out/stats.json" "$here/stats.json"
echo "figures written to docs/img/architecture-*.svg — now run: python3 deploy/gen_site_docs.py"
