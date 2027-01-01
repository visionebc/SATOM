# Architecture figures

The four figures in `docs/overview.md` §2 are generated from the code, not drawn by hand:

| Figure | What it shows | Source of truth |
|---|---|---|
| `docs/img/architecture-runtime.svg` | processes, queues, stores, HA pair | `deploy/*.service`/`.path`/`.timer`, `deploy/gunicorn.conf.py` (written in `gen_dot.py`) |
| `docs/img/architecture-code-layers.svg` | layers and the import links between them | measured: AST of `app/` and `deploy/satom_cli/` |
| `docs/img/architecture-code-domains.svg` | `services/` grouped into domains | grouping is editorial (`DOMAINS` in `gen_dot.py`, by filename prefix); counts measured |
| `docs/img/architecture-code-dsm.svg` | dependency structure matrix: import links row → column | measured |

Regenerate after structural changes (new layer, new service domain, new runner):

```
scripts/architecture/build.sh          # writes docs/img/architecture-*.svg + stats.json
python3 deploy/gen_site_docs.py        # republish the manual (site/)
```

Needs `python3` and `node` ≥ 18 with network access to npm (Graphviz runs as WebAssembly,
`@hpcc-js/wasm-graphviz`, in a temporary directory; nothing is installed system-wide).
It is a developer tool: nothing in the product imports it.

Pieces:
- `importgraph.py` — read-only AST walk; prints every internal import as `[importer, imported, top_level]`.
- `gen_dot.py` — groups modules into layers/domains, writes the DOT sources, the matrix SVG and `stats.json`.
- `render.mjs` — renders each `.dot` to `.svg`.

A new `services/` module whose prefix is not in `DOMAINS` lands in *Platform*; add the prefix to the right domain.
