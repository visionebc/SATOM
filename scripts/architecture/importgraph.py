"""Read-only AST import graph of SATOM's app/ package. Prints JSON to stdout.

usage: python3 -I importgraph.py /opt/satom
"""
import ast
import json
import os
import sys

root = sys.argv[1]
pkg_root = os.path.join(root, "app")


def modname(path):
    rel = os.path.relpath(path, root)[:-3].replace(os.sep, ".")
    return rel[: -len(".__init__")] if rel.endswith(".__init__") else rel


files = {}
for dp, dns, fns in os.walk(pkg_root):
    dns[:] = [d for d in dns if d not in ("__pycache__", "static", "templates", "translations")]
    for f in fns:
        if f.endswith(".py"):
            p = os.path.join(dp, f)
            files[modname(p)] = p
for extra in ("wsgi.py",):
    p = os.path.join(root, extra)
    if os.path.exists(p):
        files[modname(p)] = p
cli = os.path.join(root, "deploy", "satom_cli")
for f in os.listdir(cli) if os.path.isdir(cli) else []:
    if f.endswith(".py"):
        files["deploy.satom_cli." + f[:-3]] = os.path.join(cli, f)

mods = set(files)


def resolve(name):
    """Longest existing module prefix of a dotted name."""
    while name:
        if name in mods:
            return name
        name = name.rpartition(".")[0]
    return None


nodes, edges = {}, []
for m, p in files.items():
    src = open(p, encoding="utf-8", errors="replace").read()
    nodes[m] = src.count("\n") + 1
    try:
        tree = ast.parse(src)
    except SyntaxError:
        continue
    is_pkg = p.endswith("__init__.py")
    base = m if is_pkg else m.rpartition(".")[0]
    top_level = {id(n) for n in tree.body}
    for n in ast.walk(tree):
        targets = []
        if isinstance(n, ast.Import):
            targets = [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom):
            if n.level:
                b = base
                for _ in range(n.level - 1):
                    b = b.rpartition(".")[0]
                mod = b + ("." + n.module if n.module else "")
            else:
                mod = n.module or ""
            targets = [mod + "." + a.name for a in n.names] + [mod]
        else:
            continue
        seen = set()
        for t in targets:
            r = resolve(t)
            if r and r != m and r not in seen:
                # 'from x import y' lists both x.y and x: keep only the most specific
                seen.add(r)
        if len(seen) > 1 and not isinstance(n, ast.Import):
            seen = {s for s in seen if not any(o != s and o.startswith(s + ".") for o in seen)}
        for r in seen:
            edges.append([m, r, id(n) in top_level])

json.dump({"nodes": nodes, "edges": edges}, sys.stdout)
