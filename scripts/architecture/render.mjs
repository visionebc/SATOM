// usage: node render.mjs DIR  -> renders every DIR/*.dot to DIR/*.svg
import { Graphviz } from "@hpcc-js/wasm-graphviz";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const dir = process.argv[2];
const gv = await Graphviz.load();
for (const f of readdirSync(dir).filter((f) => f.endsWith(".dot"))) {
  const svg = gv.dot(readFileSync(join(dir, f), "utf8"));
  writeFileSync(join(dir, f.replace(/\.dot$/, ".svg")), svg);
  console.log(f, svg.length);
}
