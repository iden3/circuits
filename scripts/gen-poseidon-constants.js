// Extracts Poseidon constants from a mdehoog/poseidon Go constants file
// (see scripts/vendor/poseidon-constants/PROVENANCE.md) into normalized JSON.
//
// Usage: node scripts/gen-poseidon-constants.js <go-file> <out.json>
//
// The Go file is a literal Strings{F, C, M, P, S}. Values are quoted hex without
// a 0x prefix and with leading zeros stripped. Output values are lowercase
// 0x-prefixed hex; C and S hold one array per t, M and P one matrix per t.
// The Go file is only read as text, never executed.
"use strict";
const fs = require("fs");

const SECTIONS = {
  C: "C: [][]string{",
  M: "M: [][][]string{",
  P: "P: [][][]string{",
  S: "S: [][]string{",
};

const toHex = (v) => "0x" + BigInt("0x" + v).toString(16);

function section(src, decl) {
  const at = src.indexOf(decl);
  if (at < 0 || src.indexOf(decl, at + 1) >= 0) {
    throw new Error(`section "${decl}" must appear exactly once`);
  }
  // Wrap so the section's own "{" is the first child and the root survives pop.
  const root = [];
  const stack = [root];
  for (let i = at + decl.length - 1; i < src.length; i++) {
    const ch = src[i];
    if (ch === "{") {
      const child = [];
      stack[stack.length - 1].push(child);
      stack.push(child);
    } else if (ch === "}") {
      stack.pop();
      if (stack.length === 1) return root[0];
    } else if (ch === '"') {
      const end = src.indexOf('"', i + 1);
      stack[stack.length - 1].push(toHex(src.slice(i + 1, end)));
      i = end;
    }
  }
  throw new Error(`unterminated section "${decl}"`);
}

function generate(goFilePath) {
  const src = fs.readFileSync(goFilePath, "utf8");
  const f = /\bF:\s*"([0-9a-fA-F]+)"/.exec(src);
  if (!f) throw new Error("field modulus F not found");
  const out = { F: toHex(f[1]) };
  for (const k of Object.keys(SECTIONS)) out[k] = section(src, SECTIONS[k]);
  // Key order as documented: F, C, S, M, P
  return { F: out.F, C: out.C, S: out.S, M: out.M, P: out.P };
}

module.exports = { generate };

if (require.main === module) {
  const [, , goFile, outFile] = process.argv;
  if (!goFile || !outFile) {
    console.error("usage: node scripts/gen-poseidon-constants.js <go-file> <out.json>");
    process.exit(1);
  }
  fs.writeFileSync(outFile, JSON.stringify(generate(goFile)) + "\n");
}
