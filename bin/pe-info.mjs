#!/usr/bin/env node
import { analyze } from "../index.js";

const files = process.argv.slice(2);
if (!files.length) {
  console.error("usage: pe-info <file.exe> [more.exe ...]");
  process.exit(2);
}
let bad = 0;
for (const p of files) {
  try {
    console.log(JSON.stringify(analyze(p)));
  } catch (e) {
    bad++;
    console.error(`ERROR ${p}: ${e.message}`);
  }
}
process.exit(bad ? 1 : 0);
