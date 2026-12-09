import test from "node:test";
import assert from "node:assert/strict";
import { analyze } from "../index.js";

const NOTEPAD = "C:\\Windows\\System32\\notepad.exe";

test("real PE: notepad headers parse", () => {
  const r = analyze(NOTEPAD);
  assert.equal(r.pe32plus, true);
  assert.equal(r.machine, "0x8664");
  assert.ok(r.entryInText);
  assert.ok(r.imports > 20);
  assert.ok(r.entropy > 4 && r.entropy < 8);
});

test("non PE throws", () => {
  assert.throws(() => analyze("C:\\Windows\\win.ini"), /not PE/);
});

test("PE32 (WOW64) parses with 32-bit image base", { skip: process.arch !== "x64" }, () => {
  const r = analyze("C:\\Windows\\SysWOW64\\notepad.exe");
  assert.equal(r.pe32plus, false);
  assert.equal(r.machine, "0x14c");
  assert.equal(r.imageBase, "0x400000");
  assert.ok(r.entryInText);
});

test("large DLL parses and reports section entropy", { skip: process.arch !== "x64" }, () => {
  const r = analyze("C:\\Windows\\System32\\shell32.dll");
  assert.equal(r.pe32plus, true);
  assert.ok(r.sections >= 5);
  assert.ok(Array.isArray(r.sectionEntropy) && r.sectionEntropy.length === r.sections);
  assert.ok(r.imports > 30);
});
