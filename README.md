# @wonzt/pe-info

Static PE header inspector — prints one JSON line per file. **Reads bytes only; never executes the target.**

## Install

```bash
npm i -g @wonzt/pe-info
```

## Usage

```bash
pe-info C:\Windows\System32\notepad.exe
pe-info a.exe b.dll | jq .entropy
```

Or as a library:

```js
import { analyze } from "@wonzt/pe-info";
const r = analyze("notepad.exe");
// r.machine, r.entry, r.entryInText, r.imports, r.dlls, r.entropy, r.sectionEntropy...
```

## Output fields

| field | meaning |
|---|---|
| `pe32plus` | true for PE32+ (x64), false for PE32 |
| `machine` | COFF machine id, e.g. `0x8664` |
| `sections` | number of sections |
| `entry` | entry RVA |
| `entryInText` | entry falls inside `.text` (sanity/tamper hint) |
| `imports` / `dlls` | imported DLL count / first 8 names |
| `entropy` | whole-file Shannon entropy (0–8) |
| `sectionEntropy` | per-section entropy — packed sections often > 7.0 |
| `strings` | count of printable ASCII runs ≥ 5 |
| `sampleStrings` | first 5 strings |

## Limits

- Parses headers, section table and import descriptors only; no relocations, resources, signatures or disassembly.
- Malformed files throw `not PE: ...`; the CLI prints `ERROR <path>: ...` and exits 1.
- A high `.text` entropy or `entryInText: false` is a hint, not proof of packing.

## Verify

```bash
npm test
```
