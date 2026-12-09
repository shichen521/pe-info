import fs from "node:fs";

function u16(b, o) { return b.readUInt16LE(o); }
function u32(b, o) { return b.readUInt32LE(o); }
function entropy(buf) {
  const freq = new Array(256).fill(0);
  for (const x of buf) freq[x]++;
  let e = 0;
  for (const c of freq) if (c) { const p = c / buf.length; e -= p * Math.log2(p); }
  return e;
}

/**
 * Static PE (Portable Executable) header inspector.
 * @param {string} path path to a file
 * @returns {object} parsed features (no execution)
 */
export function analyze(path) {
  const b = fs.readFileSync(path);
  if (b.length < 0x40 || b.toString("ascii", 0, 2) !== "MZ") throw new Error("not PE: no MZ");
  const peOff = u32(b, 0x3c);
  if (peOff + 24 > b.length || b.readUInt32LE(peOff) !== 0x00004550) throw new Error("not PE: bad PE sig");
  const coff = peOff + 4;
  const machine = u16(b, coff);
  const nsec = u16(b, coff + 2);
  const optSize = u16(b, coff + 16);
  const opt = coff + 20;
  const magic = u16(b, opt);
  const pe32plus = magic === 0x20b;
  const entry = u32(b, opt + 16);
  const imageBase = pe32plus ? Number(b.readBigUInt64LE(opt + 24)) : u32(b, opt + 28);
  const sections = [];
  const secTab = opt + optSize;
  for (let i = 0; i < nsec; i++) {
    const s = secTab + i * 40;
    if (s + 40 > b.length) break;
    const name = b.toString("ascii", s, s + 8).replace(/\0+$/, "");
    sections.push({
      name,
      vsize: u32(b, s + 8),
      vaddr: u32(b, s + 12),
      rawSize: u32(b, s + 16),
      rawPtr: u32(b, s + 20),
      chars: u32(b, s + 36),
    });
  }
  const imports = [];
  const ddOff = opt + (pe32plus ? 112 : 96);
  const impRva = u32(b, ddOff + 8);
  if (impRva) {
    const rvaToOff = (rva) => {
      for (const s of sections) if (rva >= s.vaddr && rva < s.vaddr + Math.max(s.vsize, s.rawSize)) return rva - s.vaddr + s.rawPtr;
      return -1;
    };
    let o = rvaToOff(impRva);
    while (o > 0 && o + 16 < b.length && u32(b, o + 12)) {
      const nameRva = u32(b, o + 12);
      const no = rvaToOff(nameRva);
      if (no < 0) break;
      let end = no; while (end < b.length && b[end] !== 0) end++;
      imports.push(b.toString("ascii", no, end));
      o += 20;
    }
  }
  const sec = sections.find((s) => s.name === ".text") || sections[0];
  for (const s of sections) {
    const raw = b.subarray(s.rawPtr, Math.min(b.length, s.rawPtr + s.rawSize));
    s.entropy = raw.length ? Number(entropy(raw).toFixed(2)) : 0;
  }
  const text = b.toString("latin1");
  const strs = text.match(/[\x20-\x7e]{5,}/g) || [];
  return {
    file: path,
    size: b.length,
    pe32plus,
    machine: "0x" + machine.toString(16),
    sections: nsec,
    entry,
    imageBase: "0x" + imageBase.toString(16),
    text: sec ? { name: sec.name, vaddr: sec.vaddr, vsize: sec.vsize } : null,
    entryInText: sec ? entry >= sec.vaddr && entry < sec.vaddr + sec.vsize : false,
    imports: imports.length,
    dlls: imports.slice(0, 8),
    entropy: Number(entropy(b).toFixed(3)),
    sectionEntropy: sections.map((s) => ({ name: s.name, entropy: s.entropy })),
    strings: strs.length,
    sampleStrings: strs.slice(0, 5),
  };
}
