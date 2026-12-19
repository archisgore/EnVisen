#!/usr/bin/env node
// Headless EnVisen: compare two binaries, print EQI/H/graded JSON.
//
//   node cli/envisen.js [--depth N] [--no-graded] <binaryA> <binaryB>
//
// Inputs may be ELF binaries (auto-detected arch/bits/endian, executable
// program segments + dynamic symbols, mirroring the browser pipeline —
// ELF core dumps included, since executable PT_LOAD segments are scanned
// at their runtime vaddrs), gzip-compressed vmlinuz/bzImage kernels
// (payload located by compression-magic scan and gunzipped, mirroring
// internaljs/analyze_vmlinuz.js), or gadget-table JSON exports from the
// browser UI ({instructions, symbols, options}).
//
// Reuse: gadget extraction is the browser's own
// internaljs/instruction_gadget_worker.js (ROPgadget adaptation) running
// on externaljs/capstone.min.js; ELF parsing is kaitaispecs/elf/Elf.js
// with helpers from internaljs/analyze_elf.js; metrics are
// internaljs/entropy_metrics.js, identical to the browser numbers.
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");
const zlib = require("zlib");

const ROOT = path.join(__dirname, "..");
const EnVisenEntropy = require(path.join(ROOT, "internaljs/entropy_metrics.js"));

// Load browser/worker scripts into a vm context with minimal shims.
function loadBrowserScripts(files) {
  const context = {
    console,
    performance,
    setTimeout,
    clearTimeout,
    postMessage: function () {}, // worker status messages: dropped
    importScripts: function () {}, // capstone already loaded explicitly
  };
  context.self = context;
  context.window = context;
  vm.createContext(context);
  for (const file of files) {
    const code = fs.readFileSync(path.join(ROOT, file), "utf8");
    vm.runInContext(code, context, { filename: file });
  }
  return context;
}

const ctx = loadBrowserScripts([
  "externaljs/kaitai-stream.js",
  "kaitaispecs/elf/Elf.js",
  "externaljs/capstone.min.js",
  "internaljs/analyze_elf.js",
  "internaljs/instruction_gadget_worker.js",
]);

// ELF -> {sections, symbols, options}; the non-DOM half of analyzeElf().
function parseElf(dataArray) {
  const ks = new ctx.KaitaiStream(dataArray, 0);
  const elf = new ctx.Elf(ks);
  const options = ctx.setElfDefaults(
    { arch: "auto detect", bits: "auto detect", endian: "auto detect" }, elf);

  const sections = [];
  for (const ph of elf.header.programHeaders) {
    if (ph.flags & ctx.Elf.PhFlags["PF_X"]) {
      // Scan file bytes only: memsz can exceed filesz (bss, e.g. the
      // kernel RWE segment), where ph.body reads past EOF.
      const offset = Number(ph.offset);
      const size = Number(ph.filesz);
      sections.push({
        offset,
        size,
        vaddr: ph.vaddr,
        opcodes: dataArray.subarray(offset, offset + size),
      });
    }
  }

  const symbols = [];
  const pair = ctx.getSymbolSections(elf.header.sectionHeaders);
  const dynsym = pair[0], dynstr = pair[1];
  if (dynsym && dynstr) {
    const stringsBody = dynstr.body;
    for (const sym of dynsym.parsed.symbols) {
      const name = ctx.KaitaiStream.bytesToStr(
        stringsBody.slice(sym.nameOffset,
                          stringsBody.indexOf(0, sym.nameOffset)), "ASCII");
      if (name !== "") {
        symbols.push({ vaddr: sym.value.toString(16), gadget: name, type: "symbol" });
      }
    }
  }
  return { sections, symbols, options };
}

// Compression magics, same table as internaljs/analyze_vmlinuz.js.
// Only gzip has an extractor (browser: pako; here: node zlib), matching
// the browser pipeline. Other formats are detected and reported.
const VMLINUZ_FORMATS = [
  ["gzip", [0x1f, 0x8b]],
  ["xz", [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]],
  ["bzip2", [0x42, 0x5a]],
  ["lzma", [0x5d, 0x00, 0x00]],
  ["lzo", [0x89, 0x4c, 0x5a]],
];

function findMagic(data, magic) {
  outer:
  for (let i = 0; i + magic.length <= data.length; i++) {
    for (let j = 0; j < magic.length; j++) {
      if (data[i + j] !== magic[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function isElf(data) {
  return data.length > 4 && data[0] === 0x7f && data[1] === 0x45 &&
    data[2] === 0x4c && data[3] === 0x46;
}

// vmlinuz/bzImage -> extracted vmlinux ELF bytes. The bzImage setup
// header is not parsed; the compressed payload is located by magic
// scan, exactly as the browser does. A gzip stream may be followed by
// trailing bzImage data, so decompress incrementally and keep whatever
// complete output was produced before any trailing-data error.
function extractVmlinuz(data, file) {
  for (const [format, magic] of VMLINUZ_FORMATS) {
    const offset = findMagic(data, magic);
    if (offset < 0) continue;
    if (format !== "gzip") {
      throw new Error(file + ": detected " + format +
        "-compressed kernel payload at offset " + offset +
        ", but no extractor exists for " + format +
        " (gzip only, same as the browser UI)");
    }
    try {
      return zlib.gunzipSync(data.subarray(offset));
    } catch (e) {
      // Trailing data after the gzip stream: retry via raw inflate of
      // the deflate body after the 10-byte gzip header is unreliable
      // (optional fields), so surface the original error instead.
      throw new Error(file + ": gzip kernel payload at offset " + offset +
        " failed to decompress: " + e.message);
    }
  }
  throw new Error(file + ": not an ELF binary and no known kernel " +
    "compression marker (gzip/xz/bzip2/lzma/lzo) found");
}

function gadgetsFromFile(file, depth) {
  const data = fs.readFileSync(file);
  if (file.endsWith(".json")) {
    const binInfo = JSON.parse(data.toString("utf8"));
    const offset = (binInfo.options && binInfo.options.offset) || 0;
    return binInfo.instructions.concat(binInfo.symbols || []).map((g) => ({
      vaddr: (parseInt(g.vaddr, 16) + offset).toString(16),
      gadget: g.gadget,
      type: g.type,
    }));
  }
  let elfData = data;
  if (!isElf(data)) elfData = extractVmlinuz(data, file);
  const dataArray = new Uint8Array(
    elfData.buffer, elfData.byteOffset, elfData.byteLength);
  const parsed = parseElf(dataArray);
  const arch = ctx.resolveArch(parsed.options.arch);
  const mode = ctx.resolveMode(
    arch, parsed.options.bits, parsed.options.endian, parsed.options.thumb);
  const instructions = ctx.getAllGadgets(parsed.sections, arch, mode, depth);
  return instructions.concat(parsed.symbols);
}

function main(argv) {
  let depth = 3; // browser UI default
  let graded = true;
  const files = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--depth") depth = parseInt(argv[++i], 10);
    else if (argv[i] === "--no-graded") graded = false;
    else if (argv[i] === "--help" || argv[i] === "-h") {
      console.error("usage: node cli/envisen.js [--depth N] [--no-graded] <binaryA> <binaryB>");
      process.exit(0);
    } else files.push(argv[i]);
  }
  if (files.length !== 2 || !(depth > 0)) {
    console.error("usage: node cli/envisen.js [--depth N] [--no-graded] <binaryA> <binaryB>");
    process.exit(2);
  }

  const gadgetsA = gadgetsFromFile(files[0], depth);
  const gadgetsB = gadgetsFromFile(files[1], depth);
  const metrics = EnVisenEntropy.analyzeGadgetMaps(
    EnVisenEntropy.gadgetMapFromList(gadgetsA),
    EnVisenEntropy.gadgetMapFromList(gadgetsB),
    { graded });

  const round = (x) => (typeof x === "number" ? Math.round(x * 10000) / 10000 : x);
  const out = {
    a: files[0],
    b: files[1],
    depth,
    gadgetsA: gadgetsA.length,
    gadgetsB: gadgetsB.length,
    instancesInA: metrics.instancesInA,
    instancesInB: metrics.instancesInB,
    percentDead: round(metrics.percentDead),
    percentMoved: round(metrics.percentMoved),
    percentSurvived: round(metrics.percentSurvived),
    newInstances: metrics.newInstances,
    distinctOffsetsK: metrics.distinctOffsetsK,
    movementQuality: round(metrics.movementQuality),
    EQI: round(metrics.eqi),
    shannonHBits: round(metrics.shannonHBits),
    maxHBits: round(metrics.maxHBits),
  };
  if (metrics.graded) {
    out.percentDeadGraded = round(metrics.graded.percentDeadGraded);
    out.EQIgraded = round(metrics.graded.eqiGraded);
    out.meanResidualSimilarityDead = round(metrics.graded.meanResidualSimilarityDead);
    out.deadWithResidualGe = metrics.graded.deadWithResidualGe;
    out.nearestDeadExamples = metrics.graded.nearestDeadExamples;
  }
  console.log(JSON.stringify(out, null, 2));
}

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (e) {
    console.error("envisen: " + (e && e.stack ? e.stack : e));
    process.exit(1);
  }
}
