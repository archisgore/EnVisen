#!/usr/bin/env node
// Headless EnVisen: compare two binaries, print EQI/H/graded JSON.
//
//   node cli/envisen.js [--depth N] [--no-graded] <binaryA> <binaryB>
//
// Inputs may be ELF binaries (auto-detected arch/bits/endian, executable
// program segments + dynamic symbols, mirroring the browser pipeline) or
// gadget-table JSON exports from the browser UI
// ({instructions, symbols, options}).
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
      sections.push({
        offset: ph.offset,
        size: ph.memsz,
        vaddr: ph.vaddr,
        opcodes: ph.body,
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
  const dataArray = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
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
