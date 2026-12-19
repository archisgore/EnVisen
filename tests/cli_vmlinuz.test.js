// Headless CLI vmlinuz/bzImage support. Run: node tests/cli_vmlinuz.test.js
"use strict";
const assert = require("assert");
const { execFileSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");

const CLI = path.join(__dirname, "..", "cli", "envisen.js");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "envisen-test-"));

// Synthetic bzImage: junk setup bytes + gzip payload wrapping a real ELF.
const elf = fs.readFileSync("/bin/ls"); // small system ELF
const bzImage = Buffer.concat([
  Buffer.alloc(18356, 0x90),
  zlib.gzipSync(elf),
]);
const elfPath = path.join(tmp, "vmlinux");
const bzPath = path.join(tmp, "vmlinuz");
fs.writeFileSync(elfPath, elf);
fs.writeFileSync(bzPath, bzImage);

function run(a, b) {
  const out = execFileSync(process.execPath, [CLI, a, b], { encoding: "utf8" });
  return JSON.parse(out);
}

// Extracted kernel vs the ELF it wraps: identical gadget tables.
let m = run(bzPath, elfPath);
assert.strictEqual(m.EQI, 0, "bzImage vs wrapped ELF EQI");
assert.strictEqual(m.percentSurvived, 100, "bzImage vs wrapped ELF survived");
assert.strictEqual(m.gadgetsA, m.gadgetsB, "gadget counts match");
assert.ok(m.gadgetsA > 0, "gadgets extracted");

// Unsupported compression is detected and reported, not silently parsed.
const xzPath = path.join(tmp, "vmlinuz-xz");
fs.writeFileSync(xzPath, Buffer.concat([
  Buffer.alloc(1024, 0),
  Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]),
  Buffer.alloc(1024, 0),
]));
assert.throws(
  () => execFileSync(process.execPath, [CLI, xzPath, elfPath],
                     { encoding: "utf8", stdio: "pipe" }),
  /no extractor exists for xz/,
  "xz kernel reported unsupported");

// Non-ELF, non-kernel input errors clearly.
const junkPath = path.join(tmp, "junk");
fs.writeFileSync(junkPath, Buffer.alloc(4096, 0x41));
assert.throws(
  () => execFileSync(process.execPath, [CLI, junkPath, elfPath],
                     { encoding: "utf8", stdio: "pipe" }),
  /not an ELF binary/,
  "junk input reported");

fs.rmSync(tmp, { recursive: true, force: true });
console.log("cli_vmlinuz.test.js: all assertions passed");
