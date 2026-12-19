// Canonical EQI verification. Run: node tests/entropy_metrics.test.js
"use strict";
const assert = require("assert");
const E = require("../internaljs/entropy_metrics.js");

function approx(actual, expected, eps, msg) {
  assert.ok(Math.abs(actual - expected) <= (eps || 1e-9),
            `${msg}: expected ${expected}, got ${actual}`);
}

// Anchor: identical binaries -> EQI 0, H 0, all survived.
let m = E.analyzeGadgetMaps({a:[0],b:[16],c:[32]}, {a:[0],b:[16],c:[32]});
approx(m.eqi, 0, 1e-9, "identical EQI");
approx(m.shannonHBits, 0, 1e-9, "identical H");
approx(m.percentSurvived, 100, 1e-9, "identical survived");

// Anchor: no shared gadgets -> EQI 100.
m = E.analyzeGadgetMaps({a:[0],b:[16]}, {x:[0],y:[16]});
approx(m.eqi, 100, 1e-9, "all dead EQI");
approx(m.percentDead, 100, 1e-9, "all dead %");

// Anchor: ASLR single shared offset -> K=1, H=0, EQI = 100/M.
const A = {}, B = {};
for (let i = 0; i < 100; i++) { A["g"+i] = [i*16]; B["g"+i] = [i*16 + 0x10000]; }
m = E.analyzeGadgetMaps(A, B);
assert.strictEqual(m.distinctOffsetsK, 1, "ASLR K");
approx(m.shannonHBits, 0, 1e-9, "ASLR H");
approx(m.eqi, 1, 1e-9, "ASLR EQI = 100/M");

// Anchor: ideal distinct uniform offsets, all moved -> EQI 100, H=log2(M).
const A2 = {}, B2 = {};
for (let i = 0; i < 100; i++) { A2["g"+i] = [100000 + i*16]; B2["g"+i] = [100000 + i*16 - (i+1)]; }
m = E.analyzeGadgetMaps(A2, B2);
assert.strictEqual(m.distinctOffsetsK, 100, "ideal K");
approx(m.eqi, 100, 1e-9, "ideal EQI");
approx(m.shannonHBits, Math.log2(100), 1e-9, "ideal H");

// Regression: historical bug paid MQ in full and could exceed 100
// (legacy pilot value 183.3). Canonical EQI must stay in [0,100] and
// %dead+%moved+%survived must equal 100 with new gadgets excluded.
m = E.analyzeGadgetMaps(
  {a:[0], b:[16], c:[32], d:[48]},
  {a:[0], b:[100], c:[200], e:[300], f:[400], g:[500]});
approx(m.percentDead + m.percentMoved + m.percentSurvived, 100, 1e-9, "fates sum");
assert.ok(m.eqi >= 0 && m.eqi <= 100, "EQI bounded, got " + m.eqi);
assert.strictEqual(m.newInstances, 3, "new counted separately");

// Mixed fates, hand-checked: A=4 instances: 1 dead, 1 survived, 2 moved
// with distinct offsets -> MQ=(2/2)*100*(1-0)=100, EQI=25+50=75, H=1.
m = E.analyzeGadgetMaps({a:[0],b:[16],c:[32],d:[48]}, {a:[0],b:[116],c:[232]});
approx(m.eqi, 75, 1e-9, "mixed EQI");
approx(m.shannonHBits, 1, 1e-9, "mixed H");

// Empty A must not produce NaN.
m = E.analyzeGadgetMaps({}, {a:[0]});
assert.ok(Number.isFinite(m.eqi), "empty A finite EQI");

console.log("entropy_metrics: all tests passed");
