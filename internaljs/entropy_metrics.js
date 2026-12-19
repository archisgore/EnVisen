// Canonical Entropy Quality Index (EQI) computation.
//
// Shared by the browser UI and the headless Node CLI so both report
// identical numbers. Definitions (see docs/entropy-index.md):
//
//   Universe = gadget *instances in A* (the original binary an attacker
//   prepared against). Each A instance is exactly one of:
//     dead     - gadget text absent from B
//     survived - same text at the same address in B
//     moved    - same text in B, only at other addresses
//   Hence %dead + %moved + %survived = 100, one denominator, one unit.
//   Gadgets new in B are reported separately; they are not in the
//   denominator (they were never available to an A-prepared attack).
//
//   Move offset for a moved A instance at address a:
//     delta = a - b*, b* = nearest address in B with identical text.
//   c(delta) = bucket counts, M = moved instances, K = distinct offsets.
//   Movement quality MQ = (K/M) * 100 * (1 - sigma(c)/max c),
//   population sigma. MQ is in [0, 100].
//
//   EQI(A,B) = %dead + %moved * MQ/100, in [0, 100].
//   (Historical bug: MQ was added in full, without the %moved factor,
//   so EQI could exceed 100.)
//
//   Shannon H of c(delta), in bits, is reported alongside EQI:
//   ASLR (single shared offset) gives K=1, H=0; the ideal of a distinct
//   uniformly-distributed offset per moved gadget gives H=log2(M).
//
// Gadget maps are {gadgetText: [address, ...]} with numeric addresses.

const EnVisenEntropy = (function () {
  "use strict";

  function nearestAddress(addrs, addr) {
    let best = null;
    let bestDist = Infinity;
    for (const candidate of addrs) {
      const dist = Math.abs(candidate - addr);
      if (dist < bestDist) {
        bestDist = dist;
        best = candidate;
      }
    }
    return best;
  }

  // Canonical fate classification of every A instance against B.
  function computeFates(prevGadgetAddrs, newGadgetAddrs) {
    const offsetCounts = {}; // delta -> moved instance count
    let dead = 0;
    let survived = 0;
    let moved = 0;
    let totalA = 0;
    const deadTexts = [];

    for (const text of Object.keys(prevGadgetAddrs)) {
      const addrsA = prevGadgetAddrs[text];
      totalA += addrsA.length;
      const addrsB = newGadgetAddrs[text];
      if (!addrsB || addrsB.length === 0) {
        dead += addrsA.length;
        deadTexts.push(text);
        continue;
      }
      const setB = new Set(addrsB);
      for (const a of addrsA) {
        if (setB.has(a)) {
          survived++;
        } else {
          moved++;
          const delta = a - nearestAddress(addrsB, a);
          offsetCounts[delta] = (offsetCounts[delta] || 0) + 1;
        }
      }
    }

    let newInstances = 0;
    let totalB = 0;
    for (const text of Object.keys(newGadgetAddrs)) {
      totalB += newGadgetAddrs[text].length;
      if (!(text in prevGadgetAddrs)) {
        newInstances += newGadgetAddrs[text].length;
      }
    }

    return {
      offsetCounts,
      deadTexts,
      deadInstances: dead,
      survivedInstances: survived,
      movedInstances: moved,
      newInstances,
      totalA,
      totalB,
    };
  }

  function populationStdDev(values) {
    if (values.length === 0) return 0;
    const mean = values.reduce((s, v) => s + v, 0) / values.length;
    const variance =
      values.reduce((s, v) => s + (v - mean) * (v - mean), 0) / values.length;
    return Math.sqrt(variance);
  }

  // Metrics from canonical fate counts + offset distribution.
  function metricsFromFates(fates) {
    const totalA = fates.totalA;
    const pct = (n) => (totalA > 0 ? (100.0 * n) / totalA : 0);
    const percentDead = pct(fates.deadInstances);
    const percentMoved = pct(fates.movedInstances);
    const percentSurvived = pct(fates.survivedInstances);

    const counts = Object.values(fates.offsetCounts);
    const M = fates.movedInstances;
    const K = counts.length;
    let scaledSd = 0;
    let movementQuality = 0;
    let shannonH = 0;
    if (M > 0 && K > 0) {
      scaledSd = populationStdDev(counts) / Math.max.apply(null, counts);
      movementQuality = ((K * 100.0) / M) * (1.0 - scaledSd);
      for (const c of counts) {
        const p = c / M;
        shannonH -= p * Math.log2(p);
      }
      if (shannonH === 0) shannonH = 0; // avoid -0
    }

    const percentMovedEffectively = (percentMoved * movementQuality) / 100.0;
    const eqi = percentDead + percentMovedEffectively;

    return {
      instancesInA: totalA,
      instancesInB: fates.totalB,
      deadInstances: fates.deadInstances,
      movedInstances: fates.movedInstances,
      survivedInstances: fates.survivedInstances,
      newInstances: fates.newInstances,
      percentDead,
      percentMoved,
      percentSurvived,
      percentMovedEffectively,
      percentMovedIneffectively: percentMoved - percentMovedEffectively,
      distinctOffsetsK: K,
      scaledSd,
      movementQuality,
      eqi,
      shannonHBits: shannonH,
      maxHBits: M > 1 ? Math.log2(M) : 0,
      offsetCounts: fates.offsetCounts,
    };
  }

  function analyzeGadgetMaps(prevGadgetAddrs, newGadgetAddrs) {
    return metricsFromFates(computeFates(prevGadgetAddrs, newGadgetAddrs));
  }

  // {gadgetText: [addr,...]} from [{vaddr, gadget, type}, ...].
  // vaddr may be a hex string (browser pipeline) or a number.
  function gadgetMapFromList(gadgets) {
    const map = {};
    for (const g of gadgets) {
      const addr =
        typeof g.vaddr === "number" ? g.vaddr : parseInt(g.vaddr, 16);
      if (!map[g.gadget]) map[g.gadget] = [];
      map[g.gadget].push(addr);
    }
    return map;
  }

  return {
    computeFates,
    metricsFromFates,
    analyzeGadgetMaps,
    gadgetMapFromList,
    populationStdDev,
  };
})();

if (typeof module !== "undefined" && module.exports) {
  module.exports = EnVisenEntropy;
}
