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


  // ---- Graded edit-distance -------------------------------------------
  // Binary EQI pays full elimination credit for a dead gadget even if a
  // near-identical gadget survives in B (one register changed, only a
  // displacement differs). Graded credit for a dead gadget text g is
  // 1 - r(g), where r(g) = max similarity to any gadget text in B and
  // sim = 1 - Levenshtein(tokens(g), tokens(h)) / max(|g|, |h|) over
  // instruction tokens. Tokens are mnemonic + operand shape: registers
  // kept, immediates/displacements abstracted to IMM. EQI_graded <= EQI,
  // with equality iff no dead gadget has a near miss in B.

  function gadgetTokens(text, mode) {
    return text.split("; ").map(function (insn) {
      const sp = insn.indexOf(" ");
      const mnem = sp === -1 ? insn : insn.slice(0, sp);
      const ops = sp === -1 ? "" : insn.slice(sp + 1);
      if (mode === "mnemonic") return mnem;
      if (mode === "exact") return insn;
      // shape (default)
      return (mnem + " " + ops.replace(/0x[0-9a-fA-F]+|-?\d+/g, "IMM")).trim();
    });
  }

  function levenshtein(a, b) {
    if (a.length < b.length) { const t = a; a = b; b = t; }
    let prev = [];
    for (let j = 0; j <= b.length; j++) prev.push(j);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      for (let j = 1; j <= b.length; j++) {
        cur.push(Math.min(prev[j] + 1, cur[j - 1] + 1,
                          prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)));
      }
      prev = cur;
    }
    return prev[b.length];
  }

  function tokenSimilarity(tokensG, tokensH) {
    const maxLen = Math.max(tokensG.length, tokensH.length);
    if (maxLen === 0) return 1;
    return 1.0 - levenshtein(tokensG, tokensH) / maxLen;
  }

  // Residual similarity per dead unique text: nearest neighbour in B.
  // B texts are bucketed by token length; a bucket whose length alone
  // caps similarity at or below the current best is skipped.
  function gradedResiduals(deadTexts, bTexts, mode) {
    mode = mode || "shape";
    const bTokens = bTexts.map(function (h) { return gadgetTokens(h, mode); });
    const shapeSet = new Set(bTokens.map(function (t) { return t.join("\n"); }));
    const byLength = {};
    bTexts.forEach(function (h, i) {
      const len = bTokens[i].length;
      if (!byLength[len]) byLength[len] = [];
      byLength[len].push(i);
    });
    const lengths = Object.keys(byLength).map(Number);

    const res = {};
    for (const g of deadTexts) {
      const tg = gadgetTokens(g, mode);
      if (shapeSet.has(tg.join("\n"))) {
        // Shape-identical gadget exists in B (e.g. only a displacement
        // differed): residual similarity 1, zero elimination credit.
        let arg = null;
        for (let i = 0; i < bTexts.length; i++) {
          if (bTokens[i].join("\n") === tg.join("\n")) { arg = bTexts[i]; break; }
        }
        res[g] = { residual: 1.0, nearest: arg };
        continue;
      }
      let best = 0;
      let arg = null;
      // Visit lengths with highest similarity ceiling first.
      const ordered = lengths.slice().sort(function (x, y) {
        const ceil = function (len) {
          return 1 - Math.abs(len - tg.length) / Math.max(len, tg.length);
        };
        return ceil(y) - ceil(x);
      });
      for (const len of ordered) {
        const ceiling = 1 - Math.abs(len - tg.length) / Math.max(len, tg.length);
        if (ceiling <= best) break;
        for (const i of byLength[len]) {
          const sim = tokenSimilarity(tg, bTokens[i]);
          if (sim > best) { best = sim; arg = bTexts[i]; }
        }
      }
      res[g] = { residual: best, nearest: arg };
    }
    return res;
  }

  function computeGraded(prevGadgetAddrs, newGadgetAddrs, fates, metrics, mode) {
    mode = mode || "shape";
    const residuals = gradedResiduals(
      fates.deadTexts, Object.keys(newGadgetAddrs), mode);
    let creditInstances = 0;
    const residualValues = [];
    for (const g of fates.deadTexts) {
      const r = residuals[g].residual;
      residualValues.push(r);
      creditInstances += prevGadgetAddrs[g].length * (1.0 - r);
    }
    const percentDeadGraded = fates.totalA > 0
      ? (100.0 * creditInstances) / fates.totalA : 0;
    const thresholds = [0.5, 0.67, 0.8, 0.99];
    const deadWithResidualGe = {};
    for (const t of thresholds) {
      deadWithResidualGe[String(t)] =
        residualValues.filter(function (r) { return r >= t; }).length;
    }
    const nearestExamples = fates.deadTexts
      .map(function (g) {
        return { dead: g, nearestInB: residuals[g].nearest,
                 similarity: residuals[g].residual };
      })
      .sort(function (x, y) { return y.similarity - x.similarity; })
      .slice(0, 3);
    return {
      mode: mode,
      percentDeadGraded: percentDeadGraded,
      eqiGraded: percentDeadGraded + metrics.percentMovedEffectively,
      meanResidualSimilarityDead: residualValues.length
        ? residualValues.reduce((s, v) => s + v, 0) / residualValues.length
        : null,
      deadWithResidualGe: deadWithResidualGe,
      nearestDeadExamples: nearestExamples,
    };
  }

  function analyzeGadgetMaps(prevGadgetAddrs, newGadgetAddrs, options) {
    const fates = computeFates(prevGadgetAddrs, newGadgetAddrs);
    const metrics = metricsFromFates(fates);
    if (options && options.graded) {
      metrics.graded = computeGraded(
        prevGadgetAddrs, newGadgetAddrs, fates, metrics, options.gradedMode);
    }
    return metrics;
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
    computeGraded,
    gradedResiduals,
    gadgetTokens,
    gadgetMapFromList,
    populationStdDev,
  };
})();

if (typeof module !== "undefined" && module.exports) {
  module.exports = EnVisenEntropy;
}
