// Entropy Quality Index is a function of a few things. Described
// in detail under docs.

function displayEntropyAnalysis(prevGadgetAddrs, newGadgetAddrs, reporter) {
  reporter.updateStatus("Computing Entropy Index now...");

  // Canonical metrics: universe = gadget instances in A (see
  // internaljs/entropy_metrics.js and docs/entropy-index.md).
  const metrics = EnVisenEntropy.analyzeGadgetMaps(prevGadgetAddrs, newGadgetAddrs, {graded: true});
  const offsetCounts = metrics.offsetCounts;
  const percentDead = metrics.percentDead;
  const percentSurvived = metrics.percentSurvived;
  const percentMoved = metrics.percentMoved;
  const percentMovedEffectively = metrics.percentMovedEffectively;
  const eqi = metrics.eqi;

  reporter.updateStatus("==> Gadget instances in A: " + metrics.instancesInA);
  reporter.updateStatus("==> Number of new gadgets in B: " + metrics.newInstances);
  reporter.updateStatus("==> Percentage of dead gadgets: " + percentDead);
  reporter.updateStatus("==> Percentage of surviving gadgets: " + percentSurvived);
  reporter.updateStatus("==> Percentage of moved gadgets: " + percentMoved);
  reporter.updateStatus("==> Number of offsets gadgets moved to: " + metrics.distinctOffsetsK);
  reporter.updateStatus("==> Scaled Standard Deviation of move bucket counts: " + metrics.scaledSd);
  reporter.updateStatus("==> Movement Quality (MQ): " + metrics.movementQuality);
  reporter.updateStatus("Entropy Quality Index: " + eqi);
  reporter.updateStatus("Graded EQI (edit-distance): " + metrics.graded.eqiGraded);
  reporter.updateStatus("Shannon H of move offsets (bits): " + metrics.shannonHBits +
                        " of max " + metrics.maxHBits);
  reporter.updateStatus("Displaying analysis popover");

  const movedKeys = Object.keys(offsetCounts).map(function(k) { return parseInt(k, 10); });
  movedKeys.sort(function(a, b) {return a-b;});
  const minOffset = movedKeys.length ? movedKeys[0] : 0;
  const maxOffset = movedKeys.length ? movedKeys[movedKeys.length-1] : 0;

  const startHistTime = performance.now();
  const [histLabels, histData] = movedKeys.length
    ? computeHistogram(offsetCounts, movedKeys, minOffset, maxOffset, 20)
    : [[], []];
  const endHistTime = performance.now();
  reporter.updateStatus("Time to compute Histogram: " + (endHistTime - startHistTime));

  picoModal({
      content: '<div id="entropyAnalysisContainer"/>',
      closeButton: false
  }).afterShow(function() {

    const analysisHtml = $("#entropyAnalysisContainer");
    analysisHtml.append('<center><span>Overall Entropy Quality Index: <b>' + eqi.toFixed(2) + '</b>' +
      ' &nbsp; Graded EQI: <b>' + metrics.graded.eqiGraded.toFixed(2) + '</b>' +
      ' &nbsp; Shannon H: <b>' + metrics.shannonHBits.toFixed(3) + ' bits</b>' +
      ' (max ' + metrics.maxHBits.toFixed(3) + ')</span></center><br/>');
    const gadgetDistCanvas = $('<canvas class="chartCanvas" width="300" height="300"/>');
    analysisHtml.append(gadgetDistCanvas);
    const gadgetHistCanvas = $('<canvas class="chartCanvas" width="300" height="300"/>');
    analysisHtml.append(gadgetHistCanvas);
    const save = $('<br/><a href="#" class="save">Save offset counts as JSON</a>');
    analysisHtml.append(save);
    const resetZoom = $('<input type="button" class="save" value="Reset Table Zoom"/><br/>');
    analysisHtml.append(resetZoom);

    save.click(function() {
        saveAs(new Blob([JSON.stringify(metrics, null, 2)], {type: "application/json"})
      		, "offsetCounts.json");
    })

    const survivedColor = "#de2629",
          movedIneffectivelyColor = "#d8a24b",
          movedEffectivelyColor = "#e5d65c",
          deadColor = "#39c44d";

    const survivedLabel = "Survived",
          movedIneffectivelyLabel = "Moved Ineffectively",
          movedEffectivelyLabel = "Moved Effectively",
          deadLabel = "Dead";

    var gadgetDistCanvasCtx = gadgetDistCanvas.get(0).getContext('2d');
    // Draw basic survival pie chart
    const gadgetDistChart = new Chart(gadgetDistCanvasCtx, {
      type: 'pie',
      options: {
        legend: { position: "bottom" },
        title: {
          display: true,
          text: 'Gadget Fate'
        },
        responsive: false,
        maintainAspectRatio: false,
      },
      data: {
        labels: [deadLabel, movedEffectivelyLabel, movedIneffectivelyLabel, survivedLabel],
        datasets: [{
          data: [percentDead, percentMovedEffectively, percentMoved - percentMovedEffectively, percentSurvived],
          backgroundColor: [deadColor, movedEffectivelyColor, movedIneffectivelyColor, survivedColor]
        }],
      }
    });

    var gadgetHistCanvasCtx = gadgetHistCanvas.get(0).getContext('2d');
    // Draw movement histogram bar chart
    const gadgetHistChart = new Chart(gadgetHistCanvasCtx, {
        type: 'bar',
        options: {
          legend: { display: false },
          title: {
            display: true,
            text: 'Distribution by move offsets'
          },
          responsive: false,
          maintainAspectRatio: false,
          scales: {
               xAxes: [{
                   ticks: {
                       display: false
                   }
               }]
           },
          pan: {
              enabled: true,
              mode: 'x',
              rangeMin: {
                  x: minOffset,
              },
              rangeMax: {
                  x: maxOffset,
              }
          },
          zoom: {
              enabled: true,
              drag: true,
              mode: 'x',
              rangeMin: {
                  x: minOffset,
              },
              rangeMax: {
                  x: maxOffset,
              }
          }
         },
         data: {
           labels: histLabels,
           datasets: [{
             fill: true,
             data: histData,
             backgroundColor:  movedEffectivelyColor,
             borderColor: movedIneffectivelyColor
           }]
         }
    });

    resetZoom.click(function() {
        gadgetHistChart.resetZoom();
    });

  }).afterClose(function () {
    $("#entropyAnalysisContainer").remove();
  }).show();
}


function standardDeviation(data, keys) {
  var mean = 0, variance = 0, deviation = 0;
  const t = keys.length;
  if (t === 0) return 0;
  for(var m, s = 0, l = t; l--; s += data[keys[l]]);
  for(m = mean = s / t, l = t, s = 0; l--; s += Math.pow(data[keys[l]] - m, 2));
  const stdDeviation = Math.sqrt(s / t);
  return stdDeviation;
}

function computeHistogram(data, sortedKeys, minKey, maxKey, numBuckets) {
  const keysInRange = filterKeysInRange(sortedKeys, minKey, maxKey);
  const histLabels = [];
  const histData = [];

  if (maxKey - minKey <= numBuckets) {
    numBuckets = maxKey - minKey + 1;
  }

  const rangePerBucket = (maxKey - minKey) / numBuckets;


  for (let i = 0; i < numBuckets; i++) {
    const bucketMin = minKey + (i * rangePerBucket);
    const bucketMax = (i == numBuckets-1)?
                      maxKey:
                      minKey + ((i+1) * rangePerBucket);

    const [bucketLabel, bucketData] = computeBucket(data, keysInRange, bucketMin, bucketMax);
    histLabels.push(bucketLabel);
    histData.push(bucketData);
  }

  return [histLabels, histData];
}

function computeBucket(data, sortedKeys, bucketMin, bucketMax) {
  const keysInRange = filterKeysInRange(sortedKeys, bucketMin, bucketMax);
  let collector = 0;
  for (let li in keysInRange) {
    collector += data[keysInRange[li]];
  }
  let bucketLabel = Math.round(bucketMin);
  if (Math.round(bucketMin) != Math.round(bucketMax)) {
    bucketLabel += " to " + Math.round(bucketMax);
  }

  return [bucketLabel, collector];
}

function filterKeysInRange(keys, min, max) {
  const keysInRange = [];
  for (let ki in keys) {
    const key = keys[ki];
    if (key >= min && key <= max) {
      keysInRange.push(key);
    }

    if (key > max) {
      break; //No need to loop after we've crossed the range
    }
  }

  return keysInRange;
}


// Run from browser console to exercise code paths in this.
function testAnalysis() {
  const prev = { "pop rax ; ret": [0x1000], "pop rbx ; ret": [0x2000],
                 "xor eax, eax ; ret": [0x3000] };
  const next = { "pop rax ; ret": [0x1000], "pop rbx ; ret": [0x2100],
                 "inc ecx ; ret": [0x4000] };
  const reporter = { updateStatus: function() {} };
  displayEntropyAnalysis(prev, next, reporter);
}
