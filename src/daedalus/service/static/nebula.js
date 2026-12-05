/* Dae-Wings · 记忆星云 — 2D Orthographic Radio-Continuum Inspired Data Observatory.
 *
 * Visual model:
 * - Synthesizes a deterministic 2D floating-point continuum emission field (`Float32Array`)
 *   from real local memory nodes (temperature, importance, pinned/verified/tainted state)
 *   and real edges (origin, evolution, semantic).
 * - Renders PSF-softened asymmetric bright cores, discontinuous noise-gated filaments,
 *   local cavities, and low-SNR diffused outer skirts dissolving into near-black floor.
 * - Logarithmic brightness stretch + restrained deep-indigo -> slate-blue -> pale grey-white
 *   -> rare warm-white LUT, with live black/white cut range and Marching Squares iso-contours
 *   on the selected cluster.
 * - Default completely still: zero auto-orbit, zero twinkle, zero breathing glow, zero idle rAF.
 * - Strictly honest: labeled "记忆数据模拟观测图" & "相对信号强度", zero fabricated astronomy units.
 */
(function (root) {
  "use strict";

  var WORLD_HALF_W = 860;
  var WORLD_HALF_H = 540;
  var FIELD_W = 360;
  var FIELD_H = 226;
  var LOG_GAIN = 14.0;

  var LUT_STOPS = [
    [0.0, 5, 7, 12],
    [0.18, 12, 18, 35],
    [0.4, 27, 42, 74],
    [0.6, 61, 87, 122],
    [0.78, 135, 160, 188],
    [0.91, 214, 223, 233],
    [0.97, 242, 240, 233],
    [1.0, 255, 246, 230],
  ];

  function esc(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function clamp(v, lo, hi) {
    return v < lo ? lo : v > hi ? hi : v;
  }

  function smoothstep(edge0, edge1, x) {
    var t = clamp((x - edge0) / Math.max(1e-6, edge1 - edge0), 0, 1);
    return t * t * (3 - 2 * t);
  }

  function easeOutQuart(t) {
    var c = clamp(Number(t) || 0, 0, 1);
    return 1 - Math.pow(1 - c, 4);
  }

  function hashStr(str) {
    var s = String(str || "");
    var h = 2166136261 >>> 0;
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return h >>> 0;
  }

  function hash01(str) {
    return (hashStr(str) % 1000003) / 1000003;
  }

  function hash2D(ix, iy) {
    var n = Math.imul(ix, 374761393) + Math.imul(iy, 668265263);
    n = (n ^ (n >>> 13)) >>> 0;
    n = Math.imul(n, 1274126177) >>> 0;
    return ((n ^ (n >>> 16)) >>> 0) / 4294967295;
  }

  function valueNoise2D(x, y) {
    var ix = Math.floor(x);
    var iy = Math.floor(y);
    var fx = x - ix;
    var fy = y - iy;
    var ux = fx * fx * (3 - 2 * fx);
    var uy = fy * fy * (3 - 2 * fy);
    var a = hash2D(ix, iy);
    var b = hash2D(ix + 1, iy);
    var c = hash2D(ix, iy + 1);
    var d = hash2D(ix + 1, iy + 1);
    return a + (b - a) * ux + (c - a) * uy + (a - b - c + d) * ux * uy;
  }

  function fbm2D(x, y, octaves) {
    var count = octaves || 4;
    var sum = 0;
    var amp = 0.52;
    var freq = 1;
    var norm = 0;
    for (var i = 0; i < count; i++) {
      sum += valueNoise2D(x * freq, y * freq) * amp;
      norm += amp;
      freq *= 2.04;
      amp *= 0.5;
    }
    return sum / (norm || 1);
  }

  function layerLabel(layer) {
    var map = {
      semantic: "背景事实",
      procedural: "工作习惯",
      episodic: "经历记录",
      working: "临时草稿",
    };
    return map[layer] || layer || "记忆";
  }

  function edgeKindLabel(kind) {
    var map = {
      origin: "来源任务",
      evolution: "认知演化",
      semantic: "语义关联",
      co_domain: "同域信号",
    };
    return map[kind] || kind || "关联";
  }

  function tempBandLabel(band) {
    if (band === "hot") return "高亮核";
    if (band === "warm") return "中信号";
    return "弱外围";
  }

  function logStretch(val, minCut, maxCut, gain) {
    var lo = typeof minCut === "number" ? minCut : 0.03;
    var hi = typeof maxCut === "number" ? maxCut : 0.98;
    var g = typeof gain === "number" && gain > 0 ? gain : LOG_GAIN;
    var norm = clamp((Number(val || 0) - lo) / Math.max(0.02, hi - lo), 0, 1);
    if (norm <= 0) return 0;
    return Math.log(1 + g * norm) / Math.log(1 + g);
  }

  function sampleContinuumLut(t) {
    var u = clamp(Number(t) || 0, 0, 1);
    for (var i = 1; i < LUT_STOPS.length; i++) {
      var prev = LUT_STOPS[i - 1];
      var next = LUT_STOPS[i];
      if (u <= next[0]) {
        var span = Math.max(1e-6, next[0] - prev[0]);
        var k = (u - prev[0]) / span;
        return [
          Math.round(prev[1] + (next[1] - prev[1]) * k),
          Math.round(prev[2] + (next[2] - prev[2]) * k),
          Math.round(prev[3] + (next[3] - prev[3]) * k),
        ];
      }
    }
    var last = LUT_STOPS[LUT_STOPS.length - 1];
    return [last[1], last[2], last[3]];
  }

  function buildLutTable() {
    var table = new Uint8Array(256 * 3);
    for (var i = 0; i < 256; i++) {
      var rgb = sampleContinuumLut(i / 255);
      table[i * 3] = rgb[0];
      table[i * 3 + 1] = rgb[1];
      table[i * 3 + 2] = rgb[2];
    }
    return table;
  }

  var LUT_BYTES = buildLutTable();

  function computeNodeSignalStrength(node) {
    if (!node) return 0.2;
    if (node.kind === "mission") {
      var spawned = Math.min(8, Number(node.spawned_count || 1));
      return clamp(0.32 + spawned * 0.032, 0.3, 0.56);
    }
    var temp = clamp(Number(node.temperature || 0.35), 0.05, 1.0);
    var imp = clamp(Number(node.importance || 0.5), 0.1, 1.0);
    var base = temp * 0.72 + imp * 0.22 + (node.pinned ? 0.14 : 0);
    if (node.verified) base += 0.04;
    if (node.superseded_by) base *= 0.44;
    if (node.tainted) base = Math.min(0.42, base * 0.48);
    return clamp(base, 0.12, 1.0);
  }

  /* 2D Orthographic Viewport Transforms (Pointer-Centered Slice Zoom) */
  function getBaseScale(width, height) {
    var w = Math.max(320, Number(width || 1280));
    var h = Math.max(240, Number(height || 760));
    return Math.min((w * 0.92) / (WORLD_HALF_W * 2), (h * 0.88) / (WORLD_HALF_H * 2));
  }

  function worldToScreen(wx, wy, view, width, height) {
    var scale = getBaseScale(width, height) * (view.zoom || 1);
    return {
      sx: width * 0.5 + (wx - (view.cx || 0)) * scale,
      sy: height * 0.5 + (wy - (view.cy || 0)) * scale,
      scale: scale,
    };
  }

  function screenToWorld(sx, sy, view, width, height) {
    var scale = getBaseScale(width, height) * (view.zoom || 1);
    return {
      wx: (view.cx || 0) + (sx - width * 0.5) / scale,
      wy: (view.cy || 0) + (sy - height * 0.5) / scale,
    };
  }

  function zoomAtScreenPoint(view, sx, sy, factor, width, height) {
    var before = screenToWorld(sx, sy, view, width, height);
    var nextZoom = clamp((view.zoom || 1) * factor, 0.58, 6.5);
    var nextScale = getBaseScale(width, height) * nextZoom;
    var nextCx = before.wx - (sx - width * 0.5) / nextScale;
    var nextCy = before.wy - (sy - height * 0.5) / nextScale;
    return {
      cx: clamp(nextCx, -WORLD_HALF_W * 0.9, WORLD_HALF_W * 0.9),
      cy: clamp(nextCy, -WORLD_HALF_H * 0.9, WORLD_HALF_H * 0.9),
      zoom: nextZoom,
    };
  }

  function getSliceTier(zoom) {
    var z = Number(zoom || 1);
    if (z >= 2.25) {
      return { tier: 3, label: "细结构与标签", showTicks: true, showLabels: true, majorOnly: false };
    }
    if (z >= 1.35) {
      return { tier: 2, label: "云团与亮核", showTicks: true, showLabels: true, majorOnly: true };
    }
    return { tier: 1, label: "全景连续谱", showTicks: false, showLabels: false, majorOnly: true };
  }

  function snapshotView(v) {
    return {
      cx: Number((v && v.cx) || 0),
      cy: Number((v && v.cy) || 0),
      zoom: Number((v && v.zoom) || 1),
    };
  }

  function interpolateView(fromV, toV, rawT) {
    var e = easeOutQuart(rawT);
    return {
      cx: fromV.cx + (toV.cx - fromV.cx) * e,
      cy: fromV.cy + (toV.cy - fromV.cy) * e,
      zoom: fromV.zoom + (toV.zoom - fromV.zoom) * e,
    };
  }

  function shouldContinueAnimationLoop(opts) {
    if (!opts) return false;
    if (opts.reducedMotion) return false;
    return Boolean(opts.flightActive);
  }

  /* Deterministic 2D Asymmetric Continuum Layout */
  function computeContinuumLayout(data) {
    var rawClusters = (data && data.clusters) || [];
    var rawNodes = (data && data.nodes) || [];
    var rawEdges = (data && data.edges) || [];

    var clusters = [];
    var clusterPos = {};
    var cCount = rawClusters.length;

    // Place clusters asymmetrically inside ~58% of the canvas so generous dark floor surrounds them.
    var golden = 2.399963229728653;
    rawClusters.forEach(function (cl, idx) {
      var cid = cl.cluster_id || "cluster_" + idx;
      var hA = hash01(cid + ":ang");
      var hR = hash01(cid + ":rad");
      var hTilt = hash01(cid + ":tilt");
      var cx = 0;
      var cy = 0;
      if (cCount === 1) {
        cx = (hA - 0.5) * 90;
        cy = (hR - 0.5) * 60;
      } else {
        var baseAng = idx * golden + (hA - 0.5) * 0.55;
        var radialFrac = Math.sqrt((idx + 0.65) / (cCount + 0.35));
        var rx = 180 + radialFrac * 290 + (hR - 0.5) * 70;
        var ry = 105 + radialFrac * 165 + (hTilt - 0.5) * 45;
        cx = Math.cos(baseAng) * rx;
        cy = Math.sin(baseAng) * ry;
      }
      var spread = 78 + Math.min(82, Math.sqrt(Math.max(1, cl.memory_count || 1)) * 34);
      var item = Object.assign({}, cl, {
        cx: clamp(cx, -520, 520),
        cy: clamp(cy, -300, 300),
        spread: spread,
        tilt: (hTilt - 0.5) * Math.PI,
        cavityX: (hash01(cid + ":cavX") - 0.5) * spread * 1.15,
        cavityY: (hash01(cid + ":cavY") - 0.5) * spread * 0.9,
        cavityR: 38 + hash01(cid + ":cavR") * 44,
      });
      clusters.push(item);
      clusterPos[cid] = item;
    });

    // Separate overlapping cluster basins deterministically so inter-cloud dark lanes remain legible.
    for (var ci = 0; ci < 18; ci++) {
      for (var a = 0; a < clusters.length; a++) {
        for (var b = a + 1; b < clusters.length; b++) {
          var ca = clusters[a];
          var cb = clusters[b];
          var dx = cb.cx - ca.cx;
          var dy = cb.cy - ca.cy;
          var dist = Math.hypot(dx, dy) || 1;
          var minSep = (ca.spread + cb.spread) * 1.18 + 56;
          if (dist < minSep) {
            var push = (minSep - dist) * 0.25;
            var nx = dx / dist;
            var ny = dy / dist;
            ca.cx = clamp(ca.cx - nx * push, -540, 540);
            ca.cy = clamp(ca.cy - ny * push, -310, 310);
            cb.cx = clamp(cb.cx + nx * push, -540, 540);
            cb.cy = clamp(cb.cy + ny * push, -310, 310);
          }
        }
      }
    }

    var byClusterIdx = {};
    var nodes = rawNodes.map(function (n) {
      var cid = n.cluster_id || (clusters[0] && clusters[0].cluster_id) || "default";
      var anchor = clusterPos[cid] || { cx: 0, cy: 0, spread: 110, tilt: 0 };
      var localIdx = byClusterIdx[cid] || 0;
      byClusterIdx[cid] = localIdx + 1;

      var h1 = hash01(n.id + ":p1");
      var h2 = hash01(n.id + ":p2");
      var h3 = hash01(n.id + ":p3");
      var signal = computeNodeSignalStrength(n);
      var ang = localIdx * golden + (h1 - 0.5) * 0.85;
      // High-signal cores gravitate closer to the asymmetric spine; cold/peripheral nodes drift further out.
      var radiusScale =
        n.kind === "mission"
          ? 0.42 + h2 * 0.48
          : (1.08 - signal * 0.55) * (0.28 + h2 * 0.82);
      var rx = Math.cos(ang) * anchor.spread * radiusScale * 1.18;
      var ry = Math.sin(ang) * anchor.spread * radiusScale * 0.72;
      var cosT = Math.cos(anchor.tilt);
      var sinT = Math.sin(anchor.tilt);
      var wx = clamp(anchor.cx + rx * cosT - ry * sinT, -700, 700);
      var wy = clamp(anchor.cy + rx * sinT + ry * cosT, -420, 420);

      var coreSigma =
        n.kind === "mission"
          ? 18 + h3 * 8
          : 15 + (1 - signal) * 11 + h3 * 6;
      var haloSigma = coreSigma * (2.6 + h1 * 1.4);

      return Object.assign({}, n, {
        x: wx,
        y: wy,
        signalStrength: signal,
        coreSigma: coreSigma,
        haloSigma: haloSigma,
        ellipAspect: 0.62 + h2 * 0.34,
        ellipAngle: (h3 - 0.5) * Math.PI,
        lobeDx: (hash01(n.id + ":ldx") - 0.5) * coreSigma * 2.1,
        lobeDy: (hash01(n.id + ":ldy") - 0.5) * coreSigma * 1.8,
      });
    });

    // Gentle deterministic 2D core de-crowding so every core remains individually clickable & readable.
    for (var iter = 0; iter < 16; iter++) {
      for (var i = 0; i < nodes.length; i++) {
        for (var j = i + 1; j < nodes.length; j++) {
          var na = nodes[i];
          var nb = nodes[j];
          var ddx = nb.x - na.x;
          var ddy = nb.y - na.y;
          var dd = Math.hypot(ddx, ddy) || 0.5;
          var minD = na.cluster_id === nb.cluster_id ? 34 : 62;
          if (dd < minD) {
            var f = (minD - dd) * 0.3;
            var ux = ddx / dd;
            var uy = ddy / dd;
            na.x = clamp(na.x - ux * f, -710, 710);
            na.y = clamp(na.y - uy * f, -425, 425);
            nb.x = clamp(nb.x + ux * f, -710, 710);
            nb.y = clamp(nb.y + uy * f, -425, 425);
          }
        }
      }
    }

    var byId = {};
    nodes.forEach(function (n) {
      byId[n.id] = n;
    });

    // Update each cluster's geometric centroid & bounding box from actual placed member nodes.
    clusters.forEach(function (cl) {
      var members = nodes.filter(function (n) {
        return n.cluster_id === cl.cluster_id;
      });
      if (!members.length) {
        cl.minX = cl.cx - 100;
        cl.maxX = cl.cx + 100;
        cl.minY = cl.cy - 80;
        cl.maxY = cl.cy + 80;
        cl.peakSignal = 0;
        return;
      }
      var sx = 0,
        sy = 0,
        minX = Infinity,
        maxX = -Infinity,
        minY = Infinity,
        maxY = -Infinity,
        peak = 0;
      members.forEach(function (m) {
        sx += m.x;
        sy += m.y;
        if (m.x < minX) minX = m.x;
        if (m.x > maxX) maxX = m.x;
        if (m.y < minY) minY = m.y;
        if (m.y > maxY) maxY = m.y;
        if (m.signalStrength > peak) peak = m.signalStrength;
      });
      cl.cx = sx / members.length;
      cl.cy = sy / members.length;
      cl.minX = minX - 110;
      cl.maxX = maxX + 110;
      cl.minY = minY - 95;
      cl.maxY = maxY + 95;
      cl.peakSignal = peak;
    });

    var edges = rawEdges.filter(function (e) {
      return Boolean(byId[e.source] && byId[e.target]);
    });

    return { nodes: nodes, edges: edges, byId: byId, clusters: clusters };
  }

  /* Synthesize True 2D Radio-Continuum Scalar Emission Field */
  function synthesizeContinuumField(layout, opts) {
    var W = (opts && opts.width) || FIELD_W;
    var H = (opts && opts.height) || FIELD_H;
    var tempFilter = (opts && opts.tempFilter) || "";
    var activeClusterId = (opts && opts.activeClusterId) || "";
    var grid = new Float32Array(W * H);
    var selectedClusterGrid = activeClusterId ? new Float32Array(W * H) : null;

    var minX = -WORLD_HALF_W;
    var maxX = WORLD_HALF_W;
    var minY = -WORLD_HALF_H;
    var maxY = WORLD_HALF_H;
    var stepX = (maxX - minX) / (W - 1);
    var stepY = (maxY - minY) / (H - 1);

    function depositNode(n, weight, targetGrid) {
      var amp = n.signalStrength * weight;
      if (amp <= 0.005) return;
      var reach = n.haloSigma * 2.85;
      var ix0 = Math.max(0, Math.floor((n.x - reach - minX) / stepX));
      var ix1 = Math.min(W - 1, Math.ceil((n.x + reach - minX) / stepX));
      var iy0 = Math.max(0, Math.floor((n.y - reach - minY) / stepY));
      var iy1 = Math.min(H - 1, Math.ceil((n.y + reach - minY) / stepY));

      var cosA = Math.cos(n.ellipAngle);
      var sinA = Math.sin(n.ellipAngle);
      var invCore2 = 1 / (2 * n.coreSigma * n.coreSigma);
      var invHalo2 = 1 / (2 * n.haloSigma * n.haloSigma);
      var aspect2 = 1 / (n.ellipAspect * n.ellipAspect);
      var lobeX = n.x + n.lobeDx;
      var lobeY = n.y + n.lobeDy;
      var invLobe2 = 1 / (2 * (n.coreSigma * 1.55) * (n.coreSigma * 1.55));

      for (var iy = iy0; iy <= iy1; iy++) {
        var wy = minY + iy * stepY;
        var rowOff = iy * W;
        for (var ix = ix0; ix <= ix1; ix++) {
          var wx = minX + ix * stepX;
          var dx = wx - n.x;
          var dy = wy - n.y;
          var rx = dx * cosA + dy * sinA;
          var ry = -dx * sinA + dy * cosA;
          var r2Aniso = rx * rx + ry * ry * aspect2;

          // Domain-warped organic continuum modulation (eliminates circular smoke-ball edges)
          var warpX = (fbm2D(wx * 0.0048 + 3.1, wy * 0.0048 - 1.7, 3) - 0.5) * 62;
          var warpY = (fbm2D(wx * 0.0048 - 5.4, wy * 0.0048 + 4.2, 3) - 0.5) * 62;
          var tex = fbm2D((wx + warpX) * 0.0085, (wy + warpY) * 0.0085, 3);
          var fine = fbm2D(wx * 0.022 + 9.2, wy * 0.022 - 6.1, 2);

          // Compact PSF-softened bright core (high SNR, coherent, beam-softened edge)
          var core = Math.exp(-r2Aniso * invCore2) * (0.86 + 0.18 * fine);

          // Asymmetric secondary lobe
          var ldx = wx - lobeX;
          var ldy = wy - lobeY;
          var lobe =
            Math.exp(-(ldx * ldx + ldy * ldy) * invLobe2) *
            0.34 *
            smoothstep(0.24, 0.78, tex);

          // Diffused asymmetric outer emission sinking gradually into the noise floor
          var dWarp2 = (dx + warpX * 0.45) * (dx + warpX * 0.45) + (dy + warpY * 0.45) * (dy + warpY * 0.45);
          var halo =
            Math.exp(-dWarp2 * invHalo2) *
            0.29 *
            smoothstep(0.28, 0.82, tex) *
            (0.65 + 0.55 * fine);

          var contribution = amp * (core * 0.82 + lobe + halo);
          targetGrid[rowOff + ix] += contribution;
        }
      }
    }

    // 1. Deposit nodes into full field (and selected cluster field when active)
    (layout.nodes || []).forEach(function (n) {
      var tempMatch = !tempFilter || n.kind === "mission" || n.temperature_band === tempFilter;
      var w = tempMatch ? 1.0 : 0.22;
      depositNode(n, w, grid);
      if (selectedClusterGrid && n.cluster_id === activeClusterId) {
        depositNode(n, w, selectedClusterGrid);
      }
    });

    // 2. Deposit discontinuous noise-gated filaments along real edges
    (layout.edges || []).forEach(function (ed) {
      if (ed.kind === "co_domain") return;
      var a = layout.byId[ed.source];
      var b = layout.byId[ed.target];
      if (!a || !b) return;
      var len = Math.hypot(b.x - a.x, b.y - a.y);
      if (len < 16 || len > 520) return;

      var bend = (hash01(ed.source + ":" + ed.target) - 0.5) * Math.min(85, len * 0.28);
      var mx = (a.x + b.x) * 0.5 - ((b.y - a.y) / len) * bend;
      var my = (a.y + b.y) * 0.5 + ((b.x - a.x) / len) * bend;
      var steps = Math.max(8, Math.min(28, Math.round(len / 14)));
      var filAmp =
        (ed.kind === "evolution" ? 0.26 : ed.kind === "origin" ? 0.21 : 0.16) *
        Math.min(1, Number(ed.weight || 0.7));
      var filSigma = ed.kind === "evolution" ? 13 : 16;
      var invSig2 = 1 / (2 * filSigma * filSigma);
      var sameSelected =
        Boolean(selectedClusterGrid) &&
        a.cluster_id === activeClusterId &&
        b.cluster_id === activeClusterId;

      for (var s = 1; s < steps; s++) {
        var t = s / steps;
        var omt = 1 - t;
        var px = omt * omt * a.x + 2 * omt * t * mx + t * t * b.x;
        var py = omt * omt * a.y + 2 * omt * t * my + t * t * b.y;
        // Discontinuous break modulation so filaments read as organic broken threads, not lines
        var gate = smoothstep(0.32, 0.72, fbm2D(px * 0.015 + 2.3, py * 0.015 - 4.7, 2));
        if (gate <= 0.04) continue;
        var segAmp = filAmp * gate * Math.sin(t * Math.PI);
        var rad = filSigma * 2.4;
        var ix0 = Math.max(0, Math.floor((px - rad - minX) / stepX));
        var ix1 = Math.min(W - 1, Math.ceil((px + rad - minX) / stepX));
        var iy0 = Math.max(0, Math.floor((py - rad - minY) / stepY));
        var iy1 = Math.min(H - 1, Math.ceil((py + rad - minY) / stepY));
        for (var iy = iy0; iy <= iy1; iy++) {
          var wy = minY + iy * stepY;
          var dy = wy - py;
          var rowOff = iy * W;
          for (var ix = ix0; ix <= ix1; ix++) {
            var wx = minX + ix * stepX;
            var dx = wx - px;
            var val = segAmp * Math.exp(-(dx * dx + dy * dy) * invSig2);
            grid[rowOff + ix] += val;
            if (sameSelected) selectedClusterGrid[rowOff + ix] += val;
          }
        }
      }
    });

    // 3. Carve subtle localized cavities inside/beside clusters for asymmetric dark pockets
    (layout.clusters || []).forEach(function (cl) {
      var cx = cl.cx + (cl.cavityX || 0);
      var cy = cl.cy + (cl.cavityY || 0);
      var r = cl.cavityR || 50;
      var reach = r * 2.2;
      var ix0 = Math.max(0, Math.floor((cx - reach - minX) / stepX));
      var ix1 = Math.min(W - 1, Math.ceil((cx + reach - minX) / stepX));
      var iy0 = Math.max(0, Math.floor((cy - reach - minY) / stepY));
      var iy1 = Math.min(H - 1, Math.ceil((cy + reach - minY) / stepY));
      var invR2 = 1 / (2 * r * r);
      var isSel = Boolean(selectedClusterGrid && cl.cluster_id === activeClusterId);
      for (var iy = iy0; iy <= iy1; iy++) {
        var dy = minY + iy * stepY - cy;
        var rowOff = iy * W;
        for (var ix = ix0; ix <= ix1; ix++) {
          var dx = minX + ix * stepX - cx;
          var dip = 0.56 * Math.exp(-(dx * dx + dy * dy) * invR2);
          grid[rowOff + ix] *= 1 - dip;
          if (isSel) selectedClusterGrid[rowOff + ix] *= 1 - dip;
        }
      }
    });

    // 4. Normalize smoothly (preserving wide dark floor + rare warm-white peak) + low-SNR grain
    var peakRaw = 0;
    for (var k = 0; k < grid.length; k++) {
      if (grid[k] > peakRaw) peakRaw = grid[k];
    }
    var scaleDiv = Math.max(0.75, peakRaw * 1.04);
    var selectedPeak = 0;

    for (var iy2 = 0; iy2 < H; iy2++) {
      var off = iy2 * W;
      for (var ix2 = 0; ix2 < W; ix2++) {
        var idx = off + ix2;
        var clean = clamp(grid[idx] / scaleDiv, 0, 1);
        // Subtle compression so only the very highest cores approach 0.96..1.00 warm-white
        clean = Math.pow(clean, 1.12);

        // Signal-dependent low-SNR grain: granular in faint outer skirts, coherent in bright cores,
        // quiet near-black in far background (never uniform full-screen snow!)
        var grain = hash2D(ix2 * 3 + 17, iy2 * 3 + 31) - 0.5;
        var skirtGrain = smoothstep(0.01, 0.09, clean) * Math.exp(-clean * 6.5) * 0.055;
        var floorRipple = smoothstep(0.002, 0.04, clean) * 0.014;
        grid[idx] = clamp(clean + grain * (skirtGrain + floorRipple), 0, 1);

        if (selectedClusterGrid) {
          var sc = clamp(Math.pow(clamp(selectedClusterGrid[idx] / scaleDiv, 0, 1), 1.12), 0, 1);
          selectedClusterGrid[idx] = sc;
          if (sc > selectedPeak) selectedPeak = sc;
        }
      }
    }

    return {
      width: W,
      height: H,
      minX: minX,
      maxX: maxX,
      minY: minY,
      maxY: maxY,
      grid: grid,
      selectedClusterGrid: selectedClusterGrid,
      selectedPeak: selectedPeak,
      peakRaw: peakRaw,
    };
  }

  /* Marching Squares Iso-Intensity Contour Extractor (Pure, Deterministic) */
  function extractIsoContours(grid, W, H, bounds, levels) {
    if (!grid || !levels || !levels.length) return [];
    var stepX = (bounds.maxX - bounds.minX) / (W - 1);
    var stepY = (bounds.maxY - bounds.minY) / (H - 1);
    var results = [];

    function interp(a, b, level) {
      var d = b - a;
      if (Math.abs(d) < 1e-6) return 0.5;
      return clamp((level - a) / d, 0, 1);
    }

    levels.forEach(function (level, lvlIdx) {
      var segs = [];
      for (var iy = 0; iy < H - 1; iy++) {
        var r0 = iy * W;
        var r1 = (iy + 1) * W;
        var y0 = bounds.minY + iy * stepY;
        var y1 = y0 + stepY;
        for (var ix = 0; ix < W - 1; ix++) {
          var v0 = grid[r0 + ix]; // top-left
          var v1 = grid[r0 + ix + 1]; // top-right
          var v2 = grid[r1 + ix + 1]; // bottom-right
          var v3 = grid[r1 + ix]; // bottom-left
          var mask =
            (v0 >= level ? 1 : 0) |
            (v1 >= level ? 2 : 0) |
            (v2 >= level ? 4 : 0) |
            (v3 >= level ? 8 : 0);
          if (mask === 0 || mask === 15) continue;

          var x0 = bounds.minX + ix * stepX;
          var x1 = x0 + stepX;
          // Edge crossings: 0=top, 1=right, 2=bottom, 3=left
          var eTop = [x0 + interp(v0, v1, level) * stepX, y0];
          var eRight = [x1, y0 + interp(v1, v2, level) * stepY];
          var eBottom = [x0 + interp(v3, v2, level) * stepX, y1];
          var eLeft = [x0, y0 + interp(v0, v3, level) * stepY];

          var pairs = [];
          switch (mask) {
            case 1:
            case 14:
              pairs.push([eLeft, eTop]);
              break;
            case 2:
            case 13:
              pairs.push([eTop, eRight]);
              break;
            case 3:
            case 12:
              pairs.push([eLeft, eRight]);
              break;
            case 4:
            case 11:
              pairs.push([eRight, eBottom]);
              break;
            case 5:
              pairs.push([eLeft, eTop], [eRight, eBottom]);
              break;
            case 6:
            case 9:
              pairs.push([eTop, eBottom]);
              break;
            case 7:
            case 8:
              pairs.push([eLeft, eBottom]);
              break;
            case 10:
              pairs.push([eTop, eRight], [eLeft, eBottom]);
              break;
          }
          for (var p = 0; p < pairs.length; p++) {
            segs.push({
              x1: pairs[p][0][0],
              y1: pairs[p][0][1],
              x2: pairs[p][1][0],
              y2: pairs[p][1][1],
            });
          }
        }
      }
      results.push({ level: level, index: lvlIdx, segments: segs });
    });
    return results;
  }

  function computeConnectedSet(selectedId, edges, activeKinds) {
    var set = {};
    if (!selectedId) return set;
    set[selectedId] = true;
    (edges || []).forEach(function (ed) {
      if (activeKinds && activeKinds[ed.kind] === false) return;
      if (ed.source === selectedId) set[ed.target] = true;
      if (ed.target === selectedId) set[ed.source] = true;
    });
    return set;
  }

  function renderInspectorHtml(node, edges, byId, clustersById) {
    if (!node) return '<div class="neb-content-box">在观测图中点选一个信号核即可查看对应记忆与关联证据。</div>';
    var cluster = (clustersById && clustersById[node.cluster_id]) || null;
    var related = (edges || []).filter(function (e) {
      return e.source === node.id || e.target === node.id;
    });
    var sigText = Number(node.signalStrength || computeNodeSignalStrength(node)).toFixed(2);

    if (node.kind === "mission") {
      var safeMissionUrl =
        node.mission_url && String(node.mission_url).indexOf("/wings") === 0
          ? String(node.mission_url)
          : "";
      var spawnedList = related
        .map(function (e) {
          var otherId = e.source === node.id ? e.target : e.source;
          var other = byId[otherId];
          if (!other) return "";
          return (
            '<button type="button" class="neb-edge-item" data-focus-node="' +
            esc(other.id) +
            '"><strong>' +
            esc(other.label || other.content) +
            "</strong><small>" +
            esc(edgeKindLabel(e.kind)) +
            " · 相对强度 " +
            esc(Number(other.signalStrength || computeNodeSignalStrength(other)).toFixed(2)) +
            "</small></button>"
          );
        })
        .filter(Boolean)
        .join("");
      return (
        '<div class="neb-insp-section">' +
        "<h3>来源任务</h3>" +
        '<div class="neb-content-box">' +
        esc(node.title || node.label) +
        "</div>" +
        '<div class="neb-meta-grid">' +
        '<div class="neb-meta-cell"><span>归属云团</span><strong>' +
        esc(cluster ? cluster.name : "默认云团") +
        "</strong></div>" +
        '<div class="neb-meta-cell"><span>生成记忆核</span><strong>' +
        esc(node.spawned_count || 0) +
        " 条</strong></div>" +
        "</div></div>" +
        '<div class="neb-insp-section"><h3>关联记忆核（' +
        related.length +
        "）</h3>" +
        '<div class="neb-edge-list">' +
        (spawnedList || '<div class="neb-content-box">暂无关联记忆核。</div>') +
        "</div></div>" +
        (safeMissionUrl
          ? '<div class="neb-insp-actions"><a class="neb-btn primary" href="' +
            esc(safeMissionUrl) +
            '">前往原对话 ↗</a></div>'
          : "")
      );
    }

    var safeOriginUrl =
      node.origin_mission_id
        ? "/wings?mission=" + encodeURIComponent(String(node.origin_mission_id))
        : "";
    var relatedHtml = related
      .map(function (e) {
        var otherId = e.source === node.id ? e.target : e.source;
        var other = byId[otherId];
        if (!other) return "";
        return (
          '<button type="button" class="neb-edge-item" data-focus-node="' +
          esc(other.id) +
          '"><strong>' +
          esc(other.label || other.title || other.id) +
          "</strong><small>" +
          esc(e.label || edgeKindLabel(e.kind)) +
          " · 权重 " +
          esc(Number(e.weight || 0).toFixed(2)) +
          "</small></button>"
        );
      })
      .filter(Boolean)
      .join("");

    var actions = [];
    if (!node.verified && !node.superseded_by) {
      actions.push(
        '<button type="button" class="neb-btn primary" data-neb-confirm="' +
          esc(node.id) +
          '">确认并固定</button>'
      );
    }
    if (!node.superseded_by && !node.tainted) {
      actions.push(
        '<button type="button" class="neb-btn" data-neb-reinforce="' +
          esc(node.id) +
          '">升温强化</button>'
      );
    }
    if (!node.pinned && !node.tainted && !node.superseded_by) {
      actions.push(
        '<button type="button" class="neb-btn" data-neb-pin="' + esc(node.id) + '">钉选底色</button>'
      );
    }
    if (safeOriginUrl) {
      actions.push('<a class="neb-btn" href="' + esc(safeOriginUrl) + '">原对话 ↗</a>');
    }
    actions.push(
      '<button type="button" class="neb-btn danger" data-neb-delete="' + esc(node.id) + '">遗忘</button>'
    );

    return (
      '<div class="neb-insp-section">' +
      "<h3>记忆正文</h3>" +
      '<div class="neb-content-box">' +
      esc(node.content || node.label) +
      "</div>" +
      '<div class="neb-meta-grid">' +
      '<div class="neb-meta-cell"><span>相对信号强度</span><strong>' +
      esc(sigText) +
      "</strong></div>" +
      '<div class="neb-meta-cell"><span>热力学温度</span><strong>' +
      esc(Number(node.temperature || 0).toFixed(2)) +
      " · " +
      esc(tempBandLabel(node.temperature_band)) +
      "</strong></div>" +
      '<div class="neb-meta-cell"><span>归属云团</span><strong>' +
      esc(cluster ? cluster.name : "综合记忆") +
      "</strong></div>" +
      '<div class="neb-meta-cell"><span>来源 / 命中</span><strong>' +
      esc((node.origin_title ? String(node.origin_title).slice(0, 12) : layerLabel(node.layer)) + " · " + (node.access_count || 0) + "次") +
      "</strong></div>" +
      "</div></div>" +
      '<div class="neb-insp-section"><h3>关联证据与记忆（' +
      related.length +
      "）</h3>" +
      '<div class="neb-edge-list">' +
      (relatedHtml || '<div class="neb-content-box">当前为独立信号核，暂无直接关联边。</div>') +
      "</div></div>" +
      '<div class="neb-insp-actions">' +
      actions.join("") +
      "</div>"
    );
  }

  var NebulaUI = {
    esc: esc,
    layerLabel: layerLabel,
    edgeKindLabel: edgeKindLabel,
    tempBandLabel: tempBandLabel,
    logStretch: logStretch,
    sampleContinuumLut: sampleContinuumLut,
    computeNodeSignalStrength: computeNodeSignalStrength,
    worldToScreen: worldToScreen,
    screenToWorld: screenToWorld,
    zoomAtScreenPoint: zoomAtScreenPoint,
    getSliceTier: getSliceTier,
    easeOutQuart: easeOutQuart,
    snapshotView: snapshotView,
    interpolateView: interpolateView,
    shouldContinueAnimationLoop: shouldContinueAnimationLoop,
    computeContinuumLayout: computeContinuumLayout,
    synthesizeContinuumField: synthesizeContinuumField,
    extractIsoContours: extractIsoContours,
    computeConnectedSet: computeConnectedSet,
    renderInspectorHtml: renderInspectorHtml,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = NebulaUI;
    return;
  }
  root.NebulaUI = NebulaUI;

  document.addEventListener("DOMContentLoaded", function () {
    var shell = document.getElementById("nebula-shell");
    var canvas = document.getElementById("nebula-canvas");
    if (!canvas) return;
    var ctx = canvas.getContext("2d");

    var elTooltip = document.getElementById("nebula-tooltip");
    var elEmpty = document.getElementById("nebula-empty");
    var elCloudList = document.getElementById("nebula-cloud-list");
    var elCloudSummary = document.getElementById("nebula-cloud-summary");
    var elLayerReadout = document.getElementById("nebula-layer-readout");
    var elZoomReadout = document.getElementById("nebula-zoom-readout");
    var elLodBadge = document.getElementById("nebula-lod-badge");
    var elInspector = document.getElementById("nebula-inspector");
    var elInspTitle = document.getElementById("insp-title");
    var elInspBadges = document.getElementById("insp-badge-row");
    var elInspBody = document.getElementById("nebula-insp-body");
    var elToast = document.getElementById("nebula-toast");
    var elSearch = document.getElementById("nebula-search");
    var btnSeed = document.getElementById("nebula-seed-btn");
    var btnClearDemo = document.getElementById("nebula-clear-demo-btn");
    var btnContour = document.getElementById("nebula-contour-btn");
    var elCutMin = document.getElementById("nebula-cut-min");
    var elCutMax = document.getElementById("nebula-cut-max");
    var elStretchReadout = document.getElementById("nebula-stretch-readout");
    var elCbCanvas = document.getElementById("nebula-colorbar-canvas");
    var elCbMin = document.getElementById("neb-cb-min");
    var elCbMax = document.getElementById("neb-cb-max");

    var motionQuery =
      typeof window !== "undefined" && window.matchMedia
        ? window.matchMedia("(prefers-reduced-motion: reduce)")
        : null;
    var prefersReducedMotion = Boolean(motionQuery && motionQuery.matches);

    // Offscreen bitmap cache of the rendered 2D continuum scalar field
    var fieldCanvas = document.createElement("canvas");
    fieldCanvas.width = FIELD_W;
    fieldCanvas.height = FIELD_H;
    var fieldCtx = fieldCanvas.getContext("2d");
    var fieldImg = fieldCtx.createImageData(FIELD_W, FIELD_H);

    var state = {
      raw: null,
      nodes: [],
      edges: [],
      byId: {},
      clusters: [],
      clustersById: {},
      fieldData: null,
      contours: [],
      selectedId: "",
      hoverId: "",
      activeClusterId: "",
      tempFilter: "",
      searchQuery: "",
      showContours: true,
      minCut: 0.03,
      maxCut: 0.98,
      reducedMotion: prefersReducedMotion,
      view: { cx: 0, cy: 0, zoom: 1.0 },
      flight: null,
      preFocusView: null,
      preFocusClusterId: "",
      width: window.innerWidth,
      height: window.innerHeight,
      dpr: Math.min(2, window.devicePixelRatio || 1),
      dragging: false,
      pointerMoved: false,
      dragStart: { x: 0, y: 0, cx: 0, cy: 0 },
      rafId: 0,
    };

    var toastTimer = 0;
    function showToast(msg) {
      if (!elToast) return;
      elToast.textContent = msg;
      elToast.hidden = false;
      clearTimeout(toastTimer);
      toastTimer = setTimeout(function () {
        elToast.hidden = true;
      }, 2400);
    }

    function api(path, options) {
      var opts = Object.assign({ headers: { "Content-Type": "application/json" } }, options || {});
      return fetch(path, opts).then(function (resp) {
        return resp.text().then(function (raw) {
          var data = {};
          try {
            data = raw ? JSON.parse(raw) : {};
          } catch (_err) {
            data = { detail: raw.slice(0, 160) };
          }
          if (!resp.ok) throw new Error(data.detail || "HTTP " + resp.status);
          return data;
        });
      });
    }

    function renderColorbar() {
      if (!elCbCanvas) return;
      var c = elCbCanvas.getContext("2d");
      var w = elCbCanvas.width;
      var h = elCbCanvas.height;
      var img = c.createImageData(w, h);
      for (var y = 0; y < h; y++) {
        // Top = high relative intensity (1.0), bottom = noise floor (0.0)
        var rel = 1 - y / Math.max(1, h - 1);
        var stretched = logStretch(rel, 0.0, 1.0, LOG_GAIN);
        var lutIdx = clamp(Math.round(stretched * 255), 0, 255) * 3;
        var r = LUT_BYTES[lutIdx];
        var g = LUT_BYTES[lutIdx + 1];
        var b = LUT_BYTES[lutIdx + 2];
        for (var x = 0; x < w; x++) {
          var p = (y * w + x) * 4;
          img.data[p] = r;
          img.data[p + 1] = g;
          img.data[p + 2] = b;
          img.data[p + 3] = 255;
        }
      }
      c.putImageData(img, 0, 0);
      if (elCbMin) elCbMin.textContent = state.minCut.toFixed(2);
      if (elCbMax) elCbMax.textContent = state.maxCut.toFixed(2);
      if (elStretchReadout) {
        elStretchReadout.textContent = state.minCut.toFixed(2) + "–" + state.maxCut.toFixed(2);
      }
    }

    function rasterizeContinuumBitmap() {
      if (!state.fieldData) return;
      var grid = state.fieldData.grid;
      var data = fieldImg.data;
      var lo = state.minCut;
      var hi = state.maxCut;
      for (var i = 0; i < grid.length; i++) {
        var stretched = logStretch(grid[i], lo, hi, LOG_GAIN);
        var lutIdx = clamp(Math.round(stretched * 255), 0, 255) * 3;
        var p = i * 4;
        data[p] = LUT_BYTES[lutIdx];
        data[p + 1] = LUT_BYTES[lutIdx + 1];
        data[p + 2] = LUT_BYTES[lutIdx + 2];
        data[p + 3] = 255;
      }
      fieldCtx.putImageData(fieldImg, 0, 0);
    }

    function rebuildFieldAndContours() {
      state.fieldData = synthesizeContinuumField(
        {
          nodes: state.nodes,
          edges: state.edges,
          byId: state.byId,
          clusters: state.clusters,
        },
        {
          width: FIELD_W,
          height: FIELD_H,
          tempFilter: state.tempFilter,
          activeClusterId: state.activeClusterId,
        }
      );
      rasterizeContinuumBitmap();

      // Overlay crisp irregular iso-intensity contours ONLY on the selected cluster when enabled!
      if (
        state.showContours &&
        state.activeClusterId &&
        state.fieldData.selectedClusterGrid &&
        state.fieldData.selectedPeak > 0.08
      ) {
        var pk = state.fieldData.selectedPeak;
        var levels = [pk * 0.16, pk * 0.34, pk * 0.56, pk * 0.78];
        state.contours = extractIsoContours(
          state.fieldData.selectedClusterGrid,
          state.fieldData.width,
          state.fieldData.height,
          state.fieldData,
          levels
        );
      } else {
        state.contours = [];
      }
    }

    function requestRender() {
      if (state.rafId) return;
      state.rafId = requestAnimationFrame(drawFrame);
    }

    function startViewFlight(targetView, opts) {
      var durationMs = opts && typeof opts.durationMs === "number" ? opts.durationMs : 320;
      var onArrive = opts && typeof opts.onArrive === "function" ? opts.onArrive : null;
      var to = snapshotView(targetView);
      if (state.reducedMotion || durationMs <= 0) {
        state.flight = null;
        state.view = to;
        if (onArrive) onArrive();
        requestRender();
        return;
      }
      state.flight = {
        from: snapshotView(state.view),
        to: to,
        startMs: typeof performance !== "undefined" ? performance.now() : Date.now(),
        durationMs: durationMs,
        onArrive: onArrive,
      };
      requestRender();
    }

    function syncReadouts() {
      var slice = getSliceTier(state.view.zoom);
      if (elZoomReadout) elZoomReadout.textContent = "缩放: " + state.view.zoom.toFixed(2) + "×";
      if (elLodBadge) elLodBadge.textContent = "切片: " + slice.label;
      if (elLayerReadout) {
        var cl = state.activeClusterId ? state.clustersById[state.activeClusterId] : null;
        var layerTxt = cl ? cl.name : "全场连续谱";
        if (state.tempFilter) layerTxt += " · " + tempBandLabel(state.tempFilter);
        elLayerReadout.textContent = "图层: " + layerTxt;
      }
      if (btnContour) {
        btnContour.classList.toggle("active", state.showContours);
        btnContour.setAttribute("aria-pressed", state.showContours ? "true" : "false");
      }
    }

    function resizeCanvas() {
      state.width = window.innerWidth;
      state.height = window.innerHeight;
      state.dpr = Math.min(2, window.devicePixelRatio || 1);
      canvas.width = Math.floor(state.width * state.dpr);
      canvas.height = Math.floor(state.height * state.dpr);
      canvas.style.width = state.width + "px";
      canvas.style.height = state.height + "px";
      requestRender();
    }
    resizeCanvas();
    window.addEventListener("resize", resizeCanvas);

    if (motionQuery && typeof motionQuery.addEventListener === "function") {
      motionQuery.addEventListener("change", function (ev) {
        state.reducedMotion = Boolean(ev.matches);
        if (state.reducedMotion && state.flight) {
          var end = state.flight.to;
          var cb = state.flight.onArrive;
          state.flight = null;
          state.view = end;
          if (cb) cb();
          requestRender();
        }
      });
    }

    function renderCloudDock() {
      var list = state.clusters || [];
      var html =
        '<button type="button" class="neb-cloud-pill' +
        (!state.activeClusterId ? " active" : "") +
        '" data-cloud-id="">全部</button>';
      html += list
        .map(function (cl) {
          var active = state.activeClusterId === cl.cluster_id;
          return (
            '<button type="button" class="neb-cloud-pill' +
            (active ? " active" : "") +
            '" data-cloud-id="' +
            esc(cl.cluster_id) +
            '"><span>' +
            esc(cl.name) +
            '</span><span class="neb-cloud-meta">' +
            esc(cl.memory_count) +
            "</span></button>"
          );
        })
        .join("");
      if (elCloudList) elCloudList.innerHTML = html;
      if (elCloudSummary) {
        elCloudSummary.textContent =
          state.activeClusterId && state.showContours
            ? "已叠加选中云团等强度轮廓 · Esc 退出聚焦"
            : "拖拽平移 · 滚轮以指针为中心推近";
      }
    }

    function openInspector(nodeId, animateSettle) {
      state.selectedId = nodeId || "";
      var node = state.byId[state.selectedId];
      if (!node) {
        elInspector.hidden = true;
        elInspector.classList.remove("is-settling");
        if (shell) shell.dataset.inspectorOpen = "false";
        return;
      }
      elInspector.hidden = false;
      if (shell) shell.dataset.inspectorOpen = "true";
      if (animateSettle && !state.reducedMotion) {
        elInspector.classList.remove("is-settling");
        void elInspector.offsetWidth;
        elInspector.classList.add("is-settling");
      } else {
        elInspector.classList.remove("is-settling");
      }
      if (node.kind === "mission") {
        elInspTitle.textContent = node.title || node.label;
        elInspBadges.innerHTML =
          '<span class="neb-pill mission">来源任务</span>' +
          '<span class="neb-pill">生成 ' +
          esc(node.spawned_count || 0) +
          " 核</span>" +
          (node.is_demo ? '<span class="neb-pill warn">示例</span>' : "");
      } else {
        elInspTitle.textContent = node.label;
        var badges = [
          '<span class="neb-pill ' +
            esc(node.temperature_band || "warm") +
            '">强度 ' +
            esc(Number(node.signalStrength || 0).toFixed(2)) +
            "</span>",
          '<span class="neb-pill">' + esc(layerLabel(node.layer)) + "</span>",
        ];
        if (node.pinned) badges.push('<span class="neb-pill hot">核心底色</span>');
        if (node.superseded_by) badges.push('<span class="neb-pill cold">已演化归档</span>');
        else if (!node.verified) badges.push('<span class="neb-pill warn">待确认</span>');
        else badges.push('<span class="neb-pill ok">生效中</span>');
        if (node.tainted) badges.push('<span class="neb-pill bad">TAINTED</span>');
        if (node.is_demo) badges.push('<span class="neb-pill warn">示例</span>');
        elInspBadges.innerHTML = badges.join("");
      }
      elInspBody.innerHTML = renderInspectorHtml(node, state.edges, state.byId, state.clustersById);
    }

    function capturePreFocusIfNeeded() {
      if (!state.preFocusView) {
        state.preFocusView = snapshotView(state.view);
        state.preFocusClusterId = state.activeClusterId || "";
      }
    }

    function frameCluster(clusterId) {
      var cl = state.clustersById[clusterId];
      if (!cl) return;
      capturePreFocusIfNeeded();
      state.activeClusterId = clusterId;
      renderCloudDock();
      rebuildFieldAndContours();
      var spanW = Math.max(240, (cl.maxX - cl.minX) * 1.35);
      var spanH = Math.max(180, (cl.maxY - cl.minY) * 1.45);
      var fitZoom = Math.min((WORLD_HALF_W * 2) / spanW, (WORLD_HALF_H * 2) / spanH);
      startViewFlight(
        { cx: cl.cx, cy: cl.cy, zoom: clamp(fitZoom, 1.35, 3.2) },
        { durationMs: 320 }
      );
    }

    function focusNode(nodeId, zoomHint) {
      var node = state.byId[nodeId];
      if (!node) return;
      var wasOpen = Boolean(state.selectedId && !elInspector.hidden);
      capturePreFocusIfNeeded();
      var clusterChanged = Boolean(node.cluster_id && node.cluster_id !== state.activeClusterId);
      if (node.cluster_id) state.activeClusterId = node.cluster_id;
      renderCloudDock();
      if (clusterChanged) rebuildFieldAndContours();
      openInspector(nodeId, !wasOpen);

      var targetZoom =
        typeof zoomHint === "number" ? zoomHint : Math.max(state.view.zoom, 1.85);
      // Offset target center slightly left so the right inspector never obscures the reticle
      var scale = getBaseScale(state.width, state.height) * targetZoom;
      var offsetWorldX = Math.min(180, (state.width > 900 ? 150 : 0) / Math.max(0.2, scale));
      startViewFlight(
        { cx: node.x + offsetWorldX, cy: node.y, zoom: clamp(targetZoom, 1.1, 4.5) },
        { durationMs: 300 }
      );
    }

    function exitFocusToPreviousView() {
      state.selectedId = "";
      elInspector.hidden = true;
      elInspector.classList.remove("is-settling");
      if (shell) shell.dataset.inspectorOpen = "false";
      if (state.preFocusView) {
        var bookmark = state.preFocusView;
        var prevCl = state.preFocusClusterId || "";
        state.preFocusView = null;
        state.preFocusClusterId = "";
        var changed = prevCl !== state.activeClusterId;
        state.activeClusterId = prevCl;
        renderCloudDock();
        if (changed) rebuildFieldAndContours();
        startViewFlight(bookmark, { durationMs: 280 });
      } else {
        requestRender();
      }
    }

    function nodeMatchesQuery(n) {
      var q = state.searchQuery.trim().toLowerCase();
      if (!q) return true;
      var hay = (
        (n.label || "") +
        " " +
        (n.content || "") +
        " " +
        (n.memory_key || "") +
        " " +
        (n.title || "") +
        " " +
        (n.origin_title || "")
      ).toLowerCase();
      return hay.indexOf(q) !== -1;
    }

    function hitTestCore(sx, sy) {
      var best = null;
      var bestDist = Infinity;
      var scale = getBaseScale(state.width, state.height) * state.view.zoom;
      for (var i = 0; i < state.nodes.length; i++) {
        var n = state.nodes[i];
        var pos = worldToScreen(n.x, n.y, state.view, state.width, state.height);
        var hitR = Math.max(12, Math.min(26, n.coreSigma * scale * 0.95));
        var d = Math.hypot(sx - pos.sx, sy - pos.sy);
        if (d <= hitR && d < bestDist) {
          best = n;
          bestDist = d;
        }
      }
      return best;
    }

    /* Main 2D Orthographic Continuum Renderer (Purely On-Demand, Zero Idle rAF!) */
    function drawFrame() {
      state.rafId = 0;

      if (state.flight) {
        var fl = state.flight;
        var nowMs = typeof performance !== "undefined" ? performance.now() : Date.now();
        var progress = fl.durationMs > 0 ? (nowMs - fl.startMs) / fl.durationMs : 1;
        if (progress >= 1 || state.reducedMotion) {
          var cb = fl.onArrive;
          state.view = snapshotView(fl.to);
          state.flight = null;
          if (cb) cb();
        } else {
          state.view = interpolateView(fl.from, fl.to, progress);
        }
      }

      syncReadouts();

      ctx.save();
      ctx.setTransform(state.dpr, 0, 0, state.dpr, 0, 0);

      // 1. Quiet near-black low-noise background
      ctx.fillStyle = "#05070c";
      ctx.fillRect(0, 0, state.width, state.height);

      // 2. Blit log-stretched 2D continuum scalar field in orthographic projection
      if (state.fieldData && state.nodes.length) {
        var tl = worldToScreen(-WORLD_HALF_W, -WORLD_HALF_H, state.view, state.width, state.height);
        var br = worldToScreen(WORLD_HALF_W, WORLD_HALF_H, state.view, state.width, state.height);
        ctx.imageSmoothingEnabled = true;
        ctx.imageSmoothingQuality = "high";
        ctx.drawImage(fieldCanvas, tl.sx, tl.sy, br.sx - tl.sx, br.sy - tl.sy);
      }

      // 3. Selected cluster irregular iso-intensity contours (Marching Squares)
      if (state.showContours && state.contours.length) {
        var alphas = [0.22, 0.34, 0.48, 0.62];
        var widths = [0.75, 0.85, 0.95, 1.05];
        state.contours.forEach(function (band, idx) {
          if (!band.segments.length) return;
          ctx.save();
          ctx.strokeStyle = "rgba(214, 228, 245, " + (alphas[idx] || 0.35) + ")";
          ctx.lineWidth = widths[idx] || 0.85;
          ctx.beginPath();
          for (var si = 0; si < band.segments.length; si++) {
            var seg = band.segments[si];
            var p1 = worldToScreen(seg.x1, seg.y1, state.view, state.width, state.height);
            var p2 = worldToScreen(seg.x2, seg.y2, state.view, state.width, state.height);
            ctx.moveTo(p1.sx, p1.sy);
            ctx.lineTo(p2.sx, p2.sy);
          }
          ctx.stroke();
          ctx.restore();
        });
      }

      var slice = getSliceTier(state.view.zoom);
      var query = state.searchQuery.trim();

      // 4. ONLY highlight direct relationships of the CURRENTLY SELECTED core (never default lines!)
      if (state.selectedId && state.byId[state.selectedId]) {
        var selNode = state.byId[state.selectedId];
        var selPos = worldToScreen(selNode.x, selNode.y, state.view, state.width, state.height);
        state.edges.forEach(function (ed) {
          if (ed.source !== state.selectedId && ed.target !== state.selectedId) return;
          var otherId = ed.source === state.selectedId ? ed.target : ed.source;
          var other = state.byId[otherId];
          if (!other) return;
          var oPos = worldToScreen(other.x, other.y, state.view, state.width, state.height);
          var dx = oPos.sx - selPos.sx;
          var dy = oPos.sy - selPos.sy;
          var d = Math.hypot(dx, dy) || 1;
          var mx = (selPos.sx + oPos.sx) * 0.5 - (dy / d) * Math.min(26, d * 0.1);
          var my = (selPos.sy + oPos.sy) * 0.5 + (dx / d) * Math.min(26, d * 0.1);

          ctx.save();
          ctx.strokeStyle =
            ed.kind === "evolution"
              ? "rgba(236, 224, 198, 0.58)"
              : ed.kind === "origin"
                ? "rgba(164, 196, 228, 0.54)"
                : "rgba(182, 200, 222, 0.36)";
          ctx.lineWidth = ed.kind === "evolution" ? 1.15 : 0.9;
          if (ed.kind === "semantic" || ed.kind === "co_domain") {
            ctx.setLineDash([3, 4]);
          }
          ctx.beginPath();
          ctx.moveTo(selPos.sx, selPos.sy);
          ctx.quadraticCurveTo(mx, my, oPos.sx, oPos.sy);
          ctx.stroke();
          ctx.setLineDash([]);

          // Subtle ring around linked core
          ctx.strokeStyle = "rgba(218, 232, 248, 0.45)";
          ctx.lineWidth = 0.9;
          ctx.beginPath();
          ctx.arc(oPos.sx, oPos.sy, 4.5, 0, Math.PI * 2);
          ctx.stroke();

          // Tiny relation label at midpoint
          if (d > 48) {
            ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
            ctx.fillStyle = "rgba(210, 222, 238, 0.72)";
            ctx.textAlign = "center";
            ctx.fillText(edgeKindLabel(ed.kind), mx, my - 4);
          }
          ctx.restore();
        });
      }

      // 5. Progressive slice detail: reveal fine core markers & minimal labels only as user zooms in
      //    (plus search matches when searching). Default overview stays pure continuum!
      var placedLabels = [];
      function labelFits(x, y, w, h) {
        for (var li = 0; li < placedLabels.length; li++) {
          var b = placedLabels[li];
          if (!(x + w < b.x || x > b.x + b.w || y + h < b.y || y > b.y + b.h)) return false;
        }
        placedLabels.push({ x: x, y: y, w: w, h: h });
        return true;
      }

      if (slice.showTicks || query) {
        ctx.save();
        ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.textAlign = "left";
        // Sort by signal strength descending so highest peaks get label priority on zoom
        var sorted = state.nodes.slice().sort(function (a, b) {
          return b.signalStrength - a.signalStrength;
        });
        for (var ni = 0; ni < sorted.length; ni++) {
          var n = sorted[ni];
          var isMatch = query ? nodeMatchesQuery(n) : true;
          if (query && !isMatch) continue;
          if (!query && slice.majorOnly && n.signalStrength < 0.58 && n.id !== state.selectedId) {
            continue;
          }
          var p = worldToScreen(n.x, n.y, state.view, state.width, state.height);
          if (p.sx < -40 || p.sx > state.width + 40 || p.sy < -20 || p.sy > state.height + 20) {
            continue;
          }

          // Subtle muted dashed tick for tainted or superseded records
          if (n.tainted || n.superseded_by) {
            ctx.strokeStyle = n.tainted
              ? "rgba(207, 123, 123, 0.55)"
              : "rgba(146, 162, 184, 0.35)";
            ctx.lineWidth = 0.8;
            ctx.setLineDash([2, 2]);
            ctx.beginPath();
            ctx.arc(p.sx, p.sy, 6, 0, Math.PI * 2);
            ctx.stroke();
            ctx.setLineDash([]);
          } else {
            // Minimal hairline peak tick (never a glowing star!)
            ctx.strokeStyle = "rgba(220, 232, 246, 0.35)";
            ctx.lineWidth = 0.8;
            ctx.beginPath();
            ctx.moveTo(p.sx - 3, p.sy);
            ctx.lineTo(p.sx + 3, p.sy);
            ctx.moveTo(p.sx, p.sy - 3);
            ctx.lineTo(p.sx, p.sy + 3);
            ctx.stroke();
          }

          if (slice.showLabels || query) {
            var txt = String(n.label || n.title || "").slice(0, 18);
            var tw = ctx.measureText(txt).width + 8;
            var lx = p.sx + 8;
            var ly = p.sy - 6;
            if (labelFits(lx, ly - 10, tw, 14)) {
              ctx.fillStyle =
                n.id === state.selectedId
                  ? "rgba(244, 248, 255, 0.92)"
                  : "rgba(196, 210, 228, 0.72)";
              ctx.fillText(txt, lx, ly);
            }
          }
        }
        ctx.restore();
      }

      // 6. Subtle hover indicator (quiet thin ring)
      if (state.hoverId && state.hoverId !== state.selectedId && state.byId[state.hoverId]) {
        var hn = state.byId[state.hoverId];
        var hp = worldToScreen(hn.x, hn.y, state.view, state.width, state.height);
        ctx.save();
        ctx.strokeStyle = "rgba(218, 232, 248, 0.45)";
        ctx.lineWidth = 0.9;
        ctx.beginPath();
        ctx.arc(hp.sx, hp.sy, 8, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }

      // 7. Precision Crosshair Reticle locked on the selected signal core!
      if (state.selectedId && state.byId[state.selectedId]) {
        var sn = state.byId[state.selectedId];
        var sp = worldToScreen(sn.x, sn.y, state.view, state.width, state.height);
        var gap = 9;
        var arm = 26;
        ctx.save();
        ctx.strokeStyle = "rgba(238, 244, 252, 0.78)";
        ctx.lineWidth = 0.95;
        ctx.beginPath();
        ctx.moveTo(sp.sx - arm, sp.sy);
        ctx.lineTo(sp.sx - gap, sp.sy);
        ctx.moveTo(sp.sx + gap, sp.sy);
        ctx.lineTo(sp.sx + arm, sp.sy);
        ctx.moveTo(sp.sx, sp.sy - arm);
        ctx.lineTo(sp.sx, sp.sy - gap);
        ctx.moveTo(sp.sx, sp.sy + gap);
        ctx.lineTo(sp.sx, sp.sy + arm);
        ctx.stroke();

        // Thin aperture ring around the core
        ctx.strokeStyle = "rgba(214, 228, 245, 0.36)";
        ctx.lineWidth = 0.8;
        ctx.beginPath();
        ctx.arc(sp.sx, sp.sy, gap, 0, Math.PI * 2);
        ctx.stroke();

        // Minimal monospace coordinate-free intensity tag beside reticle
        ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "rgba(228, 238, 250, 0.84)";
        ctx.textAlign = "left";
        ctx.fillText(
          String(sn.label || sn.title || "").slice(0, 22) +
            "  [" +
            Number(sn.signalStrength || 0).toFixed(2) +
            "]",
          sp.sx + gap + 6,
          sp.sy - gap - 4
        );
        ctx.restore();
      }

      ctx.restore();

      if (
        shouldContinueAnimationLoop({
          flightActive: Boolean(state.flight),
          reducedMotion: state.reducedMotion,
        })
      ) {
        requestRender();
      }
    }

    function applyGraphData(data, keepSelection) {
      state.raw = data;
      var summary = (data && data.summary) || {};
      document.getElementById("kpi-clusters").textContent = String(summary.cluster_count || 0);
      document.getElementById("kpi-memories").textContent = String(summary.memory_count || 0);
      document.getElementById("kpi-missions").textContent = String(summary.mission_origin_count || 0);
      document.getElementById("kpi-edges").textContent = String(summary.edge_count || 0);
      document.getElementById("kpi-temp").textContent = Number(summary.avg_temperature || 0).toFixed(2);

      var hasDemo = Boolean(summary.has_demo);
      btnClearDemo.hidden = !hasDemo;
      btnSeed.textContent = hasDemo ? "重置示例" : "载入示例";

      var layout = computeContinuumLayout(data);
      state.nodes = layout.nodes;
      state.edges = layout.edges;
      state.byId = layout.byId;
      state.clusters = layout.clusters;
      state.clustersById = {};
      state.clusters.forEach(function (c) {
        state.clustersById[c.cluster_id] = c;
      });

      elEmpty.hidden = state.nodes.length > 0;
      if (state.activeClusterId && !state.clustersById[state.activeClusterId]) {
        state.activeClusterId = "";
      }
      renderCloudDock();
      rebuildFieldAndContours();
      renderColorbar();

      if (keepSelection && state.selectedId && state.byId[state.selectedId]) {
        openInspector(state.selectedId, false);
      } else {
        state.selectedId = "";
        state.preFocusView = null;
        state.preFocusClusterId = "";
        elInspector.hidden = true;
        if (shell) shell.dataset.inspectorOpen = "false";
        state.view = { cx: 0, cy: 0, zoom: 1.0 };
      }
      requestRender();
    }

    function loadNebula(keepSelection) {
      return api("/api/dots/memories/nebula")
        .then(function (data) {
          applyGraphData(data, keepSelection);
        })
        .catch(function (err) {
          showToast("加载记忆星云失败：" + err.message);
        });
    }

    /* Pointer Pan + Pointer-Centered Slice Zoom + Core Reticle Click */
    canvas.addEventListener("pointerdown", function (ev) {
      if (ev.button !== 0) return;
      state.flight = null;
      state.dragging = true;
      state.pointerMoved = false;
      state.dragStart = {
        x: ev.clientX,
        y: ev.clientY,
        cx: state.view.cx,
        cy: state.view.cy,
      };
      canvas.classList.add("dragging");
    });

    window.addEventListener("pointermove", function (ev) {
      if (state.dragging) {
        var dx = ev.clientX - state.dragStart.x;
        var dy = ev.clientY - state.dragStart.y;
        if (Math.hypot(dx, dy) > 3) state.pointerMoved = true;
        var scale = getBaseScale(state.width, state.height) * state.view.zoom;
        state.view.cx = clamp(
          state.dragStart.cx - dx / scale,
          -WORLD_HALF_W * 0.9,
          WORLD_HALF_W * 0.9
        );
        state.view.cy = clamp(
          state.dragStart.cy - dy / scale,
          -WORLD_HALF_H * 0.9,
          WORLD_HALF_H * 0.9
        );
        elTooltip.hidden = true;
        requestRender();
        return;
      }

      var hit = hitTestCore(ev.clientX, ev.clientY);
      var nextHover = hit ? hit.id : "";
      if (nextHover !== state.hoverId) {
        state.hoverId = nextHover;
        requestRender();
      }
      canvas.classList.toggle("pointer", Boolean(hit));
      if (hit) {
        elTooltip.hidden = false;
        elTooltip.style.left = Math.min(window.innerWidth - 275, ev.clientX + 14) + "px";
        elTooltip.style.top = Math.min(window.innerHeight - 90, ev.clientY + 14) + "px";
        elTooltip.innerHTML =
          "<strong>" +
          esc(hit.label || hit.title) +
          '</strong><div class="neb-tt-mono">' +
          esc(hit.kind === "mission" ? "来源任务" : layerLabel(hit.layer)) +
          " · 相对强度 " +
          esc(Number(hit.signalStrength || 0).toFixed(2)) +
          (hit.tainted ? " · TAINTED" : "") +
          "</div>";
      } else {
        elTooltip.hidden = true;
      }
    });

    window.addEventListener("pointerup", function (ev) {
      if (!state.dragging) return;
      state.dragging = false;
      canvas.classList.remove("dragging");
      if (!state.pointerMoved) {
        var hit = hitTestCore(ev.clientX, ev.clientY);
        if (hit) {
          focusNode(hit.id);
          return;
        }
        if (state.selectedId || state.preFocusView) {
          exitFocusToPreviousView();
        }
      }
    });

    canvas.addEventListener(
      "wheel",
      function (ev) {
        ev.preventDefault();
        state.flight = null;
        var factor = ev.deltaY > 0 ? 0.88 : 1.14;
        state.view = zoomAtScreenPoint(
          state.view,
          ev.clientX,
          ev.clientY,
          factor,
          state.width,
          state.height
        );
        requestRender();
      },
      { passive: false }
    );

    /* Instrument Controls */
    elCloudList.addEventListener("click", function (ev) {
      var pill = ev.target.closest("[data-cloud-id]");
      if (!pill) return;
      var cid = pill.dataset.cloudId || "";
      if (!cid || state.activeClusterId === cid) {
        state.activeClusterId = "";
        state.preFocusView = null;
        state.preFocusClusterId = "";
        renderCloudDock();
        rebuildFieldAndContours();
        startViewFlight({ cx: 0, cy: 0, zoom: 1.0 }, { durationMs: 300 });
      } else {
        frameCluster(cid);
      }
    });

    btnContour.addEventListener("click", function () {
      state.showContours = !state.showContours;
      rebuildFieldAndContours();
      renderCloudDock();
      requestRender();
      if (state.showContours && !state.activeClusterId) {
        showToast("等值线已开启 · 选中任意云团即叠加等强度轮廓");
      }
    });

    function onStretchChange() {
      var lo = Number(elCutMin.value) / 100;
      var hi = Number(elCutMax.value) / 100;
      if (hi - lo < 0.08) {
        hi = Math.min(1, lo + 0.08);
        elCutMax.value = String(Math.round(hi * 100));
      }
      state.minCut = lo;
      state.maxCut = hi;
      rasterizeContinuumBitmap();
      renderColorbar();
      requestRender();
    }
    elCutMin.addEventListener("input", onStretchChange);
    elCutMax.addEventListener("input", onStretchChange);

    document.getElementById("nebula-zoom-in").addEventListener("click", function () {
      startViewFlight(
        { cx: state.view.cx, cy: state.view.cy, zoom: clamp(state.view.zoom * 1.35, 0.58, 6.5) },
        { durationMs: 220 }
      );
    });
    document.getElementById("nebula-zoom-out").addEventListener("click", function () {
      startViewFlight(
        { cx: state.view.cx, cy: state.view.cy, zoom: clamp(state.view.zoom * 0.74, 0.58, 6.5) },
        { durationMs: 220 }
      );
    });

    document.querySelectorAll("[data-temp-filter]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.tempFilter = btn.dataset.tempFilter || "";
        document.querySelectorAll("[data-temp-filter]").forEach(function (b) {
          b.classList.toggle("active", b === btn);
        });
        rebuildFieldAndContours();
        requestRender();
      });
    });

    elSearch.addEventListener("input", function (ev) {
      state.searchQuery = ev.target.value || "";
      var q = state.searchQuery.trim();
      if (q) {
        var matched = state.nodes.filter(nodeMatchesQuery);
        if (matched.length === 1) {
          focusNode(matched[0].id, 2.1);
          return;
        }
      }
      requestRender();
    });

    document.getElementById("nebula-reset-view").addEventListener("click", function () {
      state.activeClusterId = "";
      state.tempFilter = "";
      state.searchQuery = "";
      elSearch.value = "";
      state.selectedId = "";
      state.preFocusView = null;
      state.preFocusClusterId = "";
      state.minCut = 0.03;
      state.maxCut = 0.98;
      elCutMin.value = "3";
      elCutMax.value = "98";
      elInspector.hidden = true;
      if (shell) shell.dataset.inspectorOpen = "false";
      document.querySelectorAll("[data-temp-filter]").forEach(function (b) {
        b.classList.toggle("active", (b.dataset.tempFilter || "") === "");
      });
      renderCloudDock();
      rebuildFieldAndContours();
      renderColorbar();
      startViewFlight({ cx: 0, cy: 0, zoom: 1.0 }, { durationMs: 280 });
    });

    document.getElementById("nebula-refresh").addEventListener("click", function () {
      loadNebula(true).then(function () {
        showToast("已刷新本地记忆连续谱");
      });
    });

    function triggerSeed(reset) {
      api("/api/dots/memories/nebula/seed-demo" + (reset ? "?reset=true" : ""), { method: "POST" })
        .then(function (res) {
          applyGraphData(res.nebula, false);
          showToast("已载入 " + (res.demo_count || 0) + " 条示例记忆（可随时无痕清空）");
        })
        .catch(function (err) {
          showToast("载入示例失败：" + err.message);
        });
    }

    btnSeed.addEventListener("click", function () {
      var hasDemo = Boolean(state.raw && state.raw.summary && state.raw.summary.has_demo);
      triggerSeed(hasDemo);
    });
    document.getElementById("nebula-empty-seed").addEventListener("click", function () {
      triggerSeed(false);
    });
    btnClearDemo.addEventListener("click", function () {
      api("/api/dots/memories/nebula/seed-demo", { method: "DELETE" })
        .then(function (res) {
          applyGraphData(res.nebula, false);
          showToast("已清空 " + (res.removed_count || 0) + " 条示例记忆（真实记忆不受影响）");
        })
        .catch(function (err) {
          showToast("清空失败：" + err.message);
        });
    });

    document.getElementById("nebula-insp-close").addEventListener("click", function () {
      exitFocusToPreviousView();
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.key !== "Escape") return;
      if (state.selectedId || state.preFocusView) {
        ev.preventDefault();
        exitFocusToPreviousView();
      }
    });

    elInspBody.addEventListener("click", function (ev) {
      var focusBtn = ev.target.closest("[data-focus-node]");
      if (focusBtn) {
        focusNode(focusBtn.dataset.focusNode);
        return;
      }
      var confirmBtn = ev.target.closest("[data-neb-confirm]");
      if (confirmBtn) {
        api("/api/dots/memories/" + encodeURIComponent(confirmBtn.dataset.nebConfirm) + "/confirm", {
          method: "POST",
          body: JSON.stringify({ confirmed_by: "owner", pin: true }),
        })
          .then(function () {
            showToast("已确认并固定为核心底色");
            loadNebula(true);
          })
          .catch(function (err) {
            showToast("确认失败：" + err.message);
          });
        return;
      }
      var reinBtn = ev.target.closest("[data-neb-reinforce]");
      if (reinBtn) {
        api("/api/dots/memories/" + encodeURIComponent(reinBtn.dataset.nebReinforce) + "/reinforce", {
          method: "POST",
          body: JSON.stringify({ actor: "owner" }),
        })
          .then(function () {
            showToast("记忆信号已升温强化");
            loadNebula(true);
          })
          .catch(function (err) {
            showToast("升温失败：" + err.message);
          });
        return;
      }
      var pinBtn = ev.target.closest("[data-neb-pin]");
      if (pinBtn) {
        api("/api/dots/memories/" + encodeURIComponent(pinBtn.dataset.nebPin) + "/confirm", {
          method: "POST",
          body: JSON.stringify({ confirmed_by: "owner", pin: true }),
        })
          .then(function () {
            showToast("已钉选为核心底色");
            loadNebula(true);
          })
          .catch(function (err) {
            showToast("钉选失败：" + err.message);
          });
        return;
      }
      var delBtn = ev.target.closest("[data-neb-delete]");
      if (delBtn) {
        api("/api/dots/memories/" + encodeURIComponent(delBtn.dataset.nebDelete), {
          method: "DELETE",
        })
          .then(function () {
            showToast("已遗忘该条记忆");
            state.selectedId = "";
            elInspector.hidden = true;
            if (shell) shell.dataset.inspectorOpen = "false";
            loadNebula(false);
          })
          .catch(function (err) {
            showToast("遗忘失败：" + err.message);
          });
      }
    });

    // Boot: strictly quiet, render once upon data arrival
    renderColorbar();
    loadNebula(false);
  });
})(typeof window !== "undefined" ? window : globalThis);
