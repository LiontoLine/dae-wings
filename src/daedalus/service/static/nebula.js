/* Dae-Wings · 记忆星云 — 3D Volumetric Corona-Australis-Style Memory Nebula Observatory.
 *
 * Visual & Interaction Architecture:
 * - Inspired by the Corona Australis molecular cloud complex (NGC 6726/6727/6729):
 *   sweeping dark charcoal/umber molecular dust lanes (source-over occlusion in true 3D Z-order),
 *   luminous ice-blue/slate reflection nebula veils, and warm golden-amber dust cores around
 *   the hottest pinned memories, set against a crisp static 3D deep-space starfield.
 * - Procedural domain-warped fBm painterly filament textures (zero external images, zero CDN).
 * - Full 3D exploration: drag to 3D-orbit, pan left/right/up/down (pan mode, right-drag,
 *   Shift+drag, or arrow keys), wheel dolly zoom deep into cloud interiors, fast-launch/smooth-settle
 *   3D fly-in to clusters & cores, and smooth return to prior 3D viewpoint on Esc/close.
 * - Selected cluster projects irregular 3D iso-density contour rings; clicking a core locks a
 *   thin precision crosshair reticle and highlights ONLY its direct relationships.
 * - Strictly quiet at rest: zero auto-orbit, zero twinkle, zero breathing glow, zero idle rAF.
 * - Explicitly labeled "记忆数据模拟观测图 · 3D" & "相对信号强度", zero fabricated astronomy units.
 */
(function (root) {
  "use strict";

  var LUT_STOPS = [
    [0.0, 2, 3, 7],        // pitch obsidian deep space
    [0.18, 22, 11, 8],     // deep charcoal-espresso molecular dust
    [0.32, 68, 36, 18],    // rich backlit burnt-umber dust rim
    [0.48, 14, 52, 152],   // deep royal sapphire-cobalt scatter
    [0.68, 38, 146, 252],  // Corona Australis electric cerulean-blue
    [0.82, 168, 228, 255], // luminous glacier ice-blue core mist
    [0.93, 248, 168, 72],  // vivid R CrA warm amber-gold core edge
    [1.0, 255, 248, 228],  // incandescent warm-white peak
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
      freq *= 2.05;
      amp *= 0.5;
    }
    return sum / (norm || 1);
  }

  function sampleCoronaLut(t) {
    var u = clamp(Number(t) || 0, 0, 1);
    for (var i = 1; i < LUT_STOPS.length; i++) {
      var prev = LUT_STOPS[i - 1];
      var next = LUT_STOPS[i];
      if (u <= next[0]) {
        var k = (u - prev[0]) / Math.max(1e-6, next[0] - prev[0]);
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
      co_domain: "同域星云",
    };
    return map[kind] || kind || "关联";
  }

  function tempBandLabel(band) {
    if (band === "hot") return "高亮核";
    if (band === "warm") return "反射云";
    return "外围尘";
  }

  function computeNodeSignalStrength(node) {
    if (!node) return 0.25;
    if (node.kind === "mission") {
      return clamp(0.36 + Math.min(8, Number(node.spawned_count || 1)) * 0.035, 0.34, 0.62);
    }
    var temp = clamp(Number(node.temperature || 0.35), 0.05, 1.0);
    var imp = clamp(Number(node.importance || 0.5), 0.1, 1.0);
    var base = temp * 0.72 + imp * 0.22 + (node.pinned ? 0.14 : 0);
    if (node.verified) base += 0.04;
    if (node.superseded_by) base *= 0.44;
    if (node.tainted) base = Math.min(0.42, base * 0.48);
    return clamp(base, 0.14, 1.0);
  }

  /* True 3D Perspective Orbital Camera Projection */
  function project3D(wx, wy, wz, cam, width, height) {
    var dx = wx - cam.tx;
    var dy = wy - cam.ty;
    var dz = wz - cam.tz;

    var cosY = Math.cos(cam.yaw);
    var sinY = Math.sin(cam.yaw);
    var x1 = dx * cosY - dz * sinY;
    var z1 = dx * sinY + dz * cosY;

    var cosP = Math.cos(cam.pitch);
    var sinP = Math.sin(cam.pitch);
    var y2 = dy * cosP - z1 * sinP;
    var z2 = dy * sinP + z1 * cosP;

    var depth = z2 + cam.distance;
    if (depth < 24) {
      return { visible: false, sx: 0, sy: 0, scale: 0, depth: depth };
    }
    var focal = cam.focal || Math.min(width, height) * 0.94;
    var scale = focal / depth;
    return {
      visible: true,
      sx: width * 0.5 + x1 * scale,
      sy: height * 0.5 + y2 * scale,
      scale: scale,
      depth: depth,
    };
  }

  /* 3D Camera Pan along true screen-space right & up basis vectors */
  function panCamera3D(cam, dxPx, dyPx) {
    var focal = cam.focal || 760;
    var speed = (cam.distance || 820) / Math.max(360, focal);
    var cosY = Math.cos(cam.yaw);
    var sinY = Math.sin(cam.yaw);
    var cosP = Math.cos(cam.pitch);
    var sinP = Math.sin(cam.pitch);
    return {
      tx: clamp(cam.tx - dxPx * speed * cosY + dyPx * speed * sinP * sinY, -780, 780),
      ty: clamp(cam.ty - dyPx * speed * cosP, -520, 520),
      tz: clamp(cam.tz + dxPx * speed * sinY + dyPx * speed * sinP * cosY, -780, 780),
    };
  }

  function snapshotCamera(cam) {
    if (!cam) return null;
    return {
      yaw: Number(cam.yaw || 0),
      pitch: Number(cam.pitch || 0),
      distance: Number(cam.distance || 860),
      tx: Number(cam.tx || 0),
      ty: Number(cam.ty || 0),
      tz: Number(cam.tz || 0),
    };
  }

  function interpolateCamera(fromCam, toCam, rawT) {
    var e = easeOutQuart(rawT);
    return {
      yaw: fromCam.yaw + (toCam.yaw - fromCam.yaw) * e,
      pitch: fromCam.pitch + (toCam.pitch - fromCam.pitch) * e,
      distance: fromCam.distance + (toCam.distance - fromCam.distance) * e,
      tx: fromCam.tx + (toCam.tx - fromCam.tx) * e,
      ty: fromCam.ty + (toCam.ty - fromCam.ty) * e,
      tz: fromCam.tz + (toCam.tz - fromCam.tz) * e,
    };
  }

  function isCameraSettled(cam) {
    if (!cam) return true;
    return (
      Math.abs(cam.targetYaw - cam.yaw) < 0.0004 &&
      Math.abs(cam.targetPitch - cam.pitch) < 0.0004 &&
      Math.abs(cam.targetDistance - cam.distance) < 0.45 &&
      Math.abs(cam.targetTx - cam.tx) < 0.35 &&
      Math.abs(cam.targetTy - cam.ty) < 0.35 &&
      Math.abs(cam.targetTz - cam.tz) < 0.35
    );
  }

  function shouldContinueAnimationLoop(opts) {
    if (!opts) return false;
    if (opts.dragging) return true;
    if (opts.reducedMotion) return false;
    if (opts.flightActive) return true;
    return !isCameraSettled(opts.cam);
  }

  function getDepthTier(distance) {
    var d = Number(distance || 860);
    if (d <= 350) {
      return { level: 3, label: "星云团内部 · 细结构", showLabels: true, majorOnly: false };
    }
    if (d <= 620) {
      return { level: 2, label: "星云近景 · 亮核", showLabels: true, majorOnly: true };
    }
    return { level: 1, label: "星云全景", showLabels: false, majorOnly: true };
  }

  /* Deterministic 3D Corona Australis Molecular Cloud & Reflection Nebula Layout */
  function computeNebula3DLayout(data) {
    var rawClusters = (data && data.clusters) || [];
    var rawNodes = (data && data.nodes) || [];
    var rawEdges = (data && data.edges) || [];

    var clusters = [];
    var clusterPos = {};
    var cCount = rawClusters.length;

    // Place nebula clusters along a sweeping asymmetric 3D diagonal filament ridge
    // (like Corona Australis's sweeping dust-and-reflection ridge across deep space)
    rawClusters.forEach(function (cl, idx) {
      var cid = cl.cluster_id || "cluster_" + idx;
      var h1 = hash01(cid + ":x");
      var h2 = hash01(cid + ":y");
      var h3 = hash01(cid + ":z");
      var t = cCount <= 1 ? 0.5 : idx / Math.max(1, cCount - 1);
      var ridgeX = (t - 0.5) * Math.min(700, 175 * cCount) + (h1 - 0.5) * 120;
      var ridgeY =
        Math.sin(t * Math.PI * 1.45 + 0.5) * 115 + (h2 - 0.5) * 95 - (t - 0.5) * 70;
      var ridgeZ = Math.cos(t * Math.PI * 1.3 + 0.4) * 185 + (h3 - 0.5) * 130;
      var spread = 95 + Math.min(72, Math.sqrt(Math.max(1, cl.memory_count || 1)) * 32);

      // Assign Corona Australis visual character per cluster:
      // hottest / core clusters carry warm amber-gold core pockets inside ice-blue reflection dust;
      // other clusters favor luminous ice-blue / cobalt-slate reflection clouds carved by dark dust.
      var avgT = Number(cl.avg_temperature || 0.55);
      var tone = avgT >= 0.78 ? "amber_blue" : avgT >= 0.5 ? "ice_blue" : "smoky_slate";

      var item = Object.assign({}, cl, {
        cx: clamp(ridgeX, -440, 440),
        cy: clamp(ridgeY, -240, 240),
        cz: clamp(ridgeZ, -320, 320),
        spread: spread,
        tone: tone,
        tilt: (h2 - 0.5) * Math.PI * 0.85,
      });
      clusters.push(item);
      clusterPos[cid] = item;
    });

    // Separate cluster centers gently in 3D so each nebula cloud has distinct breathing room
    for (var sIter = 0; sIter < 14; sIter++) {
      for (var a = 0; a < clusters.length; a++) {
        for (var b = a + 1; b < clusters.length; b++) {
          var ca = clusters[a];
          var cb = clusters[b];
          var dx = cb.cx - ca.cx;
          var dy = cb.cy - ca.cy;
          var dz = cb.cz - ca.cz;
          var dist = Math.hypot(dx, dy, dz) || 1;
          var minSep = (ca.spread + cb.spread) * 1.25 + 60;
          if (dist < minSep) {
            var push = (minSep - dist) * 0.24;
            ca.cx -= (dx / dist) * push;
            ca.cy -= (dy / dist) * push * 0.7;
            ca.cz -= (dz / dist) * push;
            cb.cx += (dx / dist) * push;
            cb.cy += (dy / dist) * push * 0.7;
            cb.cz += (dz / dist) * push;
          }
        }
      }
    }

    var golden = 2.399963229728653;
    var byClusterIdx = {};
    var nodes = rawNodes.map(function (n) {
      var cid = n.cluster_id || (clusters[0] && clusters[0].cluster_id) || "default";
      var anchor = clusterPos[cid] || { cx: 0, cy: 0, cz: 0, spread: 110, tone: "ice_blue" };
      var localIdx = byClusterIdx[cid] || 0;
      byClusterIdx[cid] = localIdx + 1;

      var h1 = hash01(n.id + ":a");
      var h2 = hash01(n.id + ":b");
      var h3 = hash01(n.id + ":c");
      var signal = computeNodeSignalStrength(n);
      var theta = localIdx * golden + (h1 - 0.5) * 0.85;
      var phi = Math.acos(clamp(2 * h2 - 1, -0.88, 0.88));
      var rFrac =
        n.kind === "mission"
          ? 0.32 + h3 * 0.42
          : (1.06 - signal * 0.48) * (0.28 + h3 * 0.78);
      var rad = anchor.spread * rFrac;

      return Object.assign({}, n, {
        x: anchor.cx + Math.sin(phi) * Math.cos(theta) * rad * 1.15,
        y: anchor.cy + Math.cos(phi) * rad * 0.74,
        z: anchor.cz + Math.sin(phi) * Math.sin(theta) * rad * 1.05,
        signalStrength: signal,
        coreRadius: n.kind === "mission" ? 6.5 : 5 + signal * 6.5,
      });
    });

    // Gentle 3D core de-crowding
    for (var nIter = 0; nIter < 14; nIter++) {
      for (var i = 0; i < nodes.length; i++) {
        for (var j = i + 1; j < nodes.length; j++) {
          var na = nodes[i];
          var nb = nodes[j];
          var ddx = nb.x - na.x;
          var ddy = nb.y - na.y;
          var ddz = nb.z - na.z;
          var dd = Math.hypot(ddx, ddy, ddz) || 0.5;
          var minD = na.cluster_id === nb.cluster_id ? 42 : 76;
          if (dd < minD) {
            var f = (minD - dd) * 0.28;
            na.x -= (ddx / dd) * f;
            na.y -= (ddy / dd) * f;
            na.z -= (ddz / dd) * f;
            nb.x += (ddx / dd) * f;
            nb.y += (ddy / dd) * f;
            nb.z += (ddz / dd) * f;
          }
        }
      }
    }

    var byId = {};
    nodes.forEach(function (n) {
      byId[n.id] = n;
    });

    // Build rich 3D volumetric Corona Australis cloud layers (dark molecular dust + umber dust
    // filaments + ice-blue reflection veils + warm amber core pockets + subtle contour shells)
    var cloudVolumes = [];

    clusters.forEach(function (cl) {
      var members = nodes.filter(function (n) {
        return n.cluster_id === cl.cluster_id;
      });
      if (members.length) {
        var sx = 0,
          sy = 0,
          sz = 0;
        members.forEach(function (m) {
          sx += m.x;
          sy += m.y;
          sz += m.z;
        });
        cl.cx = sx / members.length;
        cl.cy = sy / members.length;
        cl.cz = sz / members.length;
      }

      // Generate irregular 3D iso-density contour shells around the cluster
      var contourShells = [0.52, 0.84, 1.2].map(function (rScale, sIdx) {
        var pts = [];
        var segs = 36;
        var baseR = cl.spread * rScale;
        var tiltA = cl.tilt || 0;
        var tiltB = (hash01(cl.cluster_id + ":ct") - 0.5) * 0.7;
        for (var p = 0; p < segs; p++) {
          var ang = (p / segs) * Math.PI * 2;
          var asym =
            1.0 +
            0.26 * Math.sin(ang * 2 + hash01(cl.cluster_id + ":p2") * 6.28) +
            0.16 * Math.cos(ang * 3 + hash01(cl.cluster_id + ":p3") * 6.28) +
            0.1 * Math.sin(ang * 5 + sIdx);
          var lx = Math.cos(ang) * baseR * asym * 1.15;
          var ly = Math.sin(ang) * baseR * asym * 0.78;
          var lz = Math.sin(ang * 2 + sIdx) * baseR * 0.24;
          // Rotate slightly in 3D
          var rx = lx * Math.cos(tiltA) - ly * Math.sin(tiltA);
          var ry = lx * Math.sin(tiltA) + ly * Math.cos(tiltA);
          var rz = lz * Math.cos(tiltB) + ry * Math.sin(tiltB);
          pts.push({ x: cl.cx + rx, y: cl.cy + ry, z: cl.cz + rz });
        }
        return { level: sIdx, points: pts };
      });
      cl.contourShells = contourShells;

      // 1) Rich warm mahogany-umber molecular dust rim tucked behind bright cores (no gray haze!)
      for (var u = 0; u < 4; u++) {
        var uh1 = hash01(cl.cluster_id + ":u1:" + u);
        var uh2 = hash01(cl.cluster_id + ":u2:" + u);
        var uh3 = hash01(cl.cluster_id + ":u3:" + u);
        var uAng = uh1 * Math.PI * 2;
        var uRad = cl.spread * (0.42 + uh2 * 0.82);
        cloudVolumes.push({
          cluster_id: cl.cluster_id,
          species: "umber_veil",
          variant: u % 4,
          x: cl.cx + Math.cos(uAng) * uRad * 1.18,
          y: cl.cy + (uh3 - 0.5) * cl.spread * 0.98,
          z: cl.cz + Math.sin(uAng) * uRad * 0.85 - 24,
          radius: 90 + uh2 * 76,
          rot: (uh3 - 0.5) * Math.PI,
          alpha: 0.28 + uh1 * 0.16,
        });
      }

      // 2) Sweeping pitch-black molecular dust canyons (crisp 3D occlusion & backlit umber rim!)
      for (var d = 0; d < 7; d++) {
        var dh1 = hash01(cl.cluster_id + ":d1:" + d);
        var dh2 = hash01(cl.cluster_id + ":d2:" + d);
        var dh3 = hash01(cl.cluster_id + ":d3:" + d);
        var dAng = dh1 * Math.PI * 2;
        var dRad = cl.spread * (0.34 + dh2 * 0.82);
        cloudVolumes.push({
          cluster_id: cl.cluster_id,
          species: "dark_dust",
          variant: d % 4,
          x: cl.cx + Math.cos(dAng) * dRad * 1.15,
          y: cl.cy + (dh3 - 0.5) * cl.spread * 0.92,
          // Weave dark lanes across foreground (+z) and mid-depth (-z) for dramatic 3D parallax!
          z: cl.cz + Math.sin(dAng) * dRad * 0.92 + (d % 2 === 0 ? 36 : -28),
          radius: 84 + dh2 * 84,
          rot: (dh1 - 0.5) * Math.PI,
          alpha: 0.78 + dh3 * 0.18,
        });
      }

      // 3) Vivid Corona Australis electric sapphire / ice-blue reflection nebula veils
      for (var b = 0; b < 10; b++) {
        var bh1 = hash01(cl.cluster_id + ":b1:" + b);
        var bh2 = hash01(cl.cluster_id + ":b2:" + b);
        var bh3 = hash01(cl.cluster_id + ":b3:" + b);
        var anchorMem = members.length ? members[b % members.length] : null;
        var bx = anchorMem ? anchorMem.x + (bh1 - 0.5) * 62 : cl.cx + (bh1 - 0.5) * cl.spread;
        var by = anchorMem ? anchorMem.y + (bh2 - 0.5) * 48 : cl.cy + (bh2 - 0.5) * cl.spread * 0.78;
        var bz = anchorMem ? anchorMem.z + (bh3 - 0.5) * 56 : cl.cz + (bh3 - 0.5) * cl.spread;
        cloudVolumes.push({
          cluster_id: cl.cluster_id,
          species: b % 3 === 0 ? "deep_indigo" : "ice_blue",
          variant: b % 4,
          x: bx,
          y: by,
          z: bz,
          radius: 80 + bh2 * 82,
          rot: (bh3 - 0.5) * Math.PI,
          alpha: (cl.tone === "smoky_slate" ? 0.42 : 0.58) + bh1 * 0.24,
        });
      }

      // 4) Vivid warm golden-amber dust illumination pockets around the hottest / pinned memories (R CrA!)
      var hotMembers = members.filter(function (m) {
        return m.kind === "memory" && !m.tainted && (m.pinned || Number(m.temperature || 0) >= 0.72);
      });
      hotMembers.slice(0, 5).forEach(function (hm, hi) {
        var ah = hash01(hm.id + ":amb");
        cloudVolumes.push({
          cluster_id: cl.cluster_id,
          species: "amber_core",
          variant: hi % 4,
          x: hm.x + (ah - 0.5) * 16,
          y: hm.y + (hash01(hm.id + ":amby") - 0.5) * 14,
          z: hm.z - 6,
          radius: 68 + hm.signalStrength * 58,
          rot: (ah - 0.5) * Math.PI,
          alpha: 0.56 + hm.signalStrength * 0.26,
        });
      });
    });

    // 5) Discontinuous sweeping dust & reflection bridges connecting clusters along real edges
    var edges = rawEdges.filter(function (e) {
      return Boolean(byId[e.source] && byId[e.target]);
    });
    var bridgeBudget = 0;
    edges.forEach(function (ed, eIdx) {
      if (bridgeBudget >= 24 || ed.kind === "co_domain") return;
      var na = byId[ed.source];
      var nb = byId[ed.target];
      if (!na || !nb || na.cluster_id === nb.cluster_id) return;
      bridgeBudget++;
      for (var k = 1; k <= 2; k++) {
        var frac = k / 3;
        var jh = hash01(ed.source + ":" + ed.target + ":" + k);
        cloudVolumes.push({
          cluster_id: na.cluster_id,
          species: ed.kind === "evolution" ? "amber_core" : k === 1 ? "umber_veil" : "deep_indigo",
          variant: (eIdx + k) % 4,
          x: na.x + (nb.x - na.x) * frac + (jh - 0.5) * 44,
          y: na.y + (nb.y - na.y) * frac + (hash01("by" + eIdx + k) - 0.5) * 36,
          z: na.z + (nb.z - na.z) * frac + (hash01("bz" + eIdx + k) - 0.5) * 44,
          radius: 72 + jh * 50,
          rot: Math.atan2(nb.y - na.y, nb.x - na.x),
          alpha: 0.32 + jh * 0.16,
        });
      }
    });

    return {
      nodes: nodes,
      edges: edges,
      byId: byId,
      clusters: clusters,
      cloudVolumes: cloudVolumes,
    };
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
    if (!node) return '<div class="neb-content-box">点击任意星云亮核即可查看记忆正文、来源任务与关联证据。</div>';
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
        '<div class="neb-meta-cell"><span>归属星云团</span><strong>' +
        esc(cluster ? cluster.name : "综合云团") +
        "</strong></div>" +
        '<div class="neb-meta-cell"><span>生成记忆核</span><strong>' +
        esc(node.spawned_count || 0) +
        " 条</strong></div>" +
        "</div></div>" +
        '<div class="neb-insp-section"><h3>关联记忆亮核（' +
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

    var safeOriginUrl = node.origin_mission_id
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
      '<div class="neb-meta-cell"><span>归属星云团</span><strong>' +
      esc(cluster ? cluster.name : "综合云团") +
      "</strong></div>" +
      '<div class="neb-meta-cell"><span>来源 / 命中</span><strong>' +
      esc((node.origin_title ? String(node.origin_title).slice(0, 12) : layerLabel(node.layer)) + " · " + (node.access_count || 0) + "次") +
      "</strong></div>" +
      "</div></div>" +
      '<div class="neb-insp-section"><h3>关联证据与记忆（' +
      related.length +
      "）</h3>" +
      '<div class="neb-edge-list">' +
      (relatedHtml || '<div class="neb-content-box">当前为独立亮核，暂无直接关联边。</div>') +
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
    sampleCoronaLut: sampleCoronaLut,
    computeNodeSignalStrength: computeNodeSignalStrength,
    project3D: project3D,
    panCamera3D: panCamera3D,
    getDepthTier: getDepthTier,
    easeOutQuart: easeOutQuart,
    snapshotCamera: snapshotCamera,
    interpolateCamera: interpolateCamera,
    isCameraSettled: isCameraSettled,
    shouldContinueAnimationLoop: shouldContinueAnimationLoop,
    computeNebula3DLayout: computeNebula3DLayout,
    computeConnectedSet: computeConnectedSet,
    renderInspectorHtml: renderInspectorHtml,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = NebulaUI;
    return;
  }
  root.NebulaUI = NebulaUI;

  /* Procedural Painterly Corona Australis Volumetric Brushstroke Texture Generator
   * Synthesizes asymmetric domain-warped fBm wisps with frayed dusty edges (never circular balls!) */
  var SPECIES_PALETTES = {
    dark_dust: {
      // Pitch obsidian-black molecular dust core + rich backlit rust-umber rim
      inner: [1, 1, 3],
      mid: [10, 6, 5],
      outer: [56, 28, 14],
      composite: "source-over",
      ridgePow: 0.92,
    },
    umber_veil: {
      // Rich burnt-mahogany / espresso molecular dust rim (zero muddy gray!)
      inner: [108, 54, 24],
      mid: [54, 26, 12],
      outer: [12, 6, 4],
      composite: "source-over",
      ridgePow: 1.22,
    },
    deep_indigo: {
      // Saturated royal sapphire-cobalt reflection nebula outer veil
      inner: [34, 118, 248],
      mid: [12, 54, 174],
      outer: [4, 14, 62],
      composite: "screen",
      ridgePow: 1.04,
    },
    ice_blue: {
      // Iconic NGC 6726 / NGC 6727 electric cerulean -> luminous glacier-blue reflection dust
      inner: [216, 245, 255],
      mid: [48, 158, 255],
      outer: [12, 54, 152],
      composite: "screen",
      ridgePow: 0.96,
    },
    amber_core: {
      // Iconic R Coronae Australis vivid burnt-amber -> incandescent warm-gold pocket
      inner: [255, 238, 178],
      mid: [244, 134, 34],
      outer: [108, 38, 6],
      composite: "screen",
      ridgePow: 1.02,
    },
  };

  function createPainterlyCloudTexture(species, variant) {
    var spec = SPECIES_PALETTES[species] || SPECIES_PALETTES.ice_blue;
    var size = 152;
    var c = document.createElement("canvas");
    c.width = size;
    c.height = size;
    var g = c.getContext("2d");
    var img = g.createImageData(size, size);
    var data = img.data;
    var half = size * 0.5;
    var seedX = variant * 13.7 + hash01(species + ":sx") * 40;
    var seedY = variant * 21.3 + hash01(species + ":sy") * 40;
    var stretchY = 1.45 + (variant % 3) * 0.25; // Elongated sweeping filament shape!

    for (var py = 0; py < size; py++) {
      var ny = ((py - half) / half) * stretchY;
      for (var px = 0; px < size; px++) {
        var nx = (px - half) / half;
        var r = Math.hypot(nx, ny);
        if (r >= 1.0) continue;

        // Domain-warped organic brushstrokes ("Van Gogh" Corona Australis dust swirls)
        var wx = nx * 2.4 + seedX;
        var wy = ny * 2.4 + seedY;
        var warpA = (fbm2D(wx + 1.9, wy - 2.3, 3) - 0.5) * 1.45;
        var warpB = (fbm2D(wx - 3.7, wy + 4.1, 3) - 0.5) * 1.45;
        var n1 = fbm2D(wx + warpA, wy + warpB, 4);
        var n2 = fbm2D(wx * 2.3 - warpB * 0.7, wy * 2.3 + warpA * 0.7, 2);

        // High-contrast ridged filament envelope (vivid sweeps next to deep dark rifts)
        var ridge = 1 - Math.abs(n2 * 2 - 1);
        var env = Math.pow(Math.max(0, 1 - r), 1.22);
        var wisp = smoothstep(0.32, 0.74, n1 * 0.64 + ridge * 0.36);
        var density = Math.pow(clamp(env * wisp * 1.95, 0, 1), spec.ridgePow);
        if (density <= 0.008) continue;

        // Subtle grain in faint outer edges only
        var edgeGrain = (hash2D(px * 2 + variant, py * 2 + 7) - 0.5) * (1 - density) * 0.1;
        var alpha = clamp(density + edgeGrain, 0, 1);

        // Color gradient from outer dusty rim -> mid -> bright/dense inner core
        var rCol, gCol, bCol;
        if (density < 0.48) {
          var k1 = density / 0.48;
          rCol = spec.outer[0] + (spec.mid[0] - spec.outer[0]) * k1;
          gCol = spec.outer[1] + (spec.mid[1] - spec.outer[1]) * k1;
          bCol = spec.outer[2] + (spec.mid[2] - spec.outer[2]) * k1;
        } else {
          var k2 = (density - 0.48) / 0.52;
          rCol = spec.mid[0] + (spec.inner[0] - spec.mid[0]) * k2;
          gCol = spec.mid[1] + (spec.inner[1] - spec.mid[1]) * k2;
          bCol = spec.mid[2] + (spec.inner[2] - spec.mid[2]) * k2;
        }

        var idx = (py * size + px) * 4;
        data[idx] = clamp(Math.round(rCol), 0, 255);
        data[idx + 1] = clamp(Math.round(gCol), 0, 255);
        data[idx + 2] = clamp(Math.round(bCol), 0, 255);
        data[idx + 3] = clamp(Math.round(alpha * 255), 0, 255);
      }
    }
    g.putImageData(img, 0, 0);
    return { canvas: c, composite: spec.composite };
  }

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
    var btnModeOrbit = document.getElementById("nebula-mode-orbit");
    var btnModePan = document.getElementById("nebula-mode-pan");
    var btnContour = document.getElementById("nebula-contour-btn");
    var elGain = document.getElementById("nebula-gain");
    var elGainReadout = document.getElementById("nebula-gain-readout");
    var elCbCanvas = document.getElementById("nebula-colorbar-canvas");

    var motionQuery =
      typeof window !== "undefined" && window.matchMedia
        ? window.matchMedia("(prefers-reduced-motion: reduce)")
        : null;
    var prefersReducedMotion = Boolean(motionQuery && motionQuery.matches);

    var state = {
      raw: null,
      nodes: [],
      edges: [],
      byId: {},
      clusters: [],
      clustersById: {},
      cloudVolumes: [],
      projectedById: {},
      spriteCache: {},
      selectedId: "",
      hoverId: "",
      activeClusterId: "",
      tempFilter: "",
      searchQuery: "",
      navMode: "orbit", // "orbit" (left=rotate, right/Shift=pan) | "pan" (left=pan, right=rotate)
      showContours: true,
      signalGain: 1.15,
      reducedMotion: prefersReducedMotion,
      rafId: 0,
      camFlight: null,
      preFocusCam: null,
      preFocusClusterId: "",
      cam: {
        yaw: 0.34,
        pitch: 0.22,
        distance: 880,
        tx: 0,
        ty: 0,
        tz: 0,
        targetYaw: 0.34,
        targetPitch: 0.22,
        targetDistance: 880,
        targetTx: 0,
        targetTy: 0,
        targetTz: 0,
        focal: 780,
      },
      baseDistance: 880,
      width: window.innerWidth,
      height: window.innerHeight,
      dpr: Math.min(2, window.devicePixelRatio || 1),
      dragMode: "",
      pointerMoved: false,
      dragStart: { x: 0, y: 0, yaw: 0, pitch: 0, tx: 0, ty: 0, tz: 0 },
      deepStars: [],
    };

    // Deterministic static 3D deep-space starfield + subtle distant globular cluster accent (NGC 6723 nod)
    var starTints = ["#eef6ff", "#98ccff", "#fff0d2", "#cfe6ff", "#ffc882", "#b4d6ff"];
    for (var s = 0; s < 580; s++) {
      var u = hash01("ds_u:" + s);
      var v = hash01("ds_v:" + s);
      var th = u * Math.PI * 2;
      var ph = Math.acos(2 * v - 1);
      var rad = 2200 + hash01("ds_r:" + s) * 1400;
      var sz = 0.45 + Math.pow(hash01("ds_s:" + s), 2.3) * 1.85;
      state.deepStars.push({
        x: Math.sin(ph) * Math.cos(th) * rad,
        y: Math.cos(ph) * rad,
        z: Math.sin(ph) * Math.sin(th) * rad,
        r: sz,
        alpha: 0.36 + hash01("ds_a:" + s) * 0.62,
        tint: starTints[s % starTints.length],
        bright: sz > 1.5,
      });
    }
    // Distant quiet globular cluster tucked in far upper-right background sky
    for (var gc = 0; gc < 65; gc++) {
      var ga = hash01("gc_a:" + gc) * Math.PI * 2;
      var gb = hash01("gc_b:" + gc) * Math.PI * 2;
      var gr = Math.pow(hash01("gc_r:" + gc), 1.7) * 135;
      state.deepStars.push({
        x: 1180 + Math.cos(ga) * Math.cos(gb) * gr,
        y: -760 + Math.sin(gb) * gr,
        z: 1960 + Math.sin(ga) * Math.cos(gb) * gr,
        r: 0.42 + (1 - gr / 135) * 0.85,
        alpha: 0.32 + (1 - gr / 135) * 0.56,
        tint: gc % 3 === 0 ? "#ffe5c0" : "#e5eefc",
        bright: false,
      });
    }

    function getTexture(species, variant) {
      var key = species + ":" + variant;
      if (!state.spriteCache[key]) {
        state.spriteCache[key] = createPainterlyCloudTexture(species, variant);
      }
      return state.spriteCache[key];
    }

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
        var rel = 1 - y / Math.max(1, h - 1);
        var rgb = sampleCoronaLut(rel);
        for (var x = 0; x < w; x++) {
          var p = (y * w + x) * 4;
          img.data[p] = rgb[0];
          img.data[p + 1] = rgb[1];
          img.data[p + 2] = rgb[2];
          img.data[p + 3] = 255;
        }
      }
      c.putImageData(img, 0, 0);
    }

    function snapCameraToTarget() {
      state.camFlight = null;
      state.cam.yaw = state.cam.targetYaw;
      state.cam.pitch = state.cam.targetPitch;
      state.cam.distance = state.cam.targetDistance;
      state.cam.tx = state.cam.targetTx;
      state.cam.ty = state.cam.targetTy;
      state.cam.tz = state.cam.targetTz;
    }

    function requestRender() {
      if (state.rafId) return;
      state.rafId = requestAnimationFrame(drawFrame);
    }

    function startCameraFlight(targetPose, opts) {
      var durationMs = opts && typeof opts.durationMs === "number" ? opts.durationMs : 420;
      var onArrive = opts && typeof opts.onArrive === "function" ? opts.onArrive : null;
      var to = {
        yaw: typeof targetPose.yaw === "number" ? targetPose.yaw : state.cam.targetYaw,
        pitch: typeof targetPose.pitch === "number" ? targetPose.pitch : state.cam.targetPitch,
        distance:
          typeof targetPose.distance === "number" ? targetPose.distance : state.cam.targetDistance,
        tx: typeof targetPose.tx === "number" ? targetPose.tx : state.cam.targetTx,
        ty: typeof targetPose.ty === "number" ? targetPose.ty : state.cam.targetTy,
        tz: typeof targetPose.tz === "number" ? targetPose.tz : state.cam.targetTz,
      };
      state.cam.targetYaw = to.yaw;
      state.cam.targetPitch = to.pitch;
      state.cam.targetDistance = to.distance;
      state.cam.targetTx = to.tx;
      state.cam.targetTy = to.ty;
      state.cam.targetTz = to.tz;
      if (state.reducedMotion || durationMs <= 0) {
        snapCameraToTarget();
        if (onArrive) onArrive();
        requestRender();
        return;
      }
      state.camFlight = {
        from: snapshotCamera(state.cam),
        to: to,
        startMs: typeof performance !== "undefined" ? performance.now() : Date.now(),
        durationMs: durationMs,
        onArrive: onArrive,
      };
      requestRender();
    }

    function syncReadouts() {
      var tier = getDepthTier(state.cam.distance);
      var zoomRatio = state.baseDistance / Math.max(120, state.cam.distance);
      if (elZoomReadout) elZoomReadout.textContent = "缩放: " + zoomRatio.toFixed(2) + "×";
      if (elLodBadge) elLodBadge.textContent = "景深: " + tier.label;
      if (elLayerReadout) {
        var cl = state.activeClusterId ? state.clustersById[state.activeClusterId] : null;
        var txt = cl ? cl.name : "全部星云团";
        if (state.tempFilter) txt += " · " + tempBandLabel(state.tempFilter);
        elLayerReadout.textContent = "图层: " + txt;
      }
      if (btnModeOrbit && btnModePan) {
        btnModeOrbit.classList.toggle("active", state.navMode === "orbit");
        btnModeOrbit.setAttribute("aria-pressed", state.navMode === "orbit" ? "true" : "false");
        btnModePan.classList.toggle("active", state.navMode === "pan");
        btnModePan.setAttribute("aria-pressed", state.navMode === "pan" ? "true" : "false");
      }
      if (btnContour) {
        btnContour.classList.toggle("active", state.showContours);
        btnContour.setAttribute("aria-pressed", state.showContours ? "true" : "false");
      }
      if (elGainReadout) {
        elGainReadout.textContent = state.signalGain.toFixed(2) + "×";
      }
    }

    function resizeCanvas() {
      state.width = window.innerWidth;
      state.height = window.innerHeight;
      state.dpr = Math.min(2, window.devicePixelRatio || 1);
      state.cam.focal = Math.min(state.width, state.height) * 0.94;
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
        if (state.reducedMotion) {
          var cb = state.camFlight && state.camFlight.onArrive;
          snapCameraToTarget();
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
      if (!state.preFocusCam) {
        state.preFocusCam = snapshotCamera(state.cam);
        state.preFocusClusterId = state.activeClusterId || "";
      }
    }

    function flyToNodes(targetNodes, closeUp, durationMs) {
      var list = targetNodes && targetNodes.length ? targetNodes : state.nodes;
      if (!list.length) {
        startCameraFlight({ tx: 0, ty: 0, tz: 0, distance: 880 }, { durationMs: durationMs || 400 });
        return;
      }
      var cx = 0,
        cy = 0,
        cz = 0;
      list.forEach(function (n) {
        cx += n.x;
        cy += n.y;
        cz += n.z;
      });
      cx /= list.length;
      cy /= list.length;
      cz /= list.length;

      var maxR = 80;
      list.forEach(function (n) {
        var d = Math.hypot(n.x - cx, n.y - cy, n.z - cz) + 28;
        if (d > maxR) maxR = d;
      });
      var dist = closeUp
        ? clamp(maxR * 2.1, 240, 390)
        : clamp(maxR * 2.25, 620, 1140);
      if (!closeUp) state.baseDistance = dist;
      startCameraFlight({ tx: cx, ty: cy, tz: cz, distance: dist }, { durationMs: durationMs || 420 });
    }

    function flyToCluster(clusterId) {
      var members = state.nodes.filter(function (n) {
        return n.cluster_id === clusterId;
      });
      if (!members.length) return;
      capturePreFocusIfNeeded();
      state.activeClusterId = clusterId;
      renderCloudDock();
      flyToNodes(members, true, 430);
    }

    function focusNode(nodeId, targetDist) {
      var node = state.byId[nodeId];
      if (!node) return;
      var wasOpen = Boolean(state.selectedId && !elInspector.hidden);
      capturePreFocusIfNeeded();
      if (node.cluster_id) state.activeClusterId = node.cluster_id;
      renderCloudDock();
      state.selectedId = nodeId;
      var destDist =
        typeof targetDist === "number" ? targetDist : Math.min(state.cam.targetDistance, 310);

      if (wasOpen || state.reducedMotion) {
        openInspector(nodeId, false);
        startCameraFlight(
          { tx: node.x, ty: node.y, tz: node.z, distance: destDist },
          { durationMs: 360 }
        );
      } else {
        startCameraFlight(
          { tx: node.x, ty: node.y, tz: node.z, distance: destDist },
          {
            durationMs: 420,
            onArrive: function () {
              if (state.selectedId === nodeId) {
                openInspector(nodeId, true);
              }
            },
          }
        );
      }
    }

    function exitFocusToPreviousCamera() {
      state.selectedId = "";
      elInspector.hidden = true;
      elInspector.classList.remove("is-settling");
      if (shell) shell.dataset.inspectorOpen = "false";
      if (state.preFocusCam) {
        var bookmark = state.preFocusCam;
        var prevCl = state.preFocusClusterId || "";
        state.preFocusCam = null;
        state.preFocusClusterId = "";
        state.activeClusterId = prevCl;
        renderCloudDock();
        startCameraFlight(bookmark, { durationMs: 380 });
      } else {
        requestRender();
      }
    }

    function nodeMatchesFilter(n) {
      if (state.activeClusterId && n.cluster_id !== state.activeClusterId) return false;
      if (state.tempFilter && n.kind === "memory" && n.temperature_band !== state.tempFilter) {
        return false;
      }
      var q = state.searchQuery.trim().toLowerCase();
      if (q) {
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
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    }

    function hitTestCore(sx, sy) {
      var best = null;
      var bestDepth = Infinity;
      for (var i = 0; i < state.nodes.length; i++) {
        var n = state.nodes[i];
        var p = state.projectedById[n.id];
        if (!p || !p.visible) continue;
        var hitR = Math.max(12, Math.min(26, (n.coreRadius || 8) * p.scale + 7));
        var dx = sx - p.sx;
        var dy = sy - p.sy;
        if (dx * dx + dy * dy <= hitR * hitR && p.depth < bestDepth) {
          best = n;
          bestDepth = p.depth;
        }
      }
      return best;
    }

    function drawDelicateGlint(sx, sy, len, colorRgba, alpha) {
      if (len < 7 || alpha <= 0.04) return;
      ctx.save();
      ctx.globalCompositeOperation = "screen";
      ctx.globalAlpha = alpha;
      var hGrad = ctx.createLinearGradient(sx - len, sy, sx + len, sy);
      hGrad.addColorStop(0, "rgba(255,255,255,0)");
      hGrad.addColorStop(0.46, colorRgba);
      hGrad.addColorStop(0.5, "#fffaf0");
      hGrad.addColorStop(0.54, colorRgba);
      hGrad.addColorStop(1, "rgba(255,255,255,0)");
      ctx.strokeStyle = hGrad;
      ctx.lineWidth = Math.max(0.75, len * 0.032);
      ctx.beginPath();
      ctx.moveTo(sx - len, sy);
      ctx.lineTo(sx + len, sy);
      ctx.stroke();

      var vGrad = ctx.createLinearGradient(sx, sy - len, sx, sy + len);
      vGrad.addColorStop(0, "rgba(255,255,255,0)");
      vGrad.addColorStop(0.46, colorRgba);
      vGrad.addColorStop(0.5, "#fffaf0");
      vGrad.addColorStop(0.54, colorRgba);
      vGrad.addColorStop(1, "rgba(255,255,255,0)");
      ctx.strokeStyle = vGrad;
      ctx.beginPath();
      ctx.moveTo(sx, sy - len);
      ctx.lineTo(sx, sy + len);
      ctx.stroke();
      ctx.restore();
    }

    /* Main 3D Painter's Algorithm Renderer (Strictly On-Demand, Zero Idle rAF!) */
    function drawFrame() {
      state.rafId = 0;

      if (state.reducedMotion) {
        if (state.camFlight) {
          var rmCb = state.camFlight.onArrive;
          snapCameraToTarget();
          if (rmCb) rmCb();
        } else {
          snapCameraToTarget();
        }
      } else if (state.camFlight) {
        var fl = state.camFlight;
        var nowMs = typeof performance !== "undefined" ? performance.now() : Date.now();
        var prog = fl.durationMs > 0 ? (nowMs - fl.startMs) / fl.durationMs : 1;
        if (prog >= 1) {
          var cb = fl.onArrive;
          snapCameraToTarget();
          if (cb) cb();
        } else {
          var pose = interpolateCamera(fl.from, fl.to, prog);
          state.cam.yaw = pose.yaw;
          state.cam.pitch = pose.pitch;
          state.cam.distance = pose.distance;
          state.cam.tx = pose.tx;
          state.cam.ty = pose.ty;
          state.cam.tz = pose.tz;
        }
      } else {
        state.cam.yaw += (state.cam.targetYaw - state.cam.yaw) * 0.16;
        state.cam.pitch += (state.cam.targetPitch - state.cam.pitch) * 0.16;
        state.cam.distance += (state.cam.targetDistance - state.cam.distance) * 0.16;
        state.cam.tx += (state.cam.targetTx - state.cam.tx) * 0.16;
        state.cam.ty += (state.cam.targetTy - state.cam.ty) * 0.16;
        state.cam.tz += (state.cam.targetTz - state.cam.tz) * 0.16;
        if (!state.dragMode && isCameraSettled(state.cam)) {
          snapCameraToTarget();
        }
      }

      syncReadouts();

      ctx.save();
      ctx.setTransform(state.dpr, 0, 0, state.dpr, 0, 0);

      // 1. Pitch-black obsidian deep-space backdrop for crisp Corona Australis contrast
      var bgGrad = ctx.createRadialGradient(
        state.width * 0.48,
        state.height * 0.46,
        24,
        state.width * 0.5,
        state.height * 0.5,
        Math.max(state.width, state.height) * 0.85
      );
      bgGrad.addColorStop(0, "#050812");
      bgGrad.addColorStop(0.5, "#020308");
      bgGrad.addColorStop(1, "#000103");
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, state.width, state.height);

      // 2. Crisp static 3D spherical background starfield (occluded naturally by foreground dark dust!)
      var skyCam = {
        yaw: state.cam.yaw,
        pitch: state.cam.pitch,
        distance: 20,
        tx: 0,
        ty: 0,
        tz: 0,
        focal: state.cam.focal,
      };
      for (var ds = 0; ds < state.deepStars.length; ds++) {
        var st = state.deepStars[ds];
        var dp = project3D(st.x, st.y, st.z, skyCam, state.width, state.height);
        if (!dp.visible || dp.sx < -4 || dp.sx > state.width + 4 || dp.sy < -4 || dp.sy > state.height + 4) {
          continue;
        }
        ctx.globalAlpha = st.alpha;
        ctx.fillStyle = st.tint;
        ctx.beginPath();
        ctx.arc(dp.sx, dp.sy, st.r, 0, Math.PI * 2);
        ctx.fill();
        if (st.bright) {
          drawDelicateGlint(dp.sx, dp.sy, 8.5, "rgba(130,198,255,0.58)", st.alpha * 0.55);
        }
      }
      ctx.globalAlpha = 1;

      // 3. Project all 3D nodes & volumetric Corona Australis cloud wisps into a unified Z-sorted queue
      state.projectedById = {};
      var renderQueue = [];

      for (var ni = 0; ni < state.nodes.length; ni++) {
        var nd = state.nodes[ni];
        var np = project3D(nd.x, nd.y, nd.z, state.cam, state.width, state.height);
        state.projectedById[nd.id] = np;
        if (np.visible) {
          renderQueue.push({ kind: "core", depth: np.depth, node: nd, p: np });
        }
      }

      for (var ci = 0; ci < state.cloudVolumes.length; ci++) {
        var vol = state.cloudVolumes[ci];
        var vp = project3D(vol.x, vol.y, vol.z, state.cam, state.width, state.height);
        if (!vp.visible) continue;
        var pr = vol.radius * vp.scale;
        if (
          pr < 6 ||
          vp.sx + pr < -40 ||
          vp.sx - pr > state.width + 40 ||
          vp.sy + pr < -40 ||
          vp.sy - pr > state.height + 40
        ) {
          continue;
        }
        renderQueue.push({ kind: "volume", depth: vp.depth, vol: vol, p: vp, pr: pr });
      }

      // True Painter's Algorithm far -> near so dark molecular dust genuinely occludes rear gas & stars!
      renderQueue.sort(function (a, b) {
        return b.depth - a.depth;
      });

      var gain = state.signalGain;

      for (var qi = 0; qi < renderQueue.length; qi++) {
        var item = renderQueue[qi];

        if (item.kind === "volume") {
          var v = item.vol;
          var dimmedCluster = Boolean(state.activeClusterId && state.activeClusterId !== v.cluster_id);
          // Gently part close foreground clouds when flying deep inside a cluster!
          var interiorSoften = item.depth < 250 ? clamp(item.depth / 250, 0.24, 1.0) : 1.0;
          var tex = getTexture(v.species, v.variant);
          var baseAlpha = v.alpha * interiorSoften * (dimmedCluster ? 0.34 : 1.0);
          var finalAlpha =
            v.species === "dark_dust"
              ? clamp(baseAlpha, 0, 0.96)
              : v.species === "umber_veil"
                ? clamp(baseAlpha * (0.85 + gain * 0.15), 0, 0.72)
                : clamp(baseAlpha * gain, 0, 0.98);

          ctx.save();
          ctx.globalCompositeOperation = tex.composite;
          ctx.globalAlpha = finalAlpha;
          ctx.translate(item.p.sx, item.p.sy);
          ctx.rotate(v.rot);
          ctx.drawImage(tex.canvas, -item.pr, -item.pr, item.pr * 2, item.pr * 2);
          ctx.restore();
          continue;
        }

        // Embedded 3D Memory Core (PSF-softened luminous core, never cartoon neon!)
        var n = item.node;
        var p = item.p;
        var matches = nodeMatchesFilter(n);
        var isSel = n.id === state.selectedId;
        var isHov = n.id === state.hoverId;
        var sig = n.signalStrength || 0.4;
        var coreAlpha = matches ? 1.0 : 0.22;
        if (n.superseded_by && !isSel) coreAlpha *= 0.55;

        var rCore = clamp((n.coreRadius || 7) * p.scale, 2.2, 16);
        var haloR = rCore * (n.kind === "mission" ? 3.2 : 4.2);

        ctx.save();
        ctx.globalAlpha = coreAlpha;

        // Vivid optical reflection halo around the embedded core (high-contrast sapphire & amber!)
        var isHotAmber = n.kind === "memory" && !n.tainted && (n.pinned || Number(n.temperature || 0) >= 0.78);
        var haloGrad = ctx.createRadialGradient(p.sx, p.sy, 0, p.sx, p.sy, haloR);
        if (n.kind === "mission") {
          haloGrad.addColorStop(0, "rgba(226, 245, 255, 0.96)");
          haloGrad.addColorStop(0.28, "rgba(68, 166, 255, 0.58)");
          haloGrad.addColorStop(0.65, "rgba(20, 72, 184, 0.22)");
          haloGrad.addColorStop(1, "rgba(8, 24, 78, 0)");
        } else if (n.tainted) {
          haloGrad.addColorStop(0, "rgba(242, 146, 138, 0.8)");
          haloGrad.addColorStop(0.38, "rgba(168, 68, 64, 0.34)");
          haloGrad.addColorStop(1, "rgba(60, 20, 22, 0)");
        } else if (isHotAmber) {
          haloGrad.addColorStop(0, "rgba(255, 252, 238, 1.0)");
          haloGrad.addColorStop(0.26, "rgba(255, 164, 52, 0.78)");
          haloGrad.addColorStop(0.6, "rgba(218, 96, 22, 0.3)");
          haloGrad.addColorStop(1, "rgba(64, 24, 6, 0)");
        } else {
          haloGrad.addColorStop(0, "rgba(244, 251, 255, 0.98)");
          haloGrad.addColorStop(0.26, "rgba(56, 168, 255, 0.72)");
          haloGrad.addColorStop(0.62, "rgba(18, 78, 206, 0.28)");
          haloGrad.addColorStop(1, "rgba(6, 22, 74, 0)");
        }
        ctx.globalCompositeOperation = "screen";
        ctx.fillStyle = haloGrad;
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, haloR, 0, Math.PI * 2);
        ctx.fill();

        // Compact luminous core center (sharp bright jewel point inside reflection halo)
        ctx.globalCompositeOperation = "source-over";
        ctx.fillStyle = n.tainted
          ? "#e6928a"
          : isHotAmber
            ? "#fffbf0"
            : n.kind === "mission"
              ? "#e4f4ff"
              : "#f2f9ff";
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, Math.max(2.0, rCore * 0.44), 0, Math.PI * 2);
        ctx.fill();

        // Crisp 4-point optical glint on the brightest pinned/hot & key reflection cores
        if (isHotAmber && sig >= 0.8 && p.scale > 0.55 && matches) {
          drawDelicateGlint(p.sx, p.sy, Math.min(28, rCore * 3.1), "rgba(255,196,104,0.82)", 0.8);
        } else if (!n.tainted && sig >= 0.74 && p.scale > 0.6 && matches) {
          drawDelicateGlint(p.sx, p.sy, Math.min(22, rCore * 2.5), "rgba(118,204,255,0.74)", 0.68);
        }

        // Muted dashed ring for tainted/archived records when hovered or zoomed
        if ((n.tainted || n.superseded_by) && (isSel || isHov || state.cam.distance < 520)) {
          ctx.strokeStyle = n.tainted ? "rgba(207, 123, 123, 0.6)" : "rgba(148, 164, 188, 0.4)";
          ctx.lineWidth = 0.85;
          ctx.setLineDash([2, 2]);
          ctx.beginPath();
          ctx.arc(p.sx, p.sy, Math.max(6, rCore + 2.5), 0, Math.PI * 2);
          ctx.stroke();
          ctx.setLineDash([]);
        }
        ctx.restore();
      }

      // 4. Selected cluster 3D-projected irregular iso-density contour loops (when 等值轮廓 is ON)
      if (state.showContours && state.activeClusterId && state.clustersById[state.activeClusterId]) {
        var selCluster = state.clustersById[state.activeClusterId];
        var shells = selCluster.contourShells || [];
        var cAlphas = [0.46, 0.3, 0.18];
        shells.forEach(function (sh, sIdx) {
          ctx.save();
          ctx.strokeStyle = "rgba(210, 228, 248, " + (cAlphas[sIdx] || 0.24) + ")";
          ctx.lineWidth = sIdx === 0 ? 1.0 : 0.8;
          ctx.beginPath();
          var started = false;
          var firstPt = null;
          for (var pi = 0; pi < sh.points.length; pi++) {
            var pt = sh.points[pi];
            var pp = project3D(pt.x, pt.y, pt.z, state.cam, state.width, state.height);
            if (!pp.visible) {
              started = false;
              continue;
            }
            if (!started) {
              ctx.moveTo(pp.sx, pp.sy);
              firstPt = pp;
              started = true;
            } else {
              ctx.lineTo(pp.sx, pp.sy);
            }
          }
          if (started && firstPt) ctx.lineTo(firstPt.sx, firstPt.sy);
          ctx.stroke();
          ctx.restore();
        });
      }

      // 5. Highlight ONLY the currently selected core's direct 3D relationships (zero default lines!)
      if (state.selectedId && state.byId[state.selectedId] && state.projectedById[state.selectedId]) {
        var selP = state.projectedById[state.selectedId];
        if (selP.visible) {
          state.edges.forEach(function (ed) {
            if (ed.source !== state.selectedId && ed.target !== state.selectedId) return;
            var otherId = ed.source === state.selectedId ? ed.target : ed.source;
            var oP = state.projectedById[otherId];
            if (!oP || !oP.visible) return;
            var dx = oP.sx - selP.sx;
            var dy = oP.sy - selP.sy;
            var dist = Math.hypot(dx, dy) || 1;
            var mx = (selP.sx + oP.sx) * 0.5 - (dy / dist) * Math.min(26, dist * 0.11);
            var my = (selP.sy + oP.sy) * 0.5 + (dx / dist) * Math.min(26, dist * 0.11);

            ctx.save();
            ctx.strokeStyle =
              ed.kind === "evolution"
                ? "rgba(242, 214, 164, 0.65)"
                : ed.kind === "origin"
                  ? "rgba(154, 198, 240, 0.58)"
                  : "rgba(192, 212, 234, 0.38)";
            ctx.lineWidth = ed.kind === "evolution" ? 1.15 : 0.9;
            if (ed.kind === "semantic" || ed.kind === "co_domain") {
              ctx.setLineDash([3, 4]);
            }
            ctx.beginPath();
            ctx.moveTo(selP.sx, selP.sy);
            ctx.quadraticCurveTo(mx, my, oP.sx, oP.sy);
            ctx.stroke();
            ctx.setLineDash([]);

            ctx.strokeStyle = "rgba(218, 234, 250, 0.48)";
            ctx.lineWidth = 0.85;
            ctx.beginPath();
            ctx.arc(oP.sx, oP.sy, 4.5, 0, Math.PI * 2);
            ctx.stroke();

            if (dist > 48) {
              ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
              ctx.fillStyle = "rgba(218, 230, 246, 0.78)";
              ctx.textAlign = "center";
              ctx.fillText(edgeKindLabel(ed.kind), mx, my - 4);
            }
            ctx.restore();
          });
        }
      }

      // 6. Progressive depth labels: hidden at default overview, gently disclosed on zoom-in or search
      var tier = getDepthTier(state.cam.distance);
      var query = state.searchQuery.trim();
      if (tier.showLabels || query) {
        var placed = [];
        var labelOk = function (x, y, w, h) {
          for (var li = 0; li < placed.length; li++) {
            var b = placed[li];
            if (!(x + w < b.x || x > b.x + b.w || y + h < b.y || y > b.y + b.h)) return false;
          }
          placed.push({ x: x, y: y, w: w, h: h });
          return true;
        };

        ctx.save();
        ctx.font = "500 10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.textAlign = "left";
        var bySig = state.nodes.slice().sort(function (a, b) {
          return (b.signalStrength || 0) - (a.signalStrength || 0);
        });
        for (var li = 0; li < bySig.length; li++) {
          var ln = bySig[li];
          if (!nodeMatchesFilter(ln)) continue;
          if (!query && tier.majorOnly && (ln.signalStrength || 0) < 0.62 && ln.id !== state.selectedId) {
            continue;
          }
          var lp = state.projectedById[ln.id];
          if (!lp || !lp.visible) continue;
          if (lp.sx < 12 || lp.sx > state.width - 60 || lp.sy < 54 || lp.sy > state.height - 60) {
            continue;
          }
          var ltxt = String(ln.label || ln.title || "").slice(0, 18);
          var lw = ctx.measureText(ltxt).width + 8;
          var lx = lp.sx + 10;
          var ly = lp.sy - 6;
          if (labelOk(lx, ly - 10, lw, 14)) {
            ctx.fillStyle =
              ln.id === state.selectedId
                ? "rgba(246, 250, 255, 0.95)"
                : "rgba(202, 218, 238, 0.78)";
            ctx.fillText(ltxt, lx, ly);
          }
        }
        ctx.restore();
      }

      // 7. Hover ring + Precision Crosshair Reticle locked on selected core
      if (state.hoverId && state.hoverId !== state.selectedId && state.projectedById[state.hoverId]) {
        var hp = state.projectedById[state.hoverId];
        if (hp.visible) {
          ctx.save();
          ctx.strokeStyle = "rgba(218, 234, 250, 0.48)";
          ctx.lineWidth = 0.9;
          ctx.beginPath();
          ctx.arc(hp.sx, hp.sy, 9, 0, Math.PI * 2);
          ctx.stroke();
          ctx.restore();
        }
      }

      if (state.selectedId && state.projectedById[state.selectedId] && state.byId[state.selectedId]) {
        var sp = state.projectedById[state.selectedId];
        var sn = state.byId[state.selectedId];
        if (sp.visible) {
          var gap = 10;
          var arm = 26;
          ctx.save();
          ctx.strokeStyle = "rgba(240, 246, 255, 0.82)";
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

          ctx.strokeStyle = "rgba(214, 230, 248, 0.36)";
          ctx.lineWidth = 0.8;
          ctx.beginPath();
          ctx.arc(sp.sx, sp.sy, gap, 0, Math.PI * 2);
          ctx.stroke();

          ctx.font = "500 10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
          ctx.fillStyle = "rgba(234, 242, 252, 0.88)";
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
      }

      ctx.restore();

      if (
        shouldContinueAnimationLoop({
          dragging: Boolean(state.dragMode),
          flightActive: Boolean(state.camFlight),
          cam: state.cam,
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

      var layout = computeNebula3DLayout(data);
      state.nodes = layout.nodes;
      state.edges = layout.edges;
      state.byId = layout.byId;
      state.clusters = layout.clusters;
      state.cloudVolumes = layout.cloudVolumes;
      state.clustersById = {};
      state.clusters.forEach(function (c) {
        state.clustersById[c.cluster_id] = c;
      });

      elEmpty.hidden = state.nodes.length > 0;
      if (state.activeClusterId && !state.clustersById[state.activeClusterId]) {
        state.activeClusterId = "";
      }
      renderCloudDock();

      if (keepSelection && state.selectedId && state.byId[state.selectedId]) {
        openInspector(state.selectedId, false);
      } else {
        state.selectedId = "";
        state.preFocusCam = null;
        state.preFocusClusterId = "";
        elInspector.hidden = true;
        if (shell) shell.dataset.inspectorOpen = "false";
        flyToNodes(state.nodes, false, 0);
        snapCameraToTarget();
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

    /* Full 3D Orbit + Left/Right/Up/Down Pan + Dolly Zoom + Double-Click Fly-In */
    canvas.addEventListener("contextmenu", function (ev) {
      ev.preventDefault();
    });

    canvas.addEventListener("pointerdown", function (ev) {
      state.camFlight = null;
      state.pointerMoved = false;
      var wantPan =
        ev.button === 2 ||
        ev.button === 1 ||
        ev.shiftKey ||
        (ev.button === 0 && state.navMode === "pan");
      state.dragMode = wantPan ? "pan" : "orbit";
      state.dragStart = {
        x: ev.clientX,
        y: ev.clientY,
        yaw: state.cam.targetYaw,
        pitch: state.cam.targetPitch,
        tx: state.cam.targetTx,
        ty: state.cam.targetTy,
        tz: state.cam.targetTz,
      };
      canvas.classList.add("dragging");
      requestRender();
    });

    window.addEventListener("pointermove", function (ev) {
      if (state.dragMode) {
        var dx = ev.clientX - state.dragStart.x;
        var dy = ev.clientY - state.dragStart.y;
        if (Math.hypot(dx, dy) > 3) state.pointerMoved = true;
        elTooltip.hidden = true;
        if (state.dragMode === "orbit") {
          state.cam.targetYaw = state.dragStart.yaw - dx * 0.0055;
          state.cam.targetPitch = clamp(state.dragStart.pitch + dy * 0.005, -1.25, 1.25);
        } else {
          var panned = panCamera3D(
            {
              yaw: state.cam.yaw,
              pitch: state.cam.pitch,
              distance: state.cam.distance,
              focal: state.cam.focal,
              tx: state.dragStart.tx,
              ty: state.dragStart.ty,
              tz: state.dragStart.tz,
            },
            dx,
            dy
          );
          state.cam.targetTx = panned.tx;
          state.cam.targetTy = panned.ty;
          state.cam.targetTz = panned.tz;
        }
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
      if (!state.dragMode) return;
      state.dragMode = "";
      canvas.classList.remove("dragging");
      if (!state.pointerMoved) {
        var hit = hitTestCore(ev.clientX, ev.clientY);
        if (hit) {
          focusNode(hit.id);
          return;
        }
        if (state.selectedId || state.preFocusCam) {
          exitFocusToPreviousCamera();
        }
      }
    });

    canvas.addEventListener("dblclick", function (ev) {
      var hit = hitTestCore(ev.clientX, ev.clientY);
      if (hit) {
        focusNode(hit.id, 240);
      }
    });

    canvas.addEventListener(
      "wheel",
      function (ev) {
        ev.preventDefault();
        state.camFlight = null;
        var factor = ev.deltaY > 0 ? 1.12 : 0.88;
        state.cam.targetDistance = clamp(state.cam.targetDistance * factor, 155, 1600);
        if (state.reducedMotion) snapCameraToTarget();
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
        state.preFocusCam = null;
        state.preFocusClusterId = "";
        renderCloudDock();
        flyToNodes(state.nodes, false, 400);
      } else {
        flyToCluster(cid);
      }
    });

    btnModeOrbit.addEventListener("click", function () {
      state.navMode = "orbit";
      syncReadouts();
    });
    btnModePan.addEventListener("click", function () {
      state.navMode = "pan";
      syncReadouts();
    });

    btnContour.addEventListener("click", function () {
      state.showContours = !state.showContours;
      syncReadouts();
      requestRender();
      if (state.showContours && !state.activeClusterId) {
        showToast("等值轮廓已开启 · 选中星云团即显示 3D 轮廓");
      }
    });

    elGain.addEventListener("input", function () {
      state.signalGain = clamp(Number(elGain.value || 115) / 100, 0.5, 1.85);
      syncReadouts();
      requestRender();
    });

    document.getElementById("nebula-zoom-in").addEventListener("click", function () {
      state.camFlight = null;
      state.cam.targetDistance = clamp(state.cam.targetDistance * 0.74, 155, 1600);
      if (state.reducedMotion) snapCameraToTarget();
      requestRender();
    });
    document.getElementById("nebula-zoom-out").addEventListener("click", function () {
      state.camFlight = null;
      state.cam.targetDistance = clamp(state.cam.targetDistance * 1.32, 155, 1600);
      if (state.reducedMotion) snapCameraToTarget();
      requestRender();
    });

    document.querySelectorAll("[data-temp-filter]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.tempFilter = btn.dataset.tempFilter || "";
        document.querySelectorAll("[data-temp-filter]").forEach(function (b) {
          b.classList.toggle("active", b === btn);
        });
        requestRender();
      });
    });

    elSearch.addEventListener("input", function (ev) {
      state.searchQuery = ev.target.value || "";
      var q = state.searchQuery.trim();
      if (q) {
        var matched = state.nodes.filter(nodeMatchesFilter);
        if (matched.length >= 1 && matched.length <= 3) {
          flyToNodes(matched, true, 380);
          return;
        }
      }
      requestRender();
    });

    document.getElementById("nebula-reset-view").addEventListener("click", function () {
      state.preFocusCam = null;
      state.preFocusClusterId = "";
      state.activeClusterId = "";
      state.tempFilter = "";
      state.searchQuery = "";
      elSearch.value = "";
      state.selectedId = "";
      state.signalGain = 1.15;
      elGain.value = "115";
      elInspector.hidden = true;
      if (shell) shell.dataset.inspectorOpen = "false";
      renderCloudDock();
      document.querySelectorAll("[data-temp-filter]").forEach(function (b) {
        b.classList.toggle("active", (b.dataset.tempFilter || "") === "");
      });
      state.cam.targetYaw = 0.34;
      state.cam.targetPitch = 0.22;
      flyToNodes(state.nodes, false, 400);
    });

    document.getElementById("nebula-refresh").addEventListener("click", function () {
      loadNebula(true).then(function () {
        showToast("已刷新本地 3D 记忆星云");
      });
    });

    function triggerSeed(reset) {
      api("/api/dots/memories/nebula/seed-demo" + (reset ? "?reset=true" : ""), { method: "POST" })
        .then(function (res) {
          applyGraphData(res.nebula, false);
          showToast("已载入 " + (res.demo_count || 0) + " 条示例记忆星云（可随时无痕清空）");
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
      exitFocusToPreviousCamera();
    });

    // Keyboard: Esc returns to prior 3D viewpoint; Arrow keys pan left/right/up/down cleanly!
    document.addEventListener("keydown", function (ev) {
      var tag = ev.target && ev.target.tagName ? ev.target.tagName.toUpperCase() : "";
      if (ev.key === "Escape") {
        if (state.selectedId || state.preFocusCam) {
          ev.preventDefault();
          exitFocusToPreviousCamera();
        }
        return;
      }
      if (tag === "INPUT" || tag === "TEXTAREA") return;
      var step = 64;
      var pdx = 0,
        pdy = 0;
      if (ev.key === "ArrowLeft") pdx = step;
      else if (ev.key === "ArrowRight") pdx = -step;
      else if (ev.key === "ArrowUp") pdy = step;
      else if (ev.key === "ArrowDown") pdy = -step;
      else return;
      ev.preventDefault();
      state.camFlight = null;
      var next = panCamera3D(
        {
          yaw: state.cam.yaw,
          pitch: state.cam.pitch,
          distance: state.cam.distance,
          focal: state.cam.focal,
          tx: state.cam.targetTx,
          ty: state.cam.targetTy,
          tz: state.cam.targetTz,
        },
        pdx,
        pdy
      );
      state.cam.targetTx = next.tx;
      state.cam.targetTy = next.ty;
      state.cam.targetTz = next.tz;
      if (state.reducedMotion) snapCameraToTarget();
      requestRender();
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
            showToast("记忆亮核已升温强化");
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

    // Boot: strictly quiet on load, zero auto-orbit!
    renderColorbar();
    syncReadouts();
    loadNebula(false);
  });
})(typeof window !== "undefined" ? window : globalThis);
