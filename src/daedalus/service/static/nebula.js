/* Dae-Wings 3D Volumetric Memory Nebula Observatory
 * Zero-dependency 60fps 3D perspective engine with procedural volumetric gas clouds,
 * JWST/Hubble optical diffraction spikes, 3D curved filaments, and semantic zoom-in LOD.
 */
(function (root) {
  "use strict";

  function esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function layerLabel(layer) {
    var map = {
      procedural: "长期原则",
      semantic: "工作背景与偏好",
      episodic: "历史经历",
      working: "临时备忘",
    };
    return map[layer] || layer || "记忆";
  }

  function edgeKindLabel(kind) {
    var map = {
      origin: "任务生长",
      evolution: "认知演化",
      semantic: "语义缠绕",
      co_domain: "同域共振",
    };
    return map[kind] || kind || "关联";
  }

  function tempBandLabel(band) {
    if (band === "hot") return "🔥 核心底色";
    if (band === "warm") return "🌤️ 习得偏好";
    return "❄️ 渐冷淡忘";
  }

  function hash01(str) {
    var h = 2166136261;
    var s = String(str || "");
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return ((h >>> 0) % 10000) / 10000;
  }

  /* Parse hex `#rrggbb` into `{r, g, b}` */
  function hexToRgb(hex) {
    var h = String(hex || "#6c8cff").replace("#", "");
    if (h.length === 3) {
      h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
    }
    var n = parseInt(h, 16);
    if (isNaN(n)) return { r: 108, g: 140, b: 255 };
    return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
  }

  function rgba(rgb, a) {
    return "rgba(" + rgb.r + "," + rgb.g + "," + rgb.b + "," + Math.max(0, Math.min(1, a)).toFixed(4) + ")";
  }

  /* True 3D camera projection: world (x, y, z) -> screen (sx, sy, depth, scale, visible) */
  function project3D(wx, wy, wz, cam, width, height) {
    var dx = wx - cam.tx;
    var dy = wy - cam.ty;
    var dz = wz - cam.tz;

    var cosY = Math.cos(cam.yaw);
    var sinY = Math.sin(cam.yaw);
    var rx = dx * cosY - dz * sinY;
    var rz1 = dx * sinY + dz * cosY;

    var cosP = Math.cos(cam.pitch);
    var sinP = Math.sin(cam.pitch);
    var ry = dy * cosP - rz1 * sinP;
    var rz = dy * sinP + rz1 * cosP;

    var depth = rz + cam.distance;
    if (depth <= 24) {
      return { sx: 0, sy: 0, depth: depth, scale: 0, visible: false };
    }
    var focal = cam.focal || Math.min(width, height) * 0.92;
    var scale = focal / depth;
    return {
      sx: width * 0.5 + rx * scale,
      sy: height * 0.5 + ry * scale,
      depth: depth,
      scale: scale,
      visible: true,
    };
  }

  /* Semantic LOD level from camera distance (controls zoom-in star content cards!) */
  function getLodLevel(distance) {
    if (distance <= 390) return { level: 3, label: "🔬 星团内容精览", showCards: true, showEdgeLabels: true };
    if (distance <= 740) return { level: 2, label: "✨ 星团近景探索", showCards: false, showEdgeLabels: false };
    return { level: 1, label: "🔭 3D 星系全景", showCards: false, showEdgeLabels: false };
  }

  /* Pure 3D cluster layout + spherical volumetric gas cloud puff generation */
  function computeInitialLayout(graph) {
    var clusters = Array.isArray(graph && graph.clusters) ? graph.clusters : [];
    var rawNodes = Array.isArray(graph && graph.nodes) ? graph.nodes : [];
    var rawEdges = Array.isArray(graph && graph.edges) ? graph.edges : [];

    var clusterAnchors = {};
    var clusterColors = {};
    var count = Math.max(1, clusters.length);

    // Place clouds along a spacious tilted 3D galactic spiral ring with realistic Z depth!
    var baseRadius = count <= 1 ? 0 : Math.min(450, 240 + count * 36);
    clusters.forEach(function (cl, idx) {
      var angle = (idx / count) * Math.PI * 2 - Math.PI / 2;
      var elev = Math.sin(idx * 2.1 + 0.5) * 125;
      var radialJitter = (idx % 2 === 0 ? 1.12 : 0.88) * baseRadius;
      clusterAnchors[cl.cluster_id] = {
        x: Math.cos(angle) * radialJitter,
        y: elev,
        z: Math.sin(angle) * radialJitter * 0.94,
      };
      clusterColors[cl.cluster_id] = cl.color || "#6c8cff";
    });

    var nodes = rawNodes.map(function (n) {
      var anchor = clusterAnchors[n.cluster_id] || { x: 0, y: 0, z: 0 };
      var theta = hash01(n.id + ":th") * Math.PI * 2;
      var phi = Math.acos(2 * hash01(n.id + ":ph") - 1);
      var spread = n.kind === "mission" ? 36 + hash01(n.id + ":r") * 44 : 52 + hash01(n.id + ":r") * 88;
      return Object.assign({}, n, {
        x: anchor.x + Math.sin(phi) * Math.cos(theta) * spread,
        y: anchor.y + Math.cos(phi) * spread * 0.72,
        z: anchor.z + Math.sin(phi) * Math.sin(theta) * spread,
        vx: 0,
        vy: 0,
        vz: 0,
        anchorX: anchor.x,
        anchorY: anchor.y,
        anchorZ: anchor.z,
        clusterColor: clusterColors[n.cluster_id] || "#6c8cff",
      });
    });

    var byId = {};
    nodes.forEach(function (n) {
      byId[n.id] = n;
    });

    var edges = rawEdges
      .filter(function (e) {
        return byId[e.source] && byId[e.target];
      })
      .map(function (e) {
        return Object.assign({}, e);
      });

    // Deterministic 3D force-directed settling so initial galaxy is sculpted & collision-free
    for (var step = 0; step < 160; step++) {
      stepPhysics(nodes, edges, byId, 0.84, null);
    }

    // Build volumetric 3D gas wisps & dust filaments around each settled cluster!
    var cloudPuffs = [];
    clusters.forEach(function (cl) {
      var members = nodes.filter(function (n) {
        return n.cluster_id === cl.cluster_id;
      });
      if (!members.length) return;
      var cx = 0, cy = 0, cz = 0;
      members.forEach(function (m) {
        cx += m.x;
        cy += m.y;
        cz += m.z;
      });
      cx /= members.length;
      cy /= members.length;
      cz /= members.length;

      var baseRgb = hexToRgb(cl.color || "#6c8cff");
      // Companion nebula tint (real emission nebulae blend hydrogen-alpha / oxygen-III hues!)
      var companionRgb = {
        r: Math.min(255, Math.round(baseRgb.r * 0.65 + 70)),
        g: Math.min(255, Math.round(baseRgb.g * 0.75 + 45)),
        b: Math.min(255, Math.round(baseRgb.b * 0.85 + 85)),
      };

      // 1) Core volumetric wisps enveloping the cluster center (jewel-toned, never overexposed!)
      var corePuffs = 9;
      for (var p = 0; p < corePuffs; p++) {
        var key = cl.cluster_id + ":p:" + p;
        var a1 = hash01(key + "a") * Math.PI * 2;
        var a2 = Math.acos(2 * hash01(key + "b") - 1);
        var rad = 28 + hash01(key + "r") * 115;
        cloudPuffs.push({
          cluster_id: cl.cluster_id,
          x: cx + Math.sin(a2) * Math.cos(a1) * rad,
          y: cy + Math.cos(a2) * rad * 0.68,
          z: cz + Math.sin(a2) * Math.sin(a1) * rad,
          size: 74 + hash01(key + "s") * 92,
          alpha: 0.055 + hash01(key + "al") * 0.048,
          rgb: p % 3 === 0 ? companionRgb : baseRgb,
          spriteIdx: p % 3,
          rot: hash01(key + "rot") * Math.PI * 2,
        });
      }
      // 2) Fine luminous dust knots hugging individual stars inside the cluster
      members.forEach(function (m, mIdx) {
        cloudPuffs.push({
          cluster_id: cl.cluster_id,
          x: m.x + (hash01(m.id + ":nx") - 0.5) * 28,
          y: m.y + (hash01(m.id + ":ny") - 0.5) * 22,
          z: m.z + (hash01(m.id + ":nz") - 0.5) * 28,
          size: 46 + (m.radius || 10) * 2.8,
          alpha: m.temperature_band === "hot" ? 0.085 : 0.05,
          rgb: m.temperature_band === "hot" ? { r: 255, g: 158, b: 68 } : baseRgb,
          spriteIdx: (mIdx + 1) % 3,
          rot: hash01(m.id + ":nr") * Math.PI * 2,
        });
      });
    });

    return {
      nodes: nodes,
      edges: edges,
      byId: byId,
      clusters: clusters,
      clusterAnchors: clusterAnchors,
      cloudPuffs: cloudPuffs,
    };
  }

  function stepPhysics(nodes, edges, byId, damping, pinnedNodeId) {
    var nLen = nodes.length;
    var i, j, a, b, dx, dy, dz, distSq, dist, force;

    // 1. 3D spherical repulsion
    for (i = 0; i < nLen; i++) {
      a = nodes[i];
      for (j = i + 1; j < nLen; j++) {
        b = nodes[j];
        dx = b.x - a.x;
        dy = b.y - a.y;
        dz = b.z - a.z;
        distSq = dx * dx + dy * dy + dz * dz + 25;
        dist = Math.sqrt(distSq);
        var minGap = (a.radius || 10) + (b.radius || 10) + 52;
        var sameCluster = a.cluster_id === b.cluster_id;
        var repulse = sameCluster ? 2400 : 4400;
        force = repulse / distSq;
        if (dist < minGap) {
          force += (minGap - dist) * 0.08;
        }
        var fx = (dx / dist) * force;
        var fy = (dy / dist) * force;
        var fz = (dz / dist) * force;
        a.vx -= fx;
        a.vy -= fy;
        a.vz -= fz;
        b.vx += fx;
        b.vy += fy;
        b.vz += fz;
      }
    }

    // 2. Soft gravity toward 3D nebula cloud centroid
    for (i = 0; i < nLen; i++) {
      a = nodes[i];
      var pull = a.kind === "mission" ? 0.024 : 0.032;
      a.vx += (a.anchorX - a.x) * pull;
      a.vy += (a.anchorY - a.y) * pull;
      a.vz += (a.anchorZ - a.z) * pull;
    }

    // 3. 3D spring edges
    for (i = 0; i < edges.length; i++) {
      var e = edges[i];
      a = byId[e.source];
      b = byId[e.target];
      if (!a || !b) continue;
      dx = b.x - a.x;
      dy = b.y - a.y;
      dz = b.z - a.z;
      dist = Math.sqrt(dx * dx + dy * dy + dz * dz) || 1;
      var ideal =
        e.kind === "evolution"
          ? 76
          : e.kind === "origin"
            ? 106
            : e.kind === "semantic"
              ? 135
              : 148;
      var k =
        e.kind === "evolution"
          ? 0.036
          : e.kind === "origin"
            ? 0.019
            : e.kind === "semantic"
              ? 0.01 * (e.weight || 0.5)
              : 0.007;
      force = (dist - ideal) * k;
      var sfx = (dx / dist) * force;
      var sfy = (dy / dist) * force;
      var sfz = (dz / dist) * force;
      a.vx += sfx;
      a.vy += sfy;
      a.vz += sfz;
      b.vx -= sfx;
      b.vy -= sfy;
      b.vz -= sfz;
    }

    // 4. Integrate 3D velocity with damping
    var energy = 0;
    for (i = 0; i < nLen; i++) {
      a = nodes[i];
      if (a.id === pinnedNodeId) {
        a.vx = 0;
        a.vy = 0;
        a.vz = 0;
        continue;
      }
      a.vx *= damping;
      a.vy *= damping;
      a.vz *= damping;
      var speed = Math.sqrt(a.vx * a.vx + a.vy * a.vy + a.vz * a.vz);
      if (speed > 18) {
        a.vx = (a.vx / speed) * 18;
        a.vy = (a.vy / speed) * 18;
        a.vz = (a.vz / speed) * 18;
      }
      a.x += a.vx;
      a.y += a.vy;
      a.z += a.vz;
      energy += speed;
    }
    return energy;
  }

  function computeConnectedSet(nodeId, edges, enabledEdgeKinds) {
    var set = {};
    if (!nodeId) return set;
    set[nodeId] = true;
    (edges || []).forEach(function (e) {
      if (enabledEdgeKinds && !enabledEdgeKinds[e.kind]) return;
      if (e.source === nodeId) set[e.target] = true;
      if (e.target === nodeId) set[e.source] = true;
    });
    return set;
  }

  function wrapLines(text, maxCharsPerLine, maxLines) {
    var clean = String(text || "").replace(/\s+/g, " ").trim();
    if (!clean) return [];
    var lines = [];
    var cur = "";
    var units = 0;
    for (var i = 0; i < clean.length; i++) {
      var ch = clean[i];
      var w = ch.charCodeAt(0) > 255 ? 1.0 : 0.56;
      if (units + w > maxCharsPerLine && cur) {
        lines.push(cur);
        if (lines.length >= maxLines) {
          lines[maxLines - 1] = lines[maxLines - 1].slice(0, -1) + "…";
          return lines;
        }
        cur = ch;
        units = w;
      } else {
        cur += ch;
        units += w;
      }
    }
    if (cur && lines.length < maxLines) lines.push(cur);
    return lines;
  }

  function renderInspectorHtml(node, edges, byId, clustersById) {
    if (!node) return "";
    var cl = (clustersById && clustersById[node.cluster_id]) || null;

    var related = [];
    (edges || []).forEach(function (e) {
      if (e.source === node.id && byId[e.target]) {
        related.push({ edge: e, other: byId[e.target], direction: "out" });
      } else if (e.target === node.id && byId[e.source]) {
        related.push({ edge: e, other: byId[e.source], direction: "in" });
      }
    });
    var kindOrder = { evolution: 0, origin: 1, semantic: 2, co_domain: 3 };
    related.sort(function (x, y) {
      return (kindOrder[x.edge.kind] || 9) - (kindOrder[y.edge.kind] || 9);
    });

    if (node.kind === "mission") {
      var spawnedHtml = related.length
        ? related
            .map(function (r) {
              return (
                '<button type="button" class="neb-rel-btn" data-focus-node="' +
                esc(r.other.id) +
                '">' +
                "<strong>" +
                esc(r.other.label) +
                "</strong>" +
                '<span class="neb-rel-meta">' +
                esc(layerLabel(r.other.layer)) +
                " · T=" +
                esc(Number(r.other.temperature || 0).toFixed(2)) +
                "</span></button>"
              );
            })
            .join("")
        : '<div class="nebula-hint">暂无衍生记忆。</div>';

      var safeMissionUrl =
        node.mission_url && String(node.mission_url).indexOf("/wings") === 0
          ? String(node.mission_url)
          : "";
      var jumpBtn = safeMissionUrl
        ? '<a href="' +
          esc(safeMissionUrl) +
          '" class="neb-btn primary small">前往原对话 ↗</a>'
        : '<span class="neb-pill warn">示例任务源星（不会污染对话列表）</span>';

      return (
        '<div class="neb-content-box">该任务共长出 <strong>' +
        esc(node.spawned_count || related.length) +
        "</strong> 条记忆星体" +
        (cl ? "，主要汇入「" + esc(cl.icon + " " + cl.name) + "」星团。" : "。") +
        "</div>" +
        '<div class="neb-insp-actions">' +
        jumpBtn +
        "</div>" +
        '<div><div class="neb-section-label">由此任务长出的记忆 (' +
        esc(related.length) +
        ')</div><div class="neb-rel-list">' +
        spawnedHtml +
        "</div></div>"
      );
    }

    var tempNum = Number(node.temperature || 0);
    var tempPct = Math.max(4, Math.min(100, Math.round(tempNum * 100)));
    var band = node.temperature_band || "warm";

    var originCard = node.origin_id
      ? '<button type="button" class="neb-rel-btn" data-focus-node="' +
        esc(node.origin_id) +
        '">' +
        "<strong>✦ " +
        esc(node.origin_title || node.origin_id) +
        "</strong>" +
        '<span class="neb-rel-meta">点击飞向该任务源星' +
        (node.origin_mission_id ? "（真实对话任务）" : "（示例源星）") +
        "</span></button>" +
        (node.origin_mission_id
          ? '<div style="margin-top:6px"><a class="neb-btn ghost small" href="/wings?mission=' +
            encodeURIComponent(node.origin_mission_id) +
            '">打开原对话 ↗</a></div>'
          : "")
      : '<div class="nebula-hint">手动录入或全局基础记忆，无绑定单一任务。</div>';

    var relHtml = related.length
      ? related
          .map(function (r) {
            var dirArrow =
              r.edge.kind === "evolution"
                ? r.direction === "out"
                  ? "演化为 → "
                  : "演化自 ← "
                : r.edge.kind === "origin"
                  ? "来源 ← "
                  : "缠绕 ↔ ";
            return (
              '<button type="button" class="neb-rel-btn" data-focus-node="' +
              esc(r.other.id) +
              '">' +
              "<strong>" +
              esc(dirArrow + r.other.label) +
              "</strong>" +
              '<span class="neb-rel-meta">' +
              esc(r.edge.label || edgeKindLabel(r.edge.kind)) +
              "</span></button>"
            );
          })
          .join("")
      : '<div class="nebula-hint">当前为独立星体，尚未与其他记忆形成强缠绕。</div>';

    var actions = [];
    if (!node.verified && !node.superseded_by) {
      actions.push(
        '<button type="button" class="neb-btn primary small" data-neb-confirm="' +
          esc(node.id) +
          '">✓ 确认并固定</button>'
      );
    }
    if (!node.superseded_by) {
      if (!node.tainted) {
        actions.push(
          '<button type="button" class="neb-btn accent small" data-neb-reinforce="' +
            esc(node.id) +
            '">🔥 升温</button>'
        );
      }
      if (!node.pinned) {
        actions.push(
          '<button type="button" class="neb-btn ghost small" data-neb-pin="' +
            esc(node.id) +
            '">📌 钉选为核心</button>'
        );
      }
    }
    actions.push(
      '<button type="button" class="neb-btn danger small" data-neb-delete="' +
        esc(node.id) +
        '">🗑️ 遗忘</button>'
    );

    return (
      '<div class="neb-content-box">' +
      esc(node.content) +
      "</div>" +
      '<div><div class="neb-section-label">热力学温度 · T=' +
      esc(tempNum.toFixed(3)) +
      " (" +
      esc(tempBandLabel(band)) +
      ')</div><div class="neb-temp-bar"><div class="neb-temp-fill ' +
      esc(band) +
      '" style="width:' +
      tempPct +
      '%"></div></div></div>' +
      '<div class="neb-kv-grid">' +
      '<div class="neb-kv-item"><span>所属星团</span><strong>' +
      esc(cl ? cl.icon + " " + cl.name : node.cluster_id) +
      "</strong></div>" +
      '<div class="neb-kv-item"><span>记忆分层</span><strong>' +
      esc(layerLabel(node.layer)) +
      "</strong></div>" +
      '<div class="neb-kv-item"><span>命中次数</span><strong>' +
      esc(node.access_count || 0) +
      " 次</strong></div>" +
      '<div class="neb-kv-item"><span>记忆键</span><strong>' +
      esc(node.memory_key || "—") +
      "</strong></div>" +
      "</div>" +
      '<div><div class="neb-section-label">任务生长来源</div>' +
      originCard +
      "</div>" +
      '<div class="neb-insp-actions">' +
      actions.join("") +
      "</div>" +
      '<div><div class="neb-section-label">缠绕星座与演化链路 (' +
      esc(related.length) +
      ')</div><div class="neb-rel-list">' +
      relHtml +
      "</div></div>"
    );
  }

  function isCameraSettled(cam) {
    if (!cam) return true;
    return (
      Math.abs((cam.targetYaw || 0) - (cam.yaw || 0)) < 0.0008 &&
      Math.abs((cam.targetPitch || 0) - (cam.pitch || 0)) < 0.0008 &&
      Math.abs((cam.targetDistance || 0) - (cam.distance || 0)) < 0.35 &&
      Math.abs((cam.targetTx || 0) - (cam.tx || 0)) < 0.25 &&
      Math.abs((cam.targetTy || 0) - (cam.ty || 0)) < 0.25 &&
      Math.abs((cam.targetTz || 0) - (cam.tz || 0)) < 0.25
    );
  }

  function easeOutQuart(t) {
    var clamped = Math.max(0, Math.min(1, Number(t) || 0));
    return 1 - Math.pow(1 - clamped, 4);
  }

  function snapshotCamera(cam) {
    if (!cam) return null;
    return {
      yaw: Number(cam.yaw || 0),
      pitch: Number(cam.pitch || 0),
      distance: Number(cam.distance || 900),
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

  function shouldContinueAnimationLoop(opts) {
    if (!opts) return false;
    if (opts.dragging) return true;
    if (opts.reducedMotion) return false;
    if (opts.flightActive) return true;
    if (opts.autoOrbit) return true;
    return !isCameraSettled(opts.cam);
  }

  var NebulaUI = {
    esc: esc,
    layerLabel: layerLabel,
    edgeKindLabel: edgeKindLabel,
    tempBandLabel: tempBandLabel,
    project3D: project3D,
    getLodLevel: getLodLevel,
    wrapLines: wrapLines,
    computeInitialLayout: computeInitialLayout,
    stepPhysics: stepPhysics,
    computeConnectedSet: computeConnectedSet,
    renderInspectorHtml: renderInspectorHtml,
    isCameraSettled: isCameraSettled,
    easeOutQuart: easeOutQuart,
    snapshotCamera: snapshotCamera,
    interpolateCamera: interpolateCamera,
    shouldContinueAnimationLoop: shouldContinueAnimationLoop,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = NebulaUI;
    return;
  }
  root.NebulaUI = NebulaUI;

  /* Build organic procedural volumetric cloud textures on offscreen canvases (zero external images!) */
  function createVolumetricCloudSprite(rgb, variant) {
    var size = 192;
    var c = document.createElement("canvas");
    c.width = size;
    c.height = size;
    var g = c.getContext("2d");
    var half = size / 2;

    // Multi-lobe asymmetric nebula filaments so clouds look organic, never geometric circles!
    var lobes = 9;
    for (var i = 0; i < lobes; i++) {
      var seed = variant * 31 + i * 17;
      var a = hash01("a" + seed) * Math.PI * 2;
      var dist = (i === 0 ? 0 : 12 + hash01("d" + seed) * 38);
      var lx = half + Math.cos(a) * dist;
      var ly = half + Math.sin(a) * dist * 0.82;
      var lr = (i === 0 ? 74 : 34 + hash01("r" + seed) * 44);
      var grad = g.createRadialGradient(lx, ly, 2, lx, ly, lr);
      grad.addColorStop(0, rgba(rgb, i === 0 ? 0.28 : 0.17));
      grad.addColorStop(0.48, rgba(rgb, 0.08));
      grad.addColorStop(1, rgba(rgb, 0));
      g.fillStyle = grad;
      g.beginPath();
      g.arc(lx, ly, lr, 0, Math.PI * 2);
      g.fill();
    }
    return c;
  }

  document.addEventListener("DOMContentLoaded", function () {
    var canvas = document.getElementById("nebula-canvas");
    if (!canvas) return;
    var ctx = canvas.getContext("2d");

    var elTooltip = document.getElementById("nebula-tooltip");
    var elEmpty = document.getElementById("nebula-empty");
    var elCloudList = document.getElementById("nebula-cloud-list");
    var elCloudSummary = document.getElementById("nebula-cloud-summary");
    var elLodBadge = document.getElementById("nebula-lod-badge");
    var elInspector = document.getElementById("nebula-inspector");
    var elInspTitle = document.getElementById("insp-title");
    var elInspBadges = document.getElementById("insp-badge-row");
    var elInspBody = document.getElementById("nebula-insp-body");
    var elToast = document.getElementById("nebula-toast");
    var elSearch = document.getElementById("nebula-search");
    var btnSeed = document.getElementById("nebula-seed-btn");
    var btnClearDemo = document.getElementById("nebula-clear-demo-btn");
    var btnOrbit = document.getElementById("nebula-orbit-btn");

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
      cloudPuffs: [],
      spriteCache: {},
      projectedById: {},
      clusterCenters2D: [],
      selectedId: "",
      hoverId: "",
      activeClusterId: "",
      tempFilter: "",
      searchQuery: "",
      reducedMotion: prefersReducedMotion,
      autoOrbit: !prefersReducedMotion,
      rafId: 0,
      camFlight: null,
      preFocusCamera: null,
      preFocusClusterId: "",
      edgeKinds: {
        origin: true,
        evolution: true,
        semantic: true,
        co_domain: true,
      },
      // True 3D orbital camera with smooth cinematic interpolation!
      cam: {
        yaw: 0.42,
        pitch: 0.28,
        distance: 920,
        tx: 0,
        ty: 0,
        tz: 0,
        targetYaw: 0.42,
        targetPitch: 0.28,
        targetDistance: 920,
        targetTx: 0,
        targetTy: 0,
        targetTz: 0,
        focal: 780,
      },
      width: window.innerWidth,
      height: window.innerHeight,
      dpr: Math.min(2, window.devicePixelRatio || 1),
      dragMode: "", // "" | "orbit" | "pan"
      dragStart: { x: 0, y: 0, yaw: 0, pitch: 0, tx: 0, ty: 0, tz: 0 },
      pointerMoved: false,
      tick: 0,
      deepStars: [],
      milkyBand: [],
    };

    // 460 deep-space 3D spherical background stars + galactic Milky Way band
    for (var s = 0; s < 420; s++) {
      var u = Math.random();
      var v = Math.random();
      var th = u * Math.PI * 2;
      var ph = Math.acos(2 * v - 1);
      // Bias 35% of stars gently toward a tilted Milky Way equatorial band!
      if (s < 150) {
        ph = Math.PI / 2 + (Math.random() - 0.5) * 0.42;
      }
      var rad = 2100 + Math.random() * 1400;
      var tintPool = ["#ffffff", "#cfe4ff", "#ffe7c2", "#b8d4ff", "#ffd1b3"];
      state.deepStars.push({
        x: Math.sin(ph) * Math.cos(th) * rad,
        y: Math.cos(ph) * rad,
        z: Math.sin(ph) * Math.sin(th) * rad,
        r: 0.45 + Math.random() * 1.45,
        phase: Math.random() * Math.PI * 2,
        speed: 0.012 + Math.random() * 0.025,
        tint: tintPool[s % tintPool.length],
        bright: s % 18 === 0,
      });
    }

    // Subtle distant galactic dust glow patches along the tilted Milky Way horizon
    for (var m = 0; m < 18; m++) {
      var ma = (m / 18) * Math.PI * 2;
      state.milkyBand.push({
        x: Math.cos(ma) * 1850,
        y: Math.sin(ma * 2) * 210,
        z: Math.sin(ma) * 1850,
        size: 380 + (m % 3) * 130,
        rgb: m % 2 === 0 ? { r: 36, g: 58, b: 138 } : { r: 68, g: 42, b: 126 },
      });
    }

    function getSprite(rgb, variant) {
      var key = rgb.r + "," + rgb.g + "," + rgb.b + ":" + variant;
      if (!state.spriteCache[key]) {
        state.spriteCache[key] = createVolumetricCloudSprite(rgb, variant);
      }
      return state.spriteCache[key];
    }

    var toastTimer = null;
    function showToast(msg) {
      if (!elToast) return;
      elToast.textContent = msg;
      elToast.hidden = false;
      clearTimeout(toastTimer);
      toastTimer = setTimeout(function () {
        elToast.hidden = true;
      }, 2600);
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

    function snapCameraToTarget() {
      state.camFlight = null;
      state.cam.yaw = state.cam.targetYaw;
      state.cam.pitch = state.cam.targetPitch;
      state.cam.distance = state.cam.targetDistance;
      state.cam.tx = state.cam.targetTx;
      state.cam.ty = state.cam.targetTy;
      state.cam.tz = state.cam.targetTz;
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

    function capturePreFocusCameraIfNeeded() {
      if (!state.preFocusCamera) {
        state.preFocusCamera = snapshotCamera(state.cam);
        state.preFocusClusterId = state.activeClusterId || "";
      }
    }

    function exitFocusToPreviousCamera() {
      state.selectedId = "";
      if (elInspector) {
        elInspector.hidden = true;
        elInspector.classList.remove("is-settling");
      }
      if (state.preFocusCamera) {
        var bookmark = state.preFocusCamera;
        var prevCluster = state.preFocusClusterId || "";
        state.preFocusCamera = null;
        state.preFocusClusterId = "";
        state.activeClusterId = prevCluster;
        state.autoOrbit = false;
        syncOrbitBtn();
        renderCloudDock();
        startCameraFlight(bookmark, { durationMs: 380 });
      } else {
        requestRender();
      }
    }

    function requestRender() {
      if (state.rafId) return;
      state.rafId = requestAnimationFrame(drawFrame);
    }

    if (motionQuery && typeof motionQuery.addEventListener === "function") {
      motionQuery.addEventListener("change", function (ev) {
        state.reducedMotion = Boolean(ev.matches);
        if (state.reducedMotion) {
          state.autoOrbit = false;
          snapCameraToTarget();
          syncOrbitBtn();
        }
        requestRender();
      });
    }

    function syncOrbitBtn() {
      if (!btnOrbit) return;
      btnOrbit.classList.toggle("active", state.autoOrbit);
      btnOrbit.textContent = state.autoOrbit ? "🌀 漫游中" : "🌀 3D 漫游";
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

    /* Smooth 3D fly-to camera framing a cluster or the whole galaxy */
    function flyToNodes(targetNodes, closeUp) {
      var list = targetNodes && targetNodes.length ? targetNodes : state.nodes;
      if (!list.length) {
        state.cam.targetTx = 0;
        state.cam.targetTy = 0;
        state.cam.targetTz = 0;
        state.cam.targetDistance = 900;
        return;
      }
      var cx = 0, cy = 0, cz = 0;
      list.forEach(function (n) {
        cx += n.x;
        cy += n.y;
        cz += n.z;
      });
      cx /= list.length;
      cy /= list.length;
      cz /= list.length;

      var maxR = 70;
      list.forEach(function (n) {
        var d = Math.hypot(n.x - cx, n.y - cy, n.z - cz) + (n.radius || 12);
        if (d > maxR) maxR = d;
      });

      var nextDist = closeUp
        ? Math.max(220, Math.min(350, maxR * 2.15))
        : Math.max(580, Math.min(1180, maxR * 2.45));
      startCameraFlight(
        { tx: cx, ty: cy, tz: cz, distance: nextDist },
        { durationMs: closeUp ? 440 : 400 }
      );
    }

    function flyToCluster(clusterId) {
      var members = state.nodes.filter(function (n) {
        return n.cluster_id === clusterId;
      });
      if (!members.length) return;
      capturePreFocusCameraIfNeeded();
      state.autoOrbit = false;
      syncOrbitBtn();
      flyToNodes(members, true);
      var cl = state.clustersById[clusterId];
      if (cl) {
        showToast("🔭 已飞入「" + cl.icon + " " + cl.name + "」星团近景（已展开星体记忆内容）");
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

    function renderCloudDock() {
      var list = state.clusters || [];
      if (elCloudSummary) {
        elCloudSummary.textContent = list.length ? "共 " + list.length + " 团星云" : "";
      }
      var html =
        '<button type="button" class="neb-cloud-pill' +
        (!state.activeClusterId ? " active" : "") +
        '" data-cloud-id="">✨ 全景星系</button>';
      html += list
        .map(function (cl) {
          var isActive = state.activeClusterId === cl.cluster_id;
          return (
            '<button type="button" class="neb-cloud-pill' +
            (isActive ? " active" : "") +
            '" data-cloud-id="' +
            esc(cl.cluster_id) +
            '">' +
            '<span class="neb-cloud-dot" style="background:' +
            esc(cl.color) +
            '"></span>' +
            "<span>" +
            esc(cl.icon + " " + cl.name) +
            "</span>" +
            '<span class="neb-cloud-meta">' +
            esc(cl.memory_count) +
            "星 · T=" +
            esc(Number(cl.avg_temperature || 0).toFixed(2)) +
            "</span></button>"
          );
        })
        .join("");
      elCloudList.innerHTML = html;
    }

    function openInspector(nodeId, animateSettle) {
      state.selectedId = nodeId || "";
      var node = state.byId[state.selectedId];
      if (!node) {
        elInspector.hidden = true;
        elInspector.classList.remove("is-settling");
        return;
      }
      elInspector.hidden = false;
      if (animateSettle && !state.reducedMotion) {
        elInspector.classList.remove("is-settling");
        void elInspector.offsetWidth;
        elInspector.classList.add("is-settling");
      } else {
        elInspector.classList.remove("is-settling");
      }
      if (node.kind === "mission") {
        elInspTitle.textContent = "✦ " + (node.title || node.label);
        elInspBadges.innerHTML =
          '<span class="neb-pill mission">任务源星</span>' +
          '<span class="neb-pill">长出 ' +
          esc(node.spawned_count || 0) +
          " 星</span>" +
          (node.is_demo ? '<span class="neb-pill warn">示例</span>' : "");
      } else {
        elInspTitle.textContent = node.label;
        var badges = [
          '<span class="neb-pill ' +
            esc(node.temperature_band || "warm") +
            '">T=' +
            esc(Number(node.temperature || 0).toFixed(2)) +
            "</span>",
          '<span class="neb-pill">' + esc(layerLabel(node.layer)) + "</span>",
        ];
        if (node.pinned) badges.push('<span class="neb-pill hot">钉选底色</span>');
        if (node.superseded_by) badges.push('<span class="neb-pill cold">已演化归档</span>');
        else if (!node.verified) badges.push('<span class="neb-pill warn">待确认</span>');
        else badges.push('<span class="neb-pill ok">生效中</span>');
        if (node.tainted) badges.push('<span class="neb-pill bad">TAINTED</span>');
        if (node.is_demo) badges.push('<span class="neb-pill warn">示例记忆</span>');
        elInspBadges.innerHTML = badges.join("");
      }
      elInspBody.innerHTML = renderInspectorHtml(node, state.edges, state.byId, state.clustersById);
    }

    function focusNode(nodeId, targetDist) {
      var node = state.byId[nodeId];
      if (!node) return;
      var wasOpen = Boolean(state.selectedId && !elInspector.hidden);
      capturePreFocusCameraIfNeeded();
      state.autoOrbit = false;
      syncOrbitBtn();
      state.selectedId = nodeId;
      var destDist =
        typeof targetDist === "number" ? targetDist : Math.min(state.cam.targetDistance, 290);
      if (wasOpen || state.reducedMotion) {
        openInspector(nodeId, false);
        startCameraFlight(
          { tx: node.x, ty: node.y, tz: node.z, distance: destDist },
          { durationMs: 380 }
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
      btnSeed.textContent = hasDemo ? "✨ 重置示例" : "✨ 载入示例";

      var layout = computeInitialLayout(data);
      state.nodes = layout.nodes;
      state.edges = layout.edges;
      state.byId = layout.byId;
      state.clusters = layout.clusters;
      state.cloudPuffs = layout.cloudPuffs || [];
      state.clustersById = {};
      state.clusters.forEach(function (c) {
        state.clustersById[c.cluster_id] = c;
      });

      elEmpty.hidden = state.nodes.length > 0;
      renderCloudDock();

      if (keepSelection && state.selectedId && state.byId[state.selectedId]) {
        openInspector(state.selectedId);
      } else {
        state.selectedId = "";
        elInspector.hidden = true;
        flyToNodes(state.nodes, false);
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

    function hitTest(sx, sy) {
      var best = null;
      var bestDepth = Infinity;
      for (var i = 0; i < state.nodes.length; i++) {
        var n = state.nodes[i];
        var p = state.projectedById[n.id];
        if (!p || !p.visible) continue;
        var hitR = Math.max(12, (n.radius || 10) * p.scale + 7);
        var dx = sx - p.sx;
        var dy = sy - p.sy;
        if (dx * dx + dy * dy <= hitR * hitR && p.depth < bestDepth) {
          best = n;
          bestDepth = p.depth;
        }
      }
      return best;
    }

    function hitTestClusterLabel(sx, sy) {
      for (var i = 0; i < state.clusterCenters2D.length; i++) {
        var c = state.clusterCenters2D[i];
        if (Math.abs(sx - c.sx) <= 95 && Math.abs(sy - c.labelY) <= 18) {
          return c.cluster_id;
        }
      }
      return "";
    }

    /* Draw photorealistic 4-point JWST/Hubble optical diffraction flare */
    function drawDiffractionSpikes(sx, sy, len, colorRgba, alpha) {
      if (len < 6 || alpha <= 0.03) return;
      ctx.save();
      ctx.globalCompositeOperation = "lighter";
      ctx.globalAlpha = alpha;
      var hGrad = ctx.createLinearGradient(sx - len, sy, sx + len, sy);
      hGrad.addColorStop(0, "rgba(255,255,255,0)");
      hGrad.addColorStop(0.45, colorRgba);
      hGrad.addColorStop(0.5, "#ffffff");
      hGrad.addColorStop(0.55, colorRgba);
      hGrad.addColorStop(1, "rgba(255,255,255,0)");
      ctx.strokeStyle = hGrad;
      ctx.lineWidth = Math.max(1, len * 0.045);
      ctx.beginPath();
      ctx.moveTo(sx - len, sy);
      ctx.lineTo(sx + len, sy);
      ctx.stroke();

      var vGrad = ctx.createLinearGradient(sx, sy - len, sx, sy + len);
      vGrad.addColorStop(0, "rgba(255,255,255,0)");
      vGrad.addColorStop(0.45, colorRgba);
      vGrad.addColorStop(0.5, "#ffffff");
      vGrad.addColorStop(0.55, colorRgba);
      vGrad.addColorStop(1, "rgba(255,255,255,0)");
      ctx.strokeStyle = vGrad;
      ctx.beginPath();
      ctx.moveTo(sx, sy - len);
      ctx.lineTo(sx, sy + len);
      ctx.stroke();
      ctx.restore();
    }

    function drawRoundRect(x, y, w, h, r) {
      ctx.beginPath();
      ctx.moveTo(x + r, y);
      ctx.lineTo(x + w - r, y);
      ctx.quadraticCurveTo(x + w, y, x + w, y + r);
      ctx.lineTo(x + w, y + h - r);
      ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
      ctx.lineTo(x + r, y + h);
      ctx.quadraticCurveTo(x, y + h, x, y + h - r);
      ctx.lineTo(x, y + r);
      ctx.quadraticCurveTo(x, y, x + r, y);
      ctx.closePath();
    }

    /* Draw close-up floating translucent memory content card in 3D space (LOD Level 3!) */
    function drawStarDetailCard(n, p, alpha, placedRects) {
      var cardW = n.kind === "mission" ? 196 : 232;
      var lines =
        n.kind === "mission"
          ? wrapLines("任务源星 · 共衍生 " + (n.spawned_count || 0) + " 条记忆星体", 17, 2)
          : wrapLines(n.content || "", 19, 3);
      var cardH = 38 + lines.length * 15 + (n.origin_title && n.kind === "memory" ? 15 : 0);

      var cx = p.sx + Math.max(16, (n.radius || 10) * p.scale + 12);
      var cy = p.sy - cardH * 0.45;
      if (cx + cardW > state.width - (state.selectedId ? 395 : 24)) {
        cx = p.sx - cardW - Math.max(16, (n.radius || 10) * p.scale + 12);
      }
      cy = Math.max(82, Math.min(state.height - cardH - 135, cy));

      // Simple greedy collision avoidance so zoomed-in cluster cards never pile on top of each other
      for (var tries = 0; tries < 4; tries++) {
        var overlaps = false;
        for (var k = 0; k < placedRects.length; k++) {
          var rc = placedRects[k];
          if (cx < rc.x + rc.w + 6 && cx + cardW + 6 > rc.x && cy < rc.y + rc.h + 6 && cy + cardH + 6 > rc.y) {
            cy = rc.y + rc.h + 8;
            overlaps = true;
            break;
          }
        }
        if (!overlaps) break;
      }
      if (cy + cardH > state.height - 125) return;
      placedRects.push({ x: cx, y: cy, w: cardW, h: cardH });

      ctx.save();
      ctx.globalAlpha = Math.min(0.95, alpha);

      // Subtle leader hairline connecting star to its floating card
      ctx.strokeStyle = n.kind === "mission" ? "rgba(66, 224, 232, 0.5)" : "rgba(180, 206, 255, 0.42)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(p.sx, p.sy);
      ctx.lineTo(cx > p.sx ? cx : cx + cardW, cy + 16);
      ctx.stroke();

      // Translucent deep-space card surface
      drawRoundRect(cx, cy, cardW, cardH, 10);
      ctx.fillStyle = "rgba(8, 14, 32, 0.84)";
      ctx.fill();
      ctx.strokeStyle =
        n.id === state.selectedId
          ? "#ffffff"
          : n.kind === "mission"
            ? "rgba(66, 224, 232, 0.6)"
            : n.temperature_band === "hot"
              ? "rgba(255, 174, 78, 0.58)"
              : "rgba(154, 180, 255, 0.34)";
      ctx.lineWidth = n.id === state.selectedId ? 1.5 : 1;
      ctx.stroke();

      // Header line: title + temperature
      ctx.font = "600 11.5px -apple-system, BlinkMacSystemFont, 'PingFang SC', sans-serif";
      ctx.textAlign = "left";
      ctx.fillStyle = n.kind === "mission" ? "#9ff9ff" : "#ffffff";
      var headText = (n.kind === "mission" ? "✦ " : "") + String(n.label || "").slice(0, 18);
      ctx.fillText(headText, cx + 10, cy + 17);

      if (n.kind === "memory") {
        ctx.font = "600 10px -apple-system, BlinkMacSystemFont, 'PingFang SC', sans-serif";
        ctx.textAlign = "right";
        ctx.fillStyle =
          n.temperature_band === "hot"
            ? "#ffc675"
            : n.temperature_band === "warm"
              ? "#9ec4ff"
              : "#7fb4ff";
        ctx.fillText("T=" + Number(n.temperature || 0).toFixed(2), cx + cardW - 10, cy + 17);
      }

      // Wrapped actual memory content lines!
      ctx.font = "400 11px -apple-system, BlinkMacSystemFont, 'PingFang SC', sans-serif";
      ctx.textAlign = "left";
      ctx.fillStyle = "#d9e5ff";
      for (var li = 0; li < lines.length; li++) {
        ctx.fillText(lines[li], cx + 10, cy + 34 + li * 15);
      }

      if (n.kind === "memory" && n.origin_title) {
        ctx.font = "400 9.8px -apple-system, BlinkMacSystemFont, 'PingFang SC', sans-serif";
        ctx.fillStyle = "#7ddde6";
        ctx.fillText("↳ 源自: " + String(n.origin_title).slice(0, 18), cx + 10, cy + 36 + lines.length * 15);
      }
      ctx.restore();
    }

    var lastLodLevel = 0;

    function drawFrame() {
      state.rafId = 0;
      if (state.autoOrbit && !state.dragMode && !state.reducedMotion) {
        state.tick += 1;
        state.cam.targetYaw += 0.0011;
      }

      // Smooth fast-launch / smooth-decelerate timed flight or damped interactive camera
      if (state.reducedMotion) {
        if (state.camFlight) {
          var rmArrive = state.camFlight.onArrive;
          snapCameraToTarget();
          if (rmArrive) rmArrive();
        } else {
          snapCameraToTarget();
        }
      } else if (state.camFlight) {
        var fl = state.camFlight;
        var nowMs = typeof performance !== "undefined" ? performance.now() : Date.now();
        var progress = fl.durationMs > 0 ? (nowMs - fl.startMs) / fl.durationMs : 1;
        if (progress >= 1) {
          var onArrive = fl.onArrive;
          snapCameraToTarget();
          if (onArrive) onArrive();
        } else {
          var pose = interpolateCamera(fl.from, fl.to, progress);
          state.cam.yaw = pose.yaw;
          state.cam.pitch = pose.pitch;
          state.cam.distance = pose.distance;
          state.cam.tx = pose.tx;
          state.cam.ty = pose.ty;
          state.cam.tz = pose.tz;
        }
      } else {
        state.cam.yaw += (state.cam.targetYaw - state.cam.yaw) * 0.14;
        state.cam.pitch += (state.cam.targetPitch - state.cam.pitch) * 0.14;
        state.cam.distance += (state.cam.targetDistance - state.cam.distance) * 0.14;
        state.cam.tx += (state.cam.targetTx - state.cam.tx) * 0.14;
        state.cam.ty += (state.cam.targetTy - state.cam.ty) * 0.14;
        state.cam.tz += (state.cam.targetTz - state.cam.tz) * 0.14;
        if (!state.autoOrbit && !state.dragMode && isCameraSettled(state.cam)) {
          snapCameraToTarget();
        }
      }

      var lod = getLodLevel(state.cam.distance);
      if (lod.level !== lastLodLevel && elLodBadge) {
        lastLodLevel = lod.level;
        elLodBadge.textContent = lod.label;
      }

      ctx.save();
      ctx.setTransform(state.dpr, 0, 0, state.dpr, 0, 0);

      // 1. Deep cosmos infinite backdrop
      var bgGrad = ctx.createRadialGradient(
        state.width * 0.48,
        state.height * 0.45,
        30,
        state.width * 0.5,
        state.height * 0.5,
        Math.max(state.width, state.height) * 0.85
      );
      bgGrad.addColorStop(0, "#0d1633");
      bgGrad.addColorStop(0.46, "#060a1a");
      bgGrad.addColorStop(1, "#02040a");
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, state.width, state.height);

      // Camera for infinite background sphere (rotates with yaw/pitch, zero translation)
      var skyCam = {
        yaw: state.cam.yaw,
        pitch: state.cam.pitch,
        distance: 20,
        tx: 0,
        ty: 0,
        tz: 0,
        focal: state.cam.focal,
      };

      // 2. Distant Milky Way dust horizon
      ctx.save();
      ctx.globalCompositeOperation = "lighter";
      for (var mb = 0; mb < state.milkyBand.length; mb++) {
        var band = state.milkyBand[mb];
        var bp = project3D(band.x, band.y, band.z, skyCam, state.width, state.height);
        if (!bp.visible) continue;
        var br = band.size * bp.scale;
        if (br < 8 || bp.sx + br < 0 || bp.sx - br > state.width || bp.sy + br < 0 || bp.sy - br > state.height) {
          continue;
        }
        var sp = getSprite(band.rgb, mb % 3);
        ctx.globalAlpha = 0.22;
        ctx.drawImage(sp, bp.sx - br, bp.sy - br, br * 2, br * 2);
      }
      ctx.restore();

      // 3. 3D spherical twinkling night sky
      for (var ds = 0; ds < state.deepStars.length; ds++) {
        var st = state.deepStars[ds];
        var dp = project3D(st.x, st.y, st.z, skyCam, state.width, state.height);
        if (!dp.visible || dp.sx < -4 || dp.sx > state.width + 4 || dp.sy < -4 || dp.sy > state.height + 4) {
          continue;
        }
        var twinkle = 0.3 + 0.65 * (0.5 + 0.5 * Math.sin(state.tick * st.speed + st.phase));
        ctx.globalAlpha = twinkle;
        ctx.fillStyle = st.tint;
        ctx.beginPath();
        ctx.arc(dp.sx, dp.sy, st.r, 0, Math.PI * 2);
        ctx.fill();
        if (st.bright && twinkle > 0.72) {
          drawDiffractionSpikes(dp.sx, dp.sy, 7.5, "rgba(180,215,255,0.45)", twinkle * 0.45);
        }
      }
      ctx.globalAlpha = 1;

      var focusId = state.selectedId || state.hoverId;
      var connected = focusId ? computeConnectedSet(focusId, state.edges, state.edgeKinds) : null;

      // Project all nodes first
      state.projectedById = {};
      var renderQueue = [];

      for (var ni = 0; ni < state.nodes.length; ni++) {
        var n = state.nodes[ni];
        var np = project3D(n.x, n.y, n.z, state.cam, state.width, state.height);
        state.projectedById[n.id] = np;
        if (np.visible) {
          renderQueue.push({ kind: "node", depth: np.depth, node: n, p: np });
        }
      }

      // Project all volumetric 3D nebula cloud puffs into the SAME Z-sorted queue!
      // This makes cosmic gas genuinely wrap IN FRONT OF far stars and BEHIND near stars!
      for (var pi = 0; pi < state.cloudPuffs.length; pi++) {
        var puff = state.cloudPuffs[pi];
        var pp = project3D(puff.x, puff.y, puff.z, state.cam, state.width, state.height);
        if (!pp.visible) continue;
        var pr = puff.size * pp.scale;
        if (pr < 6 || pp.sx + pr < -40 || pp.sx - pr > state.width + 40 || pp.sy + pr < -40 || pp.sy - pr > state.height + 40) {
          continue;
        }
        renderQueue.push({ kind: "puff", depth: pp.depth + 8, puff: puff, p: pp, pr: pr });
      }

      // 4. Draw 3D curved relationship filaments (depth-sorted behind foreground stars)
      var projectedEdges = [];
      for (var ei = 0; ei < state.edges.length; ei++) {
        var e = state.edges[ei];
        if (!state.edgeKinds[e.kind]) continue;
        var na = state.byId[e.source];
        var nb = state.byId[e.target];
        var pa = state.projectedById[e.source];
        var pb = state.projectedById[e.target];
        if (!na || !nb || !pa || !pb || !pa.visible || !pb.visible) continue;
        // 3D curved control point slightly offset in 3D space for organic celestial arc
        var midX = (na.x + nb.x) * 0.5;
        var midY = (na.y + nb.y) * 0.5 + (ei % 2 === 0 ? 18 : -18);
        var midZ = (na.z + nb.z) * 0.5 + (e.kind === "evolution" ? 26 : 12) * (ei % 2 === 0 ? 1 : -1);
        var pm = project3D(midX, midY, midZ, state.cam, state.width, state.height);
        if (!pm.visible) continue;
        projectedEdges.push({
          edge: e,
          idx: ei,
          na: na,
          nb: nb,
          pa: pa,
          pb: pb,
          pm: pm,
          depth: (pa.depth + pb.depth) * 0.5,
        });
      }
      projectedEdges.sort(function (x, y) {
        return y.depth - x.depth;
      });

      for (var pei = 0; pei < projectedEdges.length; pei++) {
        var pe = projectedEdges[pei];
        var ed = pe.edge;
        var matchA = nodeMatchesFilter(pe.na);
        var matchB = nodeMatchesFilter(pe.nb);
        var isFocusEdge = Boolean(focusId && (ed.source === focusId || ed.target === focusId));
        var depthFade = Math.max(0.28, Math.min(1.0, 960 / Math.max(200, pe.depth)));

        var eAlpha = 0.44 * depthFade;
        if (!matchA && !matchB) eAlpha = 0.05;
        else if (focusId && !isFocusEdge) eAlpha = 0.09;
        else if (isFocusEdge) eAlpha = 0.94;

        ctx.save();
        ctx.globalCompositeOperation = isFocusEdge ? "lighter" : "source-over";
        ctx.globalAlpha = eAlpha;
        if (ed.kind === "evolution") {
          ctx.strokeStyle = "#ffd166";
          ctx.lineWidth = Math.max(1.2, (isFocusEdge ? 2.8 : 2.0) * pe.pm.scale);
        } else if (ed.kind === "origin") {
          ctx.strokeStyle = "#42e0e8";
          ctx.lineWidth = Math.max(0.9, (isFocusEdge ? 2.0 : 1.25) * pe.pm.scale);
          ctx.setLineDash([5, 5]);
        } else if (ed.kind === "semantic") {
          ctx.strokeStyle = "#9c88ff";
          ctx.lineWidth = Math.max(0.8, (isFocusEdge ? 2.1 : 1.45 * (ed.weight || 0.5)) * pe.pm.scale);
        } else {
          ctx.strokeStyle = "#c4d7ff";
          ctx.lineWidth = Math.max(0.7, 0.9 * pe.pm.scale);
          ctx.setLineDash([2, 5]);
        }

        ctx.beginPath();
        ctx.moveTo(pe.pa.sx, pe.pa.sy);
        ctx.quadraticCurveTo(pe.pm.sx, pe.pm.sy, pe.pb.sx, pe.pb.sy);
        ctx.stroke();
        ctx.setLineDash([]);

        // Evolution arrowhead
        if (ed.kind === "evolution") {
          var tA = 0.84;
          var ax = (1 - tA) * (1 - tA) * pe.pa.sx + 2 * (1 - tA) * tA * pe.pm.sx + tA * tA * pe.pb.sx;
          var ay = (1 - tA) * (1 - tA) * pe.pa.sy + 2 * (1 - tA) * tA * pe.pm.sy + tA * tA * pe.pb.sy;
          var tx = 2 * (1 - tA) * (pe.pm.sx - pe.pa.sx) + 2 * tA * (pe.pb.sx - pe.pm.sx);
          var ty = 2 * (1 - tA) * (pe.pm.sy - pe.pa.sy) + 2 * tA * (pe.pb.sy - pe.pm.sy);
          var ang = Math.atan2(ty, tx);
          var aLen = Math.max(6, 9 * pe.pm.scale);
          ctx.fillStyle = "#ffd166";
          ctx.beginPath();
          ctx.moveTo(ax, ay);
          ctx.lineTo(ax - aLen * Math.cos(ang - 0.42), ay - aLen * Math.sin(ang - 0.42));
          ctx.lineTo(ax - aLen * Math.cos(ang + 0.42), ay - aLen * Math.sin(ang + 0.42));
          ctx.closePath();
          ctx.fill();
        }

        // Traveling 3D light packet along active filaments
        if ((ed.kind === "evolution" || ed.kind === "origin" || isFocusEdge) && eAlpha > 0.24) {
          var tP = (state.tick * 0.0075 + pe.idx * 0.17) % 1;
          var px = (1 - tP) * (1 - tP) * pe.pa.sx + 2 * (1 - tP) * tP * pe.pm.sx + tP * tP * pe.pb.sx;
          var py = (1 - tP) * (1 - tP) * pe.pa.sy + 2 * (1 - tP) * tP * pe.pm.sy + tP * tP * pe.pb.sy;
          ctx.fillStyle = ed.kind === "evolution" ? "#fff2bf" : ed.kind === "origin" ? "#c2fdff" : "#e6e0ff";
          ctx.beginPath();
          ctx.arc(px, py, Math.max(1.5, 2.3 * pe.pm.scale), 0, Math.PI * 2);
          ctx.fill();
        }

        // Edge semantic label when zoomed inside a cluster (LOD 3) or focused!
        if ((lod.showEdgeLabels && pe.depth < 420 && eAlpha > 0.35) || isFocusEdge) {
          if (ed.label && ed.kind !== "co_domain") {
            ctx.globalCompositeOperation = "source-over";
            ctx.globalAlpha = isFocusEdge ? 0.92 : 0.68;
            ctx.font = "500 9.5px -apple-system, BlinkMacSystemFont, 'PingFang SC', sans-serif";
            ctx.textAlign = "center";
            ctx.fillStyle = ed.kind === "evolution" ? "#ffe394" : ed.kind === "origin" ? "#9ff4fa" : "#cfc5ff";
            ctx.fillText(ed.label, pe.pm.sx, pe.pm.sy - 4);
          }
        }
        ctx.restore();
      }

      // 5. True Painter's Algorithm Z-sort (far -> near) interleaving volumetric gas puffs & stars!
      renderQueue.sort(function (x, y) {
        return y.depth - x.depth;
      });

      var cardCandidates = [];

      for (var qi = 0; qi < renderQueue.length; qi++) {
        var item = renderQueue[qi];

        if (item.kind === "puff") {
          var pf = item.puff;
          var dimmedCloud = Boolean(state.activeClusterId && state.activeClusterId !== pf.cluster_id);
          // Fade volumetric gas gently when camera flies right inside so text stays ultra-legible!
          var interiorSoften = item.depth < 240 ? Math.max(0.28, item.depth / 240) : 1.0;
          var sprite = getSprite(pf.rgb, pf.spriteIdx);
          ctx.save();
          ctx.globalCompositeOperation = "lighter";
          ctx.globalAlpha = pf.alpha * (dimmedCloud ? 0.2 : 1.0) * interiorSoften;
          ctx.translate(item.p.sx, item.p.sy);
          ctx.rotate(pf.rot + state.tick * 0.0003);
          ctx.drawImage(sprite, -item.pr, -item.pr, item.pr * 2, item.pr * 2);
          ctx.restore();
          continue;
        }

        // Render 3D Star Node
        var nd = item.node;
        var p = item.p;
        var matches = nodeMatchesFilter(nd);
        var isSelected = nd.id === state.selectedId;
        var isHover = nd.id === state.hoverId;
        var inConstellation = !connected || Boolean(connected[nd.id]);
        var depthScaleAlpha = Math.max(0.42, Math.min(1.0, 1150 / Math.max(260, p.depth)));
        var alpha = (matches ? (inConstellation ? 1.0 : 0.22) : 0.1) * depthScaleAlpha;
        var r = Math.max(3.2, (nd.radius || 10) * p.scale);
        var pulse = 1 + 0.06 * Math.sin(state.tick * 0.045 + hash01(nd.id) * 6.28);

        ctx.save();
        ctx.globalAlpha = alpha;

        if (nd.kind === "mission") {
          // Pulsar / Quasar Mission Origin Star
          ctx.save();
          ctx.globalCompositeOperation = "lighter";
          var mGlow = ctx.createRadialGradient(p.sx, p.sy, 1, p.sx, p.sy, r * 3.8 * pulse);
          mGlow.addColorStop(0, "rgba(220, 255, 255, 0.92)");
          mGlow.addColorStop(0.26, "rgba(66, 224, 232, 0.52)");
          mGlow.addColorStop(0.6, "rgba(138, 120, 255, 0.18)");
          mGlow.addColorStop(1, "rgba(0, 0, 0, 0)");
          ctx.fillStyle = mGlow;
          ctx.beginPath();
          ctx.arc(p.sx, p.sy, r * 3.8 * pulse, 0, Math.PI * 2);
          ctx.fill();
          ctx.restore();

          drawDiffractionSpikes(p.sx, p.sy, r * 3.4, "rgba(84, 236, 244, 0.72)", alpha * 0.85);

          // Tilted 3D equatorial accretion ring around the pulsar
          ctx.save();
          ctx.translate(p.sx, p.sy);
          ctx.rotate(state.tick * 0.008 + hash01(nd.id) * 3);
          ctx.scale(1, 0.42);
          ctx.strokeStyle = isSelected || isHover ? "#ffffff" : "rgba(126, 245, 252, 0.7)";
          ctx.lineWidth = Math.max(1, 1.5 * p.scale);
          ctx.beginPath();
          ctx.arc(0, 0, r * 1.9, 0, Math.PI * 2);
          ctx.stroke();
          ctx.restore();

          // Luminous diamond pulsar core
          ctx.beginPath();
          ctx.moveTo(p.sx, p.sy - r * 1.15);
          ctx.lineTo(p.sx + r * 0.42, p.sy - r * 0.42);
          ctx.lineTo(p.sx + r * 1.15, p.sy);
          ctx.lineTo(p.sx + r * 0.42, p.sy + r * 0.42);
          ctx.lineTo(p.sx, p.sy + r * 1.15);
          ctx.lineTo(p.sx - r * 0.42, p.sy + r * 0.42);
          ctx.lineTo(p.sx - r * 1.15, p.sy);
          ctx.lineTo(p.sx - r * 0.42, p.sy - r * 0.42);
          ctx.closePath();
          ctx.fillStyle = "#ffffff";
          ctx.fill();
        } else {
          // Photorealistic Thermodynamic Memory Star
          var starRgb =
            nd.tainted
              ? { r: 255, g: 107, b: 107 }
              : nd.superseded_by
                ? { r: 132, g: 158, b: 204 }
                : nd.temperature_band === "hot"
                  ? { r: 255, g: 174, b: 72 }
                  : nd.temperature_band === "warm"
                    ? hexToRgb(nd.clusterColor || "#6c8cff")
                    : { r: 94, g: 168, b: 255 };

          // Additive stellar corona
          ctx.save();
          ctx.globalCompositeOperation = "lighter";
          var coronaR = r * (nd.temperature_band === "hot" ? 4.1 : 3.0) * pulse;
          var sGlow = ctx.createRadialGradient(p.sx, p.sy, 0.5, p.sx, p.sy, coronaR);
          sGlow.addColorStop(0, nd.superseded_by ? rgba(starRgb, 0.45) : "#ffffff");
          sGlow.addColorStop(0.22, rgba(starRgb, nd.superseded_by ? 0.25 : 0.72));
          sGlow.addColorStop(0.55, rgba(starRgb, nd.superseded_by ? 0.08 : 0.22));
          sGlow.addColorStop(1, "rgba(0,0,0,0)");
          ctx.fillStyle = sGlow;
          ctx.beginPath();
          ctx.arc(p.sx, p.sy, coronaR, 0, Math.PI * 2);
          ctx.fill();
          ctx.restore();

          // Optical diffraction spikes on bright/hot/pinned stars
          if (!nd.superseded_by && (nd.temperature_band === "hot" || nd.pinned || isSelected || isHover)) {
            drawDiffractionSpikes(
              p.sx,
              p.sy,
              r * (nd.pinned ? 3.5 : 2.6),
              rgba(starRgb, 0.78),
              alpha * (nd.temperature_band === "hot" ? 0.85 : 0.55)
            );
          }

          // Pinned golden halo ring or unverified pending dashed ring
          if (nd.pinned && !nd.superseded_by) {
            ctx.strokeStyle = "rgba(255, 214, 112, 0.86)";
            ctx.lineWidth = Math.max(1.1, 1.5 * p.scale);
            ctx.beginPath();
            ctx.arc(p.sx, p.sy, r + 4.5 * Math.max(0.7, p.scale), 0, Math.PI * 2);
            ctx.stroke();
          } else if (!nd.verified && !nd.superseded_by) {
            ctx.strokeStyle = "#feca57";
            ctx.lineWidth = 1.4;
            ctx.setLineDash([3, 3]);
            ctx.beginPath();
            ctx.arc(p.sx, p.sy, r + 4.5, 0, Math.PI * 2);
            ctx.stroke();
            ctx.setLineDash([]);
          }

          // Bright star nucleus
          ctx.beginPath();
          ctx.arc(p.sx, p.sy, r * (isSelected || isHover ? 1.15 : 1), 0, Math.PI * 2);
          if (nd.superseded_by) {
            ctx.fillStyle = "rgba(130, 158, 206, 0.28)";
            ctx.fill();
            ctx.strokeStyle = "#a4bce8";
            ctx.lineWidth = 1.2;
            ctx.setLineDash([3, 3]);
            ctx.stroke();
            ctx.setLineDash([]);
          } else {
            var coreG = ctx.createRadialGradient(p.sx - r * 0.2, p.sy - r * 0.2, 0.5, p.sx, p.sy, r);
            coreG.addColorStop(0, "#ffffff");
            coreG.addColorStop(0.55, rgba(starRgb, 0.95));
            coreG.addColorStop(1, rgba(starRgb, 0.15));
            ctx.fillStyle = coreG;
            ctx.fill();
          }

          if (isSelected || isHover) {
            ctx.strokeStyle = "#ffffff";
            ctx.lineWidth = 2;
            ctx.beginPath();
            ctx.arc(p.sx, p.sy, r + 7, 0, Math.PI * 2);
            ctx.stroke();
          }
        }

        // Collect candidates for LOD Level 3 zoomed-in floating content cards OR compact label
        if (lod.showCards && matches && inConstellation && p.depth < 520) {
          cardCandidates.push({ node: nd, p: p, alpha: alpha });
        } else if (
          lod.level >= 2 ||
          isSelected ||
          isHover ||
          nd.kind === "mission" ||
          nd.pinned
        ) {
          ctx.font =
            nd.kind === "mission"
              ? "600 11.5px -apple-system, BlinkMacSystemFont, 'PingFang SC', sans-serif"
              : "500 10.5px -apple-system, BlinkMacSystemFont, 'PingFang SC', sans-serif";
          ctx.textAlign = "center";
          ctx.fillStyle = isSelected || isHover ? "#ffffff" : nd.kind === "mission" ? "#bbf9ff" : "#dbe7ff";
          ctx.fillText(nd.label, p.sx, p.sy + r + 15);
        }

        ctx.restore();
      }

      // 6. Draw floating 3D nebula cloud titles (clickable to fly straight inside that cluster!)
      state.clusterCenters2D = [];
      state.clusters.forEach(function (cl) {
        var members = state.nodes.filter(function (n) {
          return n.cluster_id === cl.cluster_id;
        });
        if (!members.length) return;
        var cx = 0, cy = 0, cz = 0;
        members.forEach(function (m) {
          cx += m.x;
          cy += m.y;
          cz += m.z;
        });
        cx /= members.length;
        cy /= members.length;
        cz /= members.length;

        var cp = project3D(cx, cy - 88, cz, state.cam, state.width, state.height);
        if (!cp.visible) return;
        var dimmed = Boolean(state.activeClusterId && state.activeClusterId !== cl.cluster_id);
        // Gently fade cloud banner when already zoomed deep inside the cluster
        var titleAlpha = (dimmed ? 0.2 : 0.92) * (lod.showCards ? 0.55 : 1.0);
        state.clusterCenters2D.push({
          cluster_id: cl.cluster_id,
          sx: cp.sx,
          labelY: cp.sy,
        });

        ctx.save();
        ctx.globalAlpha = titleAlpha;
        var title = cl.icon + " " + cl.name + " · " + cl.memory_count + "星";
        ctx.font = "600 12px -apple-system, BlinkMacSystemFont, 'PingFang SC', sans-serif";
        var tw = ctx.measureText(title).width + 20;
        drawRoundRect(cp.sx - tw / 2, cp.sy - 13, tw, 24, 12);
        ctx.fillStyle = "rgba(8, 14, 30, 0.66)";
        ctx.fill();
        ctx.strokeStyle = cl.color || "#6c8cff";
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.textAlign = "center";
        ctx.fillStyle = "#f2f7ff";
        ctx.fillText(title, cp.sx, cp.sy + 3);
        ctx.restore();
      });

      // 7. Render LOD Level 3 floating memory content cards right inside the zoomed-in star cluster!
      if (lod.showCards && cardCandidates.length) {
        cardCandidates.sort(function (a, b) {
          if (a.node.id === state.selectedId) return -1;
          if (b.node.id === state.selectedId) return 1;
          return a.p.depth - b.p.depth;
        });
        var placedRects = [];
        for (var ci = 0; ci < Math.min(8, cardCandidates.length); ci++) {
          drawStarDetailCard(cardCandidates[ci].node, cardCandidates[ci].p, cardCandidates[ci].alpha, placedRects);
        }
      }

      ctx.restore();
      // On-demand rendering: stop scheduling rAF once orbit is off and camera has settled!
      if (
        shouldContinueAnimationLoop({
          autoOrbit: state.autoOrbit,
          dragging: Boolean(state.dragMode),
          flightActive: Boolean(state.camFlight),
          cam: state.cam,
          reducedMotion: state.reducedMotion,
        })
      ) {
        requestRender();
      }
    }

    // 3D Orbit (Left Drag) + 3D Pan (Shift+Drag / Right Drag) + Dolly Zoom (Wheel) + Double-Click Fly-In!
    canvas.addEventListener("contextmenu", function (ev) {
      ev.preventDefault();
    });

    canvas.addEventListener("pointerdown", function (ev) {
      state.camFlight = null;
      state.pointerMoved = false;
      state.dragMode = ev.shiftKey || ev.button === 2 ? "pan" : "orbit";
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
        if (Math.hypot(dx, dy) > 4) {
          state.pointerMoved = true;
          if (state.autoOrbit) {
            state.autoOrbit = false;
            syncOrbitBtn();
          }
        }
        elTooltip.hidden = true;
        if (state.dragMode === "orbit") {
          state.cam.targetYaw = state.dragStart.yaw - dx * 0.0055;
          state.cam.targetPitch = Math.max(-1.25, Math.min(1.25, state.dragStart.pitch + dy * 0.005));
        } else {
          // Pan cleanly along camera's current 3D right & up basis vectors!
          var panSpeed = state.cam.distance / Math.max(360, state.cam.focal);
          var cosY = Math.cos(state.cam.yaw);
          var sinY = Math.sin(state.cam.yaw);
          var cosP = Math.cos(state.cam.pitch);
          var sinP = Math.sin(state.cam.pitch);
          state.cam.targetTx = state.dragStart.tx - dx * panSpeed * cosY + dy * panSpeed * sinP * sinY;
          state.cam.targetTy = state.dragStart.ty - dy * panSpeed * cosP;
          state.cam.targetTz = state.dragStart.tz + dx * panSpeed * sinY + dy * panSpeed * sinP * cosY;
        }
        requestRender();
        return;
      }

      var hit = hitTest(ev.clientX, ev.clientY);
      var hitCl = hit ? "" : hitTestClusterLabel(ev.clientX, ev.clientY);
      var nextHoverId = hit ? hit.id : "";
      if (nextHoverId !== state.hoverId) {
        state.hoverId = nextHoverId;
        requestRender();
      }
      canvas.classList.toggle("pointer", Boolean(hit || hitCl));
      if (hit) {
        elTooltip.hidden = false;
        elTooltip.style.left = Math.min(window.innerWidth - 300, ev.clientX + 16) + "px";
        elTooltip.style.top = Math.min(window.innerHeight - 130, ev.clientY + 14) + "px";
        if (hit.kind === "mission") {
          elTooltip.innerHTML =
            "<strong>✦ " +
            esc(hit.title || hit.label) +
            "</strong><div>任务源星 · 长出 " +
            esc(hit.spawned_count || 0) +
            " 条记忆（点击检视 / 双击飞近）</div>";
        } else {
          elTooltip.innerHTML =
            "<strong>" +
            esc(hit.label) +
            "</strong><div>" +
            esc(layerLabel(hit.layer)) +
            " · T=" +
            esc(Number(hit.temperature || 0).toFixed(2)) +
            " · 命中 " +
            esc(hit.access_count || 0) +
            ' 次</div><div style="color:#a8b7d9;margin-top:3px">' +
            esc(String(hit.content || "").slice(0, 96)) +
            (String(hit.content || "").length > 96 ? "…" : "") +
            "</div>";
        }
      } else if (hitCl && state.clustersById[hitCl]) {
        var cObj = state.clustersById[hitCl];
        elTooltip.hidden = false;
        elTooltip.style.left = Math.min(window.innerWidth - 280, ev.clientX + 16) + "px";
        elTooltip.style.top = Math.min(window.innerHeight - 100, ev.clientY + 14) + "px";
        elTooltip.innerHTML =
          "<strong>" +
          esc(cObj.icon + " " + cObj.name) +
          "</strong><div>" +
          esc(cObj.description || "") +
          '</div><div style="color:#8af4f8;margin-top:3px">点击直接飞入星团查看内部记忆卡片</div>';
      } else {
        elTooltip.hidden = true;
      }
    });

    window.addEventListener("pointerup", function (ev) {
      if (!state.dragMode) return;
      state.dragMode = "";
      canvas.classList.remove("dragging");
      if (!state.pointerMoved) {
        var hit = hitTest(ev.clientX, ev.clientY);
        if (hit) {
          focusNode(hit.id);
          return;
        }
        var hitCl = hitTestClusterLabel(ev.clientX, ev.clientY);
        if (hitCl) {
          state.activeClusterId = hitCl;
          renderCloudDock();
          flyToCluster(hitCl);
          return;
        }
        if (state.selectedId || state.preFocusCamera) {
          exitFocusToPreviousCamera();
        } else {
          state.selectedId = "";
          elInspector.hidden = true;
          requestRender();
        }
      }
    });

    canvas.addEventListener("dblclick", function (ev) {
      var hit = hitTest(ev.clientX, ev.clientY);
      if (hit) {
        state.activeClusterId = hit.cluster_id || "";
        renderCloudDock();
        focusNode(hit.id, 240);
      }
    });

    canvas.addEventListener(
      "wheel",
      function (ev) {
        ev.preventDefault();
        state.camFlight = null;
        var factor = ev.deltaY > 0 ? 1.12 : 0.88;
        state.cam.targetDistance = Math.max(150, Math.min(1650, state.cam.targetDistance * factor));
        if (state.reducedMotion) snapCameraToTarget();
        requestRender();
      },
      { passive: false }
    );

    // HUD Controls
    elCloudList.addEventListener("click", function (ev) {
      var pill = ev.target.closest("[data-cloud-id]");
      if (!pill) return;
      var cid = pill.dataset.cloudId || "";
      state.activeClusterId = state.activeClusterId === cid ? "" : cid;
      renderCloudDock();
      if (state.activeClusterId) {
        flyToCluster(state.activeClusterId);
      } else {
        state.preFocusCamera = null;
        state.preFocusClusterId = "";
        flyToNodes(state.nodes, false);
      }
    });

    document.getElementById("nebula-zoom-in").addEventListener("click", function () {
      state.cam.targetDistance = Math.max(150, state.cam.targetDistance * 0.74);
      if (state.reducedMotion) snapCameraToTarget();
      requestRender();
    });
    document.getElementById("nebula-zoom-out").addEventListener("click", function () {
      state.cam.targetDistance = Math.min(1650, state.cam.targetDistance * 1.32);
      if (state.reducedMotion) snapCameraToTarget();
      requestRender();
    });

    btnOrbit.addEventListener("click", function () {
      if (state.reducedMotion) {
        state.autoOrbit = false;
        syncOrbitBtn();
        showToast("已开启系统「减少动态效果」，已保持静态观察模式");
        return;
      }
      state.autoOrbit = !state.autoOrbit;
      syncOrbitBtn();
      requestRender();
    });

    document.querySelectorAll("[data-edge-toggle]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var k = btn.dataset.edgeToggle;
        state.edgeKinds[k] = !state.edgeKinds[k];
        btn.classList.toggle("active", state.edgeKinds[k]);
        requestRender();
      });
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
        if (matched.length >= 1 && matched.length <= 4) {
          state.autoOrbit = false;
          syncOrbitBtn();
          flyToNodes(matched, true);
        }
      }
      requestRender();
    });

    document.getElementById("nebula-reset-view").addEventListener("click", function () {
      state.preFocusCamera = null;
      state.preFocusClusterId = "";
      state.activeClusterId = "";
      state.tempFilter = "";
      state.searchQuery = "";
      elSearch.value = "";
      state.selectedId = "";
      elInspector.hidden = true;
      renderCloudDock();
      document.querySelectorAll("[data-temp-filter]").forEach(function (b) {
        b.classList.toggle("active", (b.dataset.tempFilter || "") === "");
      });
      state.cam.targetYaw = 0.42;
      state.cam.targetPitch = 0.28;
      flyToNodes(state.nodes, false);
      state.autoOrbit = !state.reducedMotion;
      syncOrbitBtn();
      requestRender();
    });

    document.getElementById("nebula-refresh").addEventListener("click", function () {
      loadNebula(true).then(function () {
        showToast("已同步最新本地 3D 记忆星云");
      });
    });

    function triggerSeed(reset) {
      api("/api/dots/memories/nebula/seed-demo" + (reset ? "?reset=true" : ""), { method: "POST" })
        .then(function (res) {
          applyGraphData(res.nebula, false);
          showToast("✨ 已载入 " + (res.demo_count || 0) + " 条示例记忆星云（可随时无痕清空）");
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
          showToast("🧹 已清空 " + (res.removed_count || 0) + " 条示例记忆（真实记忆不受影响）");
        })
        .catch(function (err) {
          showToast("清空失败：" + err.message);
        });
    });

    document.getElementById("nebula-insp-close").addEventListener("click", function () {
      exitFocusToPreviousCamera();
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.key !== "Escape") return;
      if (state.selectedId || state.preFocusCamera) {
        ev.preventDefault();
        exitFocusToPreviousCamera();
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
            showToast("✓ 已确认并固定为核心底色");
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
            showToast("🔥 记忆已升温强化");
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
            showToast("📌 已钉选为核心底色");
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
            showToast("🗑️ 已遗忘该条记忆");
            state.selectedId = "";
            elInspector.hidden = true;
            loadNebula(false);
          })
          .catch(function (err) {
            showToast("遗忘失败：" + err.message);
          });
      }
    });

    // Boot
    syncOrbitBtn();
    loadNebula(false);
    requestRender();
  });
})(typeof window !== "undefined" ? window : globalThis);
