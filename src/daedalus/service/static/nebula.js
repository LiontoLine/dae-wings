/* Dae-Wings Memory Nebula Observatory: zero-dependency 60fps Canvas 2D starfield graph. */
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

  /* Deterministic hash in [0, 1) so initial constellation layout is stable across refreshes */
  function hash01(str) {
    var h = 2166136261;
    var s = String(str || "");
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return ((h >>> 0) % 10000) / 10000;
  }

  /* Pure layout initializer + force-directed settling (also callable from Node tests!) */
  function computeInitialLayout(graph) {
    var clusters = Array.isArray(graph && graph.clusters) ? graph.clusters : [];
    var rawNodes = Array.isArray(graph && graph.nodes) ? graph.nodes : [];
    var rawEdges = Array.isArray(graph && graph.edges) ? graph.edges : [];

    var clusterAnchors = {};
    var clusterColors = {};
    var count = Math.max(1, clusters.length);
    var ringRadius = count <= 1 ? 0 : Math.min(340, 165 + count * 30);

    clusters.forEach(function (cl, idx) {
      var angle = (idx / count) * Math.PI * 2 - Math.PI / 2;
      clusterAnchors[cl.cluster_id] = {
        x: Math.cos(angle) * ringRadius,
        y: Math.sin(angle) * ringRadius * 0.78,
      };
      clusterColors[cl.cluster_id] = cl.color || "#6c8cff";
    });

    var nodes = rawNodes.map(function (n) {
      var anchor = clusterAnchors[n.cluster_id] || { x: 0, y: 0 };
      var a = hash01(n.id + ":a") * Math.PI * 2;
      var spread = n.kind === "mission" ? 38 + hash01(n.id + ":r") * 48 : 54 + hash01(n.id + ":r") * 86;
      return Object.assign({}, n, {
        x: anchor.x + Math.cos(a) * spread,
        y: anchor.y + Math.sin(a) * spread,
        vx: 0,
        vy: 0,
        anchorX: anchor.x,
        anchorY: anchor.y,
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

    // Run deterministic physics ticks so first render is balanced and non-overlapping
    for (var step = 0; step < 150; step++) {
      stepPhysics(nodes, edges, byId, 0.84, null);
    }

    return {
      nodes: nodes,
      edges: edges,
      byId: byId,
      clusters: clusters,
      clusterAnchors: clusterAnchors,
    };
  }

  function stepPhysics(nodes, edges, byId, damping, pinnedNodeId) {
    var nLen = nodes.length;
    var i, j, a, b, dx, dy, distSq, dist, force;

    // 1. Node-node repulsion
    for (i = 0; i < nLen; i++) {
      a = nodes[i];
      for (j = i + 1; j < nLen; j++) {
        b = nodes[j];
        dx = b.x - a.x;
        dy = b.y - a.y;
        distSq = dx * dx + dy * dy + 16;
        dist = Math.sqrt(distSq);
        var minGap = (a.radius || 10) + (b.radius || 10) + 46;
        var sameCluster = a.cluster_id === b.cluster_id;
        var repulse = sameCluster ? 2100 : 3800;
        force = repulse / distSq;
        if (dist < minGap) {
          force += (minGap - dist) * 0.08;
        }
        var fx = (dx / dist) * force;
        var fy = (dy / dist) * force;
        a.vx -= fx;
        a.vy -= fy;
        b.vx += fx;
        b.vy += fy;
      }
    }

    // 2. Soft gravity toward nebula cloud anchor
    for (i = 0; i < nLen; i++) {
      a = nodes[i];
      var pull = a.kind === "mission" ? 0.022 : 0.028;
      a.vx += (a.anchorX - a.x) * pull;
      a.vy += (a.anchorY - a.y) * pull;
    }

    // 3. Edge spring attraction
    for (i = 0; i < edges.length; i++) {
      var e = edges[i];
      a = byId[e.source];
      b = byId[e.target];
      if (!a || !b) continue;
      dx = b.x - a.x;
      dy = b.y - a.y;
      dist = Math.sqrt(dx * dx + dy * dy) || 1;
      var ideal =
        e.kind === "evolution"
          ? 74
          : e.kind === "origin"
            ? 108
            : e.kind === "semantic"
              ? 124
              : 142;
      var k =
        e.kind === "evolution"
          ? 0.036
          : e.kind === "origin"
            ? 0.018
            : e.kind === "semantic"
              ? 0.012 * (e.weight || 0.5)
              : 0.008;
      force = (dist - ideal) * k;
      var sfx = (dx / dist) * force;
      var sfy = (dy / dist) * force;
      a.vx += sfx;
      a.vy += sfy;
      b.vx -= sfx;
      b.vy -= sfy;
    }

    // 4. Integrate velocity with damping
    var energy = 0;
    for (i = 0; i < nLen; i++) {
      a = nodes[i];
      if (a.id === pinnedNodeId) {
        a.vx = 0;
        a.vy = 0;
        continue;
      }
      a.vx *= damping;
      a.vy *= damping;
      var speed = Math.sqrt(a.vx * a.vx + a.vy * a.vy);
      if (speed > 18) {
        a.vx = (a.vx / speed) * 18;
        a.vy = (a.vy / speed) * 18;
      }
      a.x += a.vx;
      a.y += a.vy;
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

      var jumpBtn = node.mission_url
        ? '<a href="' +
          esc(node.mission_url) +
          '" class="neb-btn primary small">前往原对话 ↗</a>'
        : '<span class="neb-pill warn">示例任务源星（不会污染对话列表）</span>';

      return (
        '<div class="neb-content-box">该任务共长出 <strong>' +
        esc(node.spawned_count || related.length) +
        "</strong> 条记忆星体" +
        (cl ? "，主要汇入「" + esc(cl.icon + " " + cl.name) + "」云团。" : "。") +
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

    // Memory Star Inspector
    var tempNum = Number(node.temperature || 0);
    var tempPct = Math.max(4, Math.min(100, Math.round(tempNum * 100)));
    var band = node.temperature_band || "warm";

    var originCard = node.origin_id
      ? '<button type="button" class="neb-rel-btn" data-focus-node="' +
        esc(node.origin_id) +
        '">' +
        "<strong>◆ " +
        esc(node.origin_title || node.origin_id) +
        "</strong>" +
        '<span class="neb-rel-meta">点击在星空中定位任务源星' +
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
      actions.push(
        '<button type="button" class="neb-btn accent small" data-neb-reinforce="' +
          esc(node.id) +
          '">🔥 升温</button>'
      );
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
      '<div class="neb-kv-item"><span>所属云团</span><strong>' +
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

  var NebulaUI = {
    esc: esc,
    layerLabel: layerLabel,
    edgeKindLabel: edgeKindLabel,
    tempBandLabel: tempBandLabel,
    computeInitialLayout: computeInitialLayout,
    stepPhysics: stepPhysics,
    computeConnectedSet: computeConnectedSet,
    renderInspectorHtml: renderInspectorHtml,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = NebulaUI;
    return;
  }
  root.NebulaUI = NebulaUI;

  document.addEventListener("DOMContentLoaded", function () {
    var canvas = document.getElementById("nebula-canvas");
    if (!canvas) return;
    var ctx = canvas.getContext("2d");

    var elTooltip = document.getElementById("nebula-tooltip");
    var elEmpty = document.getElementById("nebula-empty");
    var elCloudList = document.getElementById("nebula-cloud-list");
    var elCloudSummary = document.getElementById("nebula-cloud-summary");
    var elInspector = document.getElementById("nebula-inspector");
    var elInspTitle = document.getElementById("insp-title");
    var elInspBadges = document.getElementById("insp-badge-row");
    var elInspBody = document.getElementById("nebula-insp-body");
    var elToast = document.getElementById("nebula-toast");
    var elSearch = document.getElementById("nebula-search");
    var btnSeed = document.getElementById("nebula-seed-btn");
    var btnClearDemo = document.getElementById("nebula-clear-demo-btn");

    var state = {
      raw: null,
      nodes: [],
      edges: [],
      byId: {},
      clusters: [],
      clustersById: {},
      selectedId: "",
      hoverId: "",
      activeClusterId: "",
      tempFilter: "",
      searchQuery: "",
      edgeKinds: {
        origin: true,
        evolution: true,
        semantic: true,
        co_domain: true,
      },
      cam: { x: 0, y: 0, zoom: 1, targetX: 0, targetY: 0, targetZoom: 1 },
      width: window.innerWidth,
      height: window.innerHeight,
      dpr: Math.min(2, window.devicePixelRatio || 1),
      dragNode: null,
      panning: false,
      panStart: { x: 0, y: 0, camX: 0, camY: 0 },
      pointerMoved: false,
      physicsWarmth: 0,
      tick: 0,
      bgStars: [],
    };

    // Generate ambient twinkling starfield
    for (var s = 0; s < 170; s++) {
      state.bgStars.push({
        x: Math.random(),
        y: Math.random(),
        r: 0.5 + Math.random() * 1.4,
        phase: Math.random() * Math.PI * 2,
        speed: 0.008 + Math.random() * 0.02,
        tint: s % 5 === 0 ? "#a9d6ff" : s % 7 === 0 ? "#ffe3b3" : "#dce7ff",
      });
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
        return resp.json().then(function (data) {
          if (!resp.ok) throw new Error(data.detail || "HTTP " + resp.status);
          return data;
        });
      });
    }

    function resizeCanvas() {
      state.width = window.innerWidth;
      state.height = window.innerHeight;
      state.dpr = Math.min(2, window.devicePixelRatio || 1);
      canvas.width = Math.floor(state.width * state.dpr);
      canvas.height = Math.floor(state.height * state.dpr);
      canvas.style.width = state.width + "px";
      canvas.style.height = state.height + "px";
    }
    resizeCanvas();
    window.addEventListener("resize", resizeCanvas);

    function screenToWorld(sx, sy) {
      return {
        x: (sx - state.width / 2) / state.cam.zoom + state.cam.x,
        y: (sy - state.height / 2) / state.cam.zoom + state.cam.y,
      };
    }

    function worldToScreen(wx, wy) {
      return {
        x: (wx - state.cam.x) * state.cam.zoom + state.width / 2,
        y: (wy - state.cam.y) * state.cam.zoom + state.height / 2,
      };
    }

    function fitView(targetNodes) {
      var list = targetNodes && targetNodes.length ? targetNodes : state.nodes;
      if (!list.length) {
        state.cam.targetX = 0;
        state.cam.targetY = 0;
        state.cam.targetZoom = 1;
        return;
      }
      var minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
      list.forEach(function (n) {
        if (n.x < minX) minX = n.x;
        if (n.x > maxX) maxX = n.x;
        if (n.y < minY) minY = n.y;
        if (n.y > maxY) maxY = n.y;
      });
      var spanX = Math.max(240, maxX - minX + 180);
      var spanY = Math.max(220, maxY - minY + 200);
      var usableW = Math.max(320, state.width - (state.selectedId ? 410 : 80));
      var usableH = Math.max(280, state.height - 230);
      state.cam.targetX = (minX + maxX) / 2;
      state.cam.targetY = (minY + maxY) / 2 + 12;
      state.cam.targetZoom = Math.max(0.42, Math.min(1.55, Math.min(usableW / spanX, usableH / spanY)));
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
        elCloudSummary.textContent = list.length
          ? "共 " + list.length + " 团记忆云 · 点击聚焦"
          : "暂无云团";
      }
      var html =
        '<button type="button" class="neb-cloud-pill' +
        (!state.activeClusterId ? " active" : "") +
        '" data-cloud-id="">✨ 全部星云</button>';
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

    function openInspector(nodeId) {
      state.selectedId = nodeId || "";
      var node = state.byId[state.selectedId];
      if (!node) {
        elInspector.hidden = true;
        return;
      }
      elInspector.hidden = false;
      if (node.kind === "mission") {
        elInspTitle.textContent = "◆ " + (node.title || node.label);
        elInspBadges.innerHTML =
          '<span class="neb-pill mission">任务源星</span>' +
          '<span class="neb-pill">长出 ' +
          esc(node.spawned_count || 0) +
          " 星</span>" +
          (node.is_demo ? '<span class="neb-pill warn">示例</span>' : "");
      } else {
        elInspTitle.textContent = node.label;
        var badges = [
          '<span class="neb-pill ' + esc(node.temperature_band || "warm") + '">T=' + esc(Number(node.temperature || 0).toFixed(2)) + "</span>",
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

    function focusNode(nodeId) {
      var node = state.byId[nodeId];
      if (!node) return;
      openInspector(nodeId);
      state.cam.targetX = node.x + 80;
      state.cam.targetY = node.y;
      state.cam.targetZoom = Math.max(state.cam.targetZoom, 1.12);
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
      state.clustersById = {};
      state.clusters.forEach(function (c) {
        state.clustersById[c.cluster_id] = c;
      });
      state.physicsWarmth = 18;

      elEmpty.hidden = state.nodes.length > 0;
      renderCloudDock();

      if (keepSelection && state.selectedId && state.byId[state.selectedId]) {
        openInspector(state.selectedId);
      } else {
        state.selectedId = "";
        elInspector.hidden = true;
        fitView(state.nodes);
        state.cam.x = state.cam.targetX;
        state.cam.y = state.cam.targetY;
        state.cam.zoom = state.cam.targetZoom;
      }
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
      var w = screenToWorld(sx, sy);
      for (var i = state.nodes.length - 1; i >= 0; i--) {
        var n = state.nodes[i];
        var r = (n.radius || 10) + 6 / state.cam.zoom;
        var dx = w.x - n.x;
        var dy = w.y - n.y;
        if (dx * dx + dy * dy <= r * r) return n;
      }
      return null;
    }

    function drawStarDiamond(cx, cy, r) {
      ctx.beginPath();
      ctx.moveTo(cx, cy - r * 1.25);
      ctx.lineTo(cx + r * 0.42, cy - r * 0.42);
      ctx.lineTo(cx + r * 1.25, cy);
      ctx.lineTo(cx + r * 0.42, cy + r * 0.42);
      ctx.lineTo(cx, cy + r * 1.25);
      ctx.lineTo(cx - r * 0.42, cy + r * 0.42);
      ctx.lineTo(cx - r * 1.25, cy);
      ctx.lineTo(cx - r * 0.42, cy - r * 0.42);
      ctx.closePath();
    }

    function drawFrame() {
      state.tick += 1;
      if (state.physicsWarmth > 0 || state.dragNode) {
        stepPhysics(
          state.nodes,
          state.edges,
          state.byId,
          0.84,
          state.dragNode ? state.dragNode.id : null
        );
        if (!state.dragNode) state.physicsWarmth = Math.max(0, state.physicsWarmth - 1);
      }

      // Smooth camera interpolation
      state.cam.x += (state.cam.targetX - state.cam.x) * 0.14;
      state.cam.y += (state.cam.targetY - state.cam.y) * 0.14;
      state.cam.zoom += (state.cam.targetZoom - state.cam.zoom) * 0.14;

      ctx.save();
      ctx.setTransform(state.dpr, 0, 0, state.dpr, 0, 0);

      // 1. Deep space backdrop
      var bgGrad = ctx.createRadialGradient(
        state.width * 0.28,
        state.height * 0.24,
        20,
        state.width * 0.5,
        state.height * 0.5,
        Math.max(state.width, state.height) * 0.85
      );
      bgGrad.addColorStop(0, "#101b3d");
      bgGrad.addColorStop(0.5, "#070c1e");
      bgGrad.addColorStop(1, "#04060e");
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, state.width, state.height);

      // 2. Twinkling background dust with gentle parallax
      state.bgStars.forEach(function (st) {
        var sx = ((st.x * state.width - state.cam.x * 0.06) % state.width + state.width) % state.width;
        var sy = ((st.y * state.height - state.cam.y * 0.06) % state.height + state.height) % state.height;
        var alpha = 0.22 + 0.45 * (0.5 + 0.5 * Math.sin(state.tick * st.speed + st.phase));
        ctx.globalAlpha = alpha;
        ctx.fillStyle = st.tint;
        ctx.beginPath();
        ctx.arc(sx, sy, st.r, 0, Math.PI * 2);
        ctx.fill();
      });
      ctx.globalAlpha = 1;

      // World transform
      ctx.translate(state.width / 2, state.height / 2);
      ctx.scale(state.cam.zoom, state.cam.zoom);
      ctx.translate(-state.cam.x, -state.cam.y);

      var focusId = state.selectedId || state.hoverId;
      var connected = focusId ? computeConnectedSet(focusId, state.edges, state.edgeKinds) : null;

      // 3. Nebula cloud halos (soft glowing gas clouds behind each cluster!)
      state.clusters.forEach(function (cl) {
        var members = state.nodes.filter(function (n) {
          return n.cluster_id === cl.cluster_id;
        });
        if (!members.length) return;
        var cx = 0, cy = 0;
        members.forEach(function (m) {
          cx += m.x;
          cy += m.y;
        });
        cx /= members.length;
        cy /= members.length;
        var maxDist = 72;
        members.forEach(function (m) {
          var d = Math.hypot(m.x - cx, m.y - cy) + (m.radius || 10) + 46;
          if (d > maxDist) maxDist = d;
        });

        var dimmed = Boolean(state.activeClusterId && state.activeClusterId !== cl.cluster_id);
        var halo = ctx.createRadialGradient(cx, cy, 8, cx, cy, maxDist);
        halo.addColorStop(0, cl.glow || "rgba(108, 140, 255, 0.22)");
        halo.addColorStop(0.58, "rgba(62, 90, 180, 0.06)");
        halo.addColorStop(1, "rgba(0, 0, 0, 0)");
        ctx.save();
        ctx.globalAlpha = dimmed ? 0.25 : 0.95;
        ctx.fillStyle = halo;
        ctx.beginPath();
        ctx.arc(cx, cy, maxDist, 0, Math.PI * 2);
        ctx.fill();

        // Cluster ring outline + floating title
        ctx.strokeStyle = cl.color || "#6c8cff";
        ctx.globalAlpha = dimmed ? 0.08 : 0.2;
        ctx.lineWidth = 1;
        ctx.setLineDash([4, 6]);
        ctx.beginPath();
        ctx.arc(cx, cy, maxDist * 0.84, 0, Math.PI * 2);
        ctx.stroke();
        ctx.setLineDash([]);

        ctx.globalAlpha = dimmed ? 0.22 : 0.85;
        ctx.font = "600 12px -apple-system, BlinkMacSystemFont, 'PingFang SC', sans-serif";
        ctx.textAlign = "center";
        ctx.fillStyle = cl.color || "#c7d8ff";
        ctx.fillText(cl.icon + " " + cl.name + " · " + cl.memory_count + "星", cx, cy - maxDist * 0.84 - 8);
        ctx.restore();
      });

      // 4. Relationship filaments (curved bezier + animated light pulses)
      state.edges.forEach(function (e, eIdx) {
        if (!state.edgeKinds[e.kind]) return;
        var a = state.byId[e.source];
        var b = state.byId[e.target];
        if (!a || !b) return;
        var matchA = nodeMatchesFilter(a);
        var matchB = nodeMatchesFilter(b);
        var isFocusEdge = Boolean(focusId && (e.source === focusId || e.target === focusId));
        var alpha = 0.42;
        if (!matchA && !matchB) alpha = 0.06;
        else if (focusId && !isFocusEdge) alpha = 0.1;
        else if (isFocusEdge) alpha = 0.92;

        var mx = (a.x + b.x) / 2;
        var my = (a.y + b.y) / 2;
        var dx = b.x - a.x;
        var dy = b.y - a.y;
        var dist = Math.hypot(dx, dy) || 1;
        var curveSign = eIdx % 2 === 0 ? 1 : -1;
        var bend = e.kind === "evolution" ? 26 : 14;
        var cpx = mx - (dy / dist) * bend * curveSign;
        var cpy = my + (dx / dist) * bend * curveSign;

        ctx.save();
        ctx.globalAlpha = alpha;
        if (e.kind === "evolution") {
          ctx.strokeStyle = "#ffd166";
          ctx.lineWidth = isFocusEdge ? 2.8 : 2.1;
        } else if (e.kind === "origin") {
          ctx.strokeStyle = "#42e0e8";
          ctx.lineWidth = isFocusEdge ? 2.0 : 1.25;
          ctx.setLineDash([5, 5]);
        } else if (e.kind === "semantic") {
          ctx.strokeStyle = "#9c88ff";
          ctx.lineWidth = isFocusEdge ? 2.2 : Math.max(0.9, (e.weight || 0.4) * 2.1);
        } else {
          ctx.strokeStyle = "#bfd3ff";
          ctx.lineWidth = isFocusEdge ? 1.5 : 0.85;
          ctx.setLineDash([2, 5]);
        }

        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.quadraticCurveTo(cpx, cpy, b.x, b.y);
        ctx.stroke();
        ctx.setLineDash([]);

        // Directional arrowhead for evolution edges
        if (e.kind === "evolution") {
          var tArrow = 0.84;
          var ax = (1 - tArrow) * (1 - tArrow) * a.x + 2 * (1 - tArrow) * tArrow * cpx + tArrow * tArrow * b.x;
          var ay = (1 - tArrow) * (1 - tArrow) * a.y + 2 * (1 - tArrow) * tArrow * cpy + tArrow * tArrow * b.y;
          var tx = 2 * (1 - tArrow) * (cpx - a.x) + 2 * tArrow * (b.x - cpx);
          var ty = 2 * (1 - tArrow) * (cpy - a.y) + 2 * tArrow * (b.y - cpy);
          var ang = Math.atan2(ty, tx);
          ctx.fillStyle = "#ffd166";
          ctx.beginPath();
          ctx.moveTo(ax, ay);
          ctx.lineTo(ax - 9 * Math.cos(ang - 0.42), ay - 9 * Math.sin(ang - 0.42));
          ctx.lineTo(ax - 9 * Math.cos(ang + 0.42), ay - 9 * Math.sin(ang + 0.42));
          ctx.closePath();
          ctx.fill();
        }

        // Subtle traveling light pulse on origin / evolution / highlighted edges
        if ((e.kind === "evolution" || e.kind === "origin" || isFocusEdge) && alpha > 0.25) {
          var tPulse = ((state.tick * 0.008 + eIdx * 0.19) % 1);
          var px = (1 - tPulse) * (1 - tPulse) * a.x + 2 * (1 - tPulse) * tPulse * cpx + tPulse * tPulse * b.x;
          var py = (1 - tPulse) * (1 - tPulse) * a.y + 2 * (1 - tPulse) * tPulse * cpy + tPulse * tPulse * b.y;
          ctx.fillStyle = e.kind === "evolution" ? "#fff1b8" : e.kind === "origin" ? "#b6fcff" : "#e1dbff";
          ctx.beginPath();
          ctx.arc(px, py, isFocusEdge ? 2.6 : 1.9, 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.restore();
      });

      // 5. Star nodes (Mission Origin diamonds + Thermodynamic Memory stars)
      state.nodes.forEach(function (n) {
        var matches = nodeMatchesFilter(n);
        var isSelected = n.id === state.selectedId;
        var isHover = n.id === state.hoverId;
        var inConstellation = !connected || Boolean(connected[n.id]);
        var alpha = matches ? (inConstellation ? 1.0 : 0.22) : 0.1;
        var r = n.radius || 10;
        var pulse = 1 + 0.06 * Math.sin(state.tick * 0.045 + hash01(n.id) * 6.28);

        ctx.save();
        ctx.globalAlpha = alpha;

        if (n.kind === "mission") {
          // Mission Origin Diamond Star
          var mGlow = ctx.createRadialGradient(n.x, n.y, 2, n.x, n.y, r * 3.1 * pulse);
          mGlow.addColorStop(0, "rgba(76, 224, 226, 0.55)");
          mGlow.addColorStop(0.5, "rgba(156, 136, 255, 0.22)");
          mGlow.addColorStop(1, "rgba(0, 0, 0, 0)");
          ctx.fillStyle = mGlow;
          ctx.beginPath();
          ctx.arc(n.x, n.y, r * 3.1 * pulse, 0, Math.PI * 2);
          ctx.fill();

          // Orbit ring
          ctx.strokeStyle = isSelected || isHover ? "#ffffff" : "rgba(138, 244, 248, 0.55)";
          ctx.lineWidth = isSelected ? 2 : 1.1;
          ctx.beginPath();
          ctx.arc(n.x, n.y, r * 1.45, 0, Math.PI * 2);
          ctx.stroke();

          drawStarDiamond(n.x, n.y, r * (isSelected || isHover ? 1.12 : 1));
          ctx.fillStyle = "#e8ffff";
          ctx.fill();
          ctx.strokeStyle = "#42e0e8";
          ctx.lineWidth = 1.6;
          ctx.stroke();
        } else {
          // Thermodynamic Memory Star
          var coreColor =
            n.tainted
              ? "#ff6b6b"
              : n.superseded_by
                ? "#7f94bd"
                : n.temperature_band === "hot"
                  ? "#ff9f43"
                  : n.temperature_band === "warm"
                    ? n.clusterColor || "#6c8cff"
                    : "#5da6ff";

          var glowR = r * (n.temperature_band === "hot" ? 3.2 : 2.5) * pulse;
          var sGlow = ctx.createRadialGradient(n.x, n.y, 1, n.x, n.y, glowR);
          sGlow.addColorStop(0, n.superseded_by ? "rgba(130, 155, 200, 0.25)" : coreColor);
          sGlow.addColorStop(0.45, n.temperature_band === "hot" ? "rgba(255, 159, 67, 0.26)" : "rgba(108, 140, 255, 0.16)");
          sGlow.addColorStop(1, "rgba(0, 0, 0, 0)");
          ctx.fillStyle = sGlow;
          ctx.beginPath();
          ctx.arc(n.x, n.y, glowR, 0, Math.PI * 2);
          ctx.fill();

          // Pinned golden ring or pending dashed ring
          if (n.pinned && !n.superseded_by) {
            ctx.strokeStyle = "#ffd166";
            ctx.lineWidth = 1.6;
            ctx.beginPath();
            ctx.arc(n.x, n.y, r + 4.5, 0, Math.PI * 2);
            ctx.stroke();
          } else if (!n.verified && !n.superseded_by) {
            ctx.strokeStyle = "#feca57";
            ctx.lineWidth = 1.5;
            ctx.setLineDash([3, 3]);
            ctx.beginPath();
            ctx.arc(n.x, n.y, r + 4.5, 0, Math.PI * 2);
            ctx.stroke();
            ctx.setLineDash([]);
          }

          // Core sphere
          ctx.beginPath();
          ctx.arc(n.x, n.y, r * (isSelected || isHover ? 1.15 : 1), 0, Math.PI * 2);
          if (n.superseded_by) {
            ctx.fillStyle = "rgba(120, 146, 192, 0.32)";
            ctx.fill();
            ctx.strokeStyle = "#9bb3de";
            ctx.lineWidth = 1.4;
            ctx.setLineDash([3, 3]);
            ctx.stroke();
            ctx.setLineDash([]);
          } else {
            var starGrad = ctx.createRadialGradient(n.x - r * 0.28, n.y - r * 0.28, 1, n.x, n.y, r);
            starGrad.addColorStop(0, "#ffffff");
            starGrad.addColorStop(0.42, coreColor);
            starGrad.addColorStop(1, "#18244a");
            ctx.fillStyle = starGrad;
            ctx.fill();
          }

          if (isSelected || isHover) {
            ctx.strokeStyle = "#ffffff";
            ctx.lineWidth = 2.2;
            ctx.beginPath();
            ctx.arc(n.x, n.y, r + 7, 0, Math.PI * 2);
            ctx.stroke();
          }
        }

        // Crisp node label (always visible when zoomed in, selected, hovered, pinned, or mission origin)
        if (state.cam.zoom >= 0.72 || isSelected || isHover || n.kind === "mission" || n.pinned) {
          ctx.font =
            n.kind === "mission"
              ? "600 11.5px -apple-system, BlinkMacSystemFont, 'PingFang SC', sans-serif"
              : "500 10.5px -apple-system, BlinkMacSystemFont, 'PingFang SC', sans-serif";
          ctx.textAlign = "center";
          ctx.fillStyle = isSelected || isHover ? "#ffffff" : n.kind === "mission" ? "#baf8fc" : "#d8e4ff";
          ctx.fillText(n.label, n.x, n.y + r + 15);
        }

        ctx.restore();
      });

      ctx.restore();
      requestAnimationFrame(drawFrame);
    }

    // Mouse & Wheel Interaction
    canvas.addEventListener("pointerdown", function (ev) {
      var hit = hitTest(ev.clientX, ev.clientY);
      state.pointerMoved = false;
      if (hit) {
        state.dragNode = hit;
        canvas.classList.add("dragging");
      } else {
        state.panning = true;
        state.panStart = {
          x: ev.clientX,
          y: ev.clientY,
          camX: state.cam.targetX,
          camY: state.cam.targetY,
        };
        canvas.classList.add("dragging");
      }
    });

    window.addEventListener("pointermove", function (ev) {
      if (state.dragNode) {
        state.pointerMoved = true;
        var w = screenToWorld(ev.clientX, ev.clientY);
        state.dragNode.x = w.x;
        state.dragNode.y = w.y;
        state.physicsWarmth = 20;
        elTooltip.hidden = true;
        return;
      }
      if (state.panning) {
        var dx = ev.clientX - state.panStart.x;
        var dy = ev.clientY - state.panStart.y;
        if (Math.hypot(dx, dy) > 3) state.pointerMoved = true;
        state.cam.targetX = state.panStart.camX - dx / state.cam.zoom;
        state.cam.targetY = state.panStart.camY - dy / state.cam.zoom;
        elTooltip.hidden = true;
        return;
      }
      var hit = hitTest(ev.clientX, ev.clientY);
      state.hoverId = hit ? hit.id : "";
      canvas.classList.toggle("pointer", Boolean(hit));
      if (hit) {
        elTooltip.hidden = false;
        elTooltip.style.left = Math.min(window.innerWidth - 300, ev.clientX + 16) + "px";
        elTooltip.style.top = Math.min(window.innerHeight - 120, ev.clientY + 14) + "px";
        if (hit.kind === "mission") {
          elTooltip.innerHTML =
            "<strong>◆ " +
            esc(hit.title || hit.label) +
            "</strong><div>任务源星 · 长出 " +
            esc(hit.spawned_count || 0) +
            " 条记忆（点击展开）</div>";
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
            esc(String(hit.content || "").slice(0, 86)) +
            (String(hit.content || "").length > 86 ? "…" : "") +
            "</div>";
        }
      } else {
        elTooltip.hidden = true;
      }
    });

    window.addEventListener("pointerup", function () {
      if (state.dragNode) {
        if (!state.pointerMoved) {
          openInspector(state.dragNode.id);
        }
        state.dragNode = null;
        canvas.classList.remove("dragging");
        return;
      }
      if (state.panning) {
        if (!state.pointerMoved) {
          state.selectedId = "";
          elInspector.hidden = true;
        }
        state.panning = false;
        canvas.classList.remove("dragging");
      }
    });

    canvas.addEventListener(
      "wheel",
      function (ev) {
        ev.preventDefault();
        var factor = ev.deltaY < 0 ? 1.12 : 0.89;
        state.cam.targetZoom = Math.max(0.32, Math.min(2.6, state.cam.targetZoom * factor));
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
        var members = state.nodes.filter(function (n) {
          return n.cluster_id === state.activeClusterId;
        });
        fitView(members);
      } else {
        fitView(state.nodes);
      }
    });

    document.querySelectorAll("[data-edge-toggle]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var k = btn.dataset.edgeToggle;
        state.edgeKinds[k] = !state.edgeKinds[k];
        btn.classList.toggle("active", state.edgeKinds[k]);
      });
    });

    document.querySelectorAll("[data-temp-filter]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.tempFilter = btn.dataset.tempFilter || "";
        document.querySelectorAll("[data-temp-filter]").forEach(function (b) {
          b.classList.toggle("active", b === btn);
        });
      });
    });

    elSearch.addEventListener("input", function (ev) {
      state.searchQuery = ev.target.value || "";
      var q = state.searchQuery.trim();
      if (q) {
        var matched = state.nodes.filter(nodeMatchesFilter);
        if (matched.length === 1) {
          state.cam.targetX = matched[0].x;
          state.cam.targetY = matched[0].y;
        }
      }
    });

    document.getElementById("nebula-reset-view").addEventListener("click", function () {
      state.activeClusterId = "";
      state.tempFilter = "";
      state.searchQuery = "";
      elSearch.value = "";
      renderCloudDock();
      document.querySelectorAll("[data-temp-filter]").forEach(function (b) {
        b.classList.toggle("active", (b.dataset.tempFilter || "") === "");
      });
      fitView(state.nodes);
    });

    document.getElementById("nebula-refresh").addEventListener("click", function () {
      loadNebula(true).then(function () {
        showToast("已同步最新本地记忆星云");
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
      state.selectedId = "";
      elInspector.hidden = true;
    });

    // Inspector interactions: fly to related star or run live memory actions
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
        }).then(function () {
          showToast("✓ 已确认并固定为核心底色");
          loadNebula(true);
        });
        return;
      }
      var reinBtn = ev.target.closest("[data-neb-reinforce]");
      if (reinBtn) {
        api("/api/dots/memories/" + encodeURIComponent(reinBtn.dataset.nebReinforce) + "/reinforce", {
          method: "POST",
          body: JSON.stringify({ actor: "owner" }),
        }).then(function () {
          showToast("🔥 记忆已升温强化");
          loadNebula(true);
        });
        return;
      }
      var pinBtn = ev.target.closest("[data-neb-pin]");
      if (pinBtn) {
        api("/api/dots/memories/" + encodeURIComponent(pinBtn.dataset.nebPin) + "/confirm", {
          method: "POST",
          body: JSON.stringify({ confirmed_by: "owner", pin: true }),
        }).then(function () {
          showToast("📌 已钉选为核心底色");
          loadNebula(true);
        });
        return;
      }
      var delBtn = ev.target.closest("[data-neb-delete]");
      if (delBtn) {
        api("/api/dots/memories/" + encodeURIComponent(delBtn.dataset.nebDelete), {
          method: "DELETE",
        }).then(function () {
          showToast("🗑️ 已遗忘该条记忆");
          state.selectedId = "";
          elInspector.hidden = true;
          loadNebula(false);
        });
      }
    });

    // Boot
    loadNebula(false);
    requestAnimationFrame(drawFrame);
  });
})(typeof window !== "undefined" ? window : globalThis);
