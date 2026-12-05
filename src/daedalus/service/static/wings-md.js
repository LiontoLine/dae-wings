/* Dae-Wings zero-dependency, XSS-safe Markdown renderer.
 *
 * Security invariants:
 * - Never injects raw HTML from untrusted model/file content (all text is escaped first).
 * - Links strictly accept http://, https://, mailto:, /relative, or #anchor URLs;
 *   javascript:, data:, vbscript:, and control-character URLs are rejected.
 * - Exported as UMD (`window.WingsMD` in browser, `module.exports` in Node tests).
 */
(function (root) {
  "use strict";

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function sanitizeUrl(raw) {
    var trimmed = String(raw == null ? "" : raw).trim();
    if (!trimmed) return "";
    // Reject ASCII control characters or embedded whitespace smuggling.
    if (/[\u0000-\u001F\u007F]/.test(trimmed)) return "";
    var lower = trimmed.toLowerCase();
    if (
      lower.startsWith("http://") ||
      lower.startsWith("https://") ||
      lower.startsWith("mailto:") ||
      (trimmed.startsWith("/") && !trimmed.startsWith("//")) ||
      trimmed.startsWith("#")
    ) {
      return trimmed;
    }
    return "";
  }

  function parseCitationSpec(rawSpec) {
    var spec = String(rawSpec == null ? "" : rawSpec).trim();
    var shortHash = "";
    var hashMatch = spec.match(/\s+@([A-Fa-f0-9]{6,64})\s*$/);
    if (hashMatch) {
      shortHash = hashMatch[1].toLowerCase();
      spec = spec.slice(0, hashMatch.index).trim();
    }
    var pathPart = spec;
    var headingPart = "";
    var hashIdx = spec.indexOf("#");
    if (hashIdx !== -1) {
      pathPart = spec.slice(0, hashIdx).trim();
      headingPart = spec.slice(hashIdx + 1).trim();
    }
    return { path: pathPart, heading: headingPart, hash: shortHash };
  }

  function renderInline(rawText) {
    var text = String(rawText == null ? "" : rawText).replace(/\u0000/g, "");
    var tokens = [];

    function stash(html) {
      var idx = tokens.length;
      tokens.push(html);
      return "\u0000T" + idx + "\u0000";
    }

    // 1. Protect inline code spans first so formatting syntax inside code stays literal.
    var work = text.replace(/`([^`\n]+)`/g, function (_m, code) {
      return stash('<code class="wmd-code">' + esc(code) + "</code>");
    });

    // 2. Links [label](url) with strict protocol allowlist.
    work = work.replace(/\[([^\]\n]+)\]\(([^)\n]+)\)/g, function (_m, label, url) {
      var safeHref = sanitizeUrl(url);
      if (!safeHref) {
        return stash(esc(label));
      }
      var isExternal = /^https?:\/\//i.test(safeHref);
      var attrs = isExternal ? ' target="_blank" rel="noopener noreferrer"' : "";
      return stash(
        '<a class="wmd-link" href="' + esc(safeHref) + '"' + attrs + ">" + esc(label) + "</a>"
      );
    });

    // 2b. Provenance citations [来源: path#heading @hash] / [Source: ...] rendered as XSS-safe buttons.
    work = work.replace(/\[(?:来源|Source)\s*[:：]\s*([^\]\n]{1,180})\]/g, function (_m, rawSpec) {
      var parsed = parseCitationSpec(rawSpec);
      if (!parsed.path || /[<>]/.test(parsed.path)) {
        return stash(esc(_m));
      }
      var baseName = parsed.path.split("/").pop() || parsed.path;
      var label = parsed.heading ? baseName + "#" + parsed.heading : baseName;
      var title = "点击核对原文出处：" + parsed.path + (parsed.heading ? "#" + parsed.heading : "");
      return stash(
        '<button type="button" class="wmd-cite" data-cite-path="' +
          esc(parsed.path) +
          '" data-cite-heading="' +
          esc(parsed.heading) +
          '" data-cite-hash="' +
          esc(parsed.hash) +
          '" title="' +
          esc(title) +
          '">📎 ' +
          esc(label) +
          "</button>"
      );
    });

    // 3. Escape all remaining raw text BEFORE applying emphasis tags (XSS barrier).
    work = esc(work);

    // 4. Strong, strikethrough, and emphasis.
    work = work.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
    work = work.replace(/__([^_\n]+)__/g, "<strong>$1</strong>");
    work = work.replace(/~~([^~\n]+)~~/g, "<del>$1</del>");
    work = work.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, "$1<em>$2</em>");

    // 5. Restore stashed safe inline HTML tokens.
    return work.replace(/\u0000T(\d+)\u0000/g, function (_m, i) {
      return tokens[Number(i)] || "";
    });
  }

  function isTableSeparator(line) {
    var s = line.trim();
    if (!s || s.indexOf("|") === -1) return false;
    var cells = s.replace(/^\|/, "").replace(/\|$/, "").split("|");
    return (
      cells.length >= 2 &&
      cells.every(function (c) {
        return /^:?-{3,}:?$/.test(c.trim());
      })
    );
  }

  function splitTableRow(line) {
    return line
      .trim()
      .replace(/^\|/, "")
      .replace(/\|$/, "")
      .split("|")
      .map(function (c) {
        return c.trim();
      });
  }

  function renderMarkdown(source) {
    var src = String(source == null ? "" : source).replace(/\r\n?/g, "\n");
    if (!src.trim()) return "";
    var lines = src.split("\n");
    var out = [];
    var i = 0;

    while (i < lines.length) {
      var line = lines[i];
      var trimmed = line.trim();

      // Blank line
      if (!trimmed) {
        i += 1;
        continue;
      }

      // Fenced code block ```lang
      var fenceMatch = trimmed.match(/^```([A-Za-z0-9_+#.-]*)\s*$/);
      if (fenceMatch) {
        var lang = fenceMatch[1] || "text";
        var codeLines = [];
        i += 1;
        while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) {
          codeLines.push(lines[i]);
          i += 1;
        }
        if (i < lines.length) i += 1; // consume closing fence
        var rawCode = codeLines.join("\n");
        out.push(
          '<div class="wmd-pre-wrap">' +
            '<div class="wmd-pre-head">' +
            '<span class="wmd-lang">' +
            esc(lang) +
            "</span>" +
            '<button type="button" class="wmd-copy-btn" data-md-copy="' +
            esc(rawCode) +
            '">复制代码</button>' +
            "</div>" +
            '<pre class="wmd-pre"><code>' +
            esc(rawCode) +
            "</code></pre></div>"
        );
        continue;
      }

      // Horizontal rule
      if (/^([-*_])\1{2,}$/.test(trimmed)) {
        out.push('<hr class="wmd-hr" />');
        i += 1;
        continue;
      }

      // Headings (#..####)
      var hMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
      if (hMatch) {
        var lvl = hMatch[1].length;
        out.push(
          "<h" +
            lvl +
            ' class="wmd-h wmd-h' +
            lvl +
            '">' +
            renderInline(hMatch[2]) +
            "</h" +
            lvl +
            ">"
        );
        i += 1;
        continue;
      }

      // Blockquote (> ...)
      if (/^>\s?/.test(trimmed)) {
        var qLines = [];
        while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
          qLines.push(lines[i].replace(/^\s*>\s?/, ""));
          i += 1;
        }
        out.push(
          '<blockquote class="wmd-quote">' +
            qLines.map(renderInline).join("<br />") +
            "</blockquote>"
        );
        continue;
      }

      // GFM Table
      if (
        trimmed.indexOf("|") !== -1 &&
        i + 1 < lines.length &&
        isTableSeparator(lines[i + 1])
      ) {
        var headers = splitTableRow(line);
        i += 2;
        var bodyRows = [];
        while (i < lines.length && lines[i].trim() && lines[i].indexOf("|") !== -1) {
          bodyRows.push(splitTableRow(lines[i]));
          i += 1;
        }
        var thead =
          "<thead><tr>" +
          headers
            .map(function (h) {
              return "<th>" + renderInline(h) + "</th>";
            })
            .join("") +
          "</tr></thead>";
        var tbody =
          "<tbody>" +
          bodyRows
            .map(function (row) {
              return (
                "<tr>" +
                headers
                  .map(function (_h, idx) {
                    return "<td>" + renderInline(row[idx] || "") + "</td>";
                  })
                  .join("") +
                "</tr>"
              );
            })
            .join("") +
          "</tbody>";
        out.push('<div class="wmd-table-wrap"><table class="wmd-table">' + thead + tbody + "</table></div>");
        continue;
      }

      // Unordered list (including task checkboxes `- [ ]` / `- [x]`)
      if (/^\s*[-*+]\s+/.test(line)) {
        var ulItems = [];
        while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
          var itemRaw = lines[i].replace(/^\s*[-*+]\s+/, "");
          var taskMatch = itemRaw.match(/^\[([ xX])\]\s*(.*)$/);
          if (taskMatch) {
            var checked = taskMatch[1].toLowerCase() === "x";
            ulItems.push(
              '<li class="wmd-task-item' +
                (checked ? " done" : "") +
                '"><span class="wmd-check" aria-hidden="true">' +
                (checked ? "✓" : "") +
                "</span><span>" +
                renderInline(taskMatch[2]) +
                "</span></li>"
            );
          } else {
            ulItems.push("<li>" + renderInline(itemRaw) + "</li>");
          }
          i += 1;
        }
        out.push('<ul class="wmd-list">' + ulItems.join("") + "</ul>");
        continue;
      }

      // Ordered list (`1. ...`)
      if (/^\s*\d+\.\s+/.test(line)) {
        var olItems = [];
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          var olRaw = lines[i].replace(/^\s*\d+\.\s+/, "");
          olItems.push("<li>" + renderInline(olRaw) + "</li>");
          i += 1;
        }
        out.push('<ol class="wmd-list wmd-ol">' + olItems.join("") + "</ol>");
        continue;
      }

      // Paragraph: consume contiguous plain lines until blank or next block opener.
      var pLines = [trimmed];
      i += 1;
      while (i < lines.length) {
        var next = lines[i];
        var nextTrim = next.trim();
        if (
          !nextTrim ||
          /^```/.test(nextTrim) ||
          /^#{1,4}\s+/.test(nextTrim) ||
          /^>\s?/.test(nextTrim) ||
          /^([-*_])\1{2,}$/.test(nextTrim) ||
          /^\s*[-*+]\s+/.test(next) ||
          /^\s*\d+\.\s+/.test(next) ||
          (nextTrim.indexOf("|") !== -1 &&
            i + 1 < lines.length &&
            isTableSeparator(lines[i + 1]))
        ) {
          break;
        }
        pLines.push(nextTrim);
        i += 1;
      }
      out.push('<p class="wmd-p">' + pLines.map(renderInline).join("<br />") + "</p>");
    }

    return '<div class="wmd-root">' + out.join("") + "</div>";
  }

  var api = {
    esc: esc,
    sanitizeUrl: sanitizeUrl,
    parseCitationSpec: parseCitationSpec,
    renderInline: renderInline,
    renderMarkdown: renderMarkdown,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.WingsMD = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
