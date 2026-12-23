/**
 * Safe DOM construction primitives for Dae-Wings (P1-REQ-01 / P1-REQ-02).
 * Pure DOM layer: zero network calls, zero unsafe raw HTML string interpolation.
 */

const SVG_NS = "http://www.w3.org/2000/svg";
const BLOCKED_TAGS = new Set(["script", "iframe", "object", "embed", "base", "meta", "applet", "link"]);
const URL_ATTRS = new Set(["href", "src", "action", "formaction", "xlink:href", "poster"]);
const BOOLEAN_ATTRS = new Set(["hidden", "disabled", "checked", "selected", "open", "readonly", "required", "multiple"]);
const ALLOWED_PROTOCOLS = new Set(["http:", "https:", "obsidian:", "mailto:"]);

/**
 * Validate and normalize URLs for href/src attributes.
 * Permits only http:, https:, obsidian:, mailto:, fragment `#...`, or single-slash relative `/...`.
 * Rejects `javascript:`, `vbscript:`, `data:text/html`, protocol-relative `//...`, and control chars.
 */
export function sanitizeHref(raw) {
  if (raw == null) return "";
  const cleaned = String(raw).trim();
  if (!cleaned || /[\u0000-\u001f\u007f\\]/.test(cleaned)) return "";
  if (cleaned.startsWith("#")) return cleaned;
  if (cleaned.startsWith("/")) return cleaned.startsWith("//") ? "" : cleaned;
  const scheme = cleaned.slice(0, cleaned.indexOf(":") + 1).toLowerCase();
  return ALLOWED_PROTOCOLS.has(scheme) ? cleaned : "";
}

/**
 * Determine whether an attribute name and value are safe to bind onto a DOM element.
 */
export function isSafeAttr(name, value) {
  const attr = String(name || "").trim();
  if (!attr) return false;
  const lower = attr.toLowerCase();
  if (lower.startsWith("on")) return false;
  if (
    ["srcdoc", "srcset", "imagesrcset", "ping", "innerhtml", "outerhtml", "dangerouslysetinnerhtml"].includes(lower)
  ) {
    return false;
  }
  if (lower === "style" && typeof value === "string") {
    if (/(?:javascript:|vbscript:|expression\s*\(|data\s*:\s*text\/html)/i.test(value)) {
      return false;
    }
  }
  if (URL_ATTRS.has(lower)) {
    return sanitizeHref(value) !== "";
  }
  return true;
}

function resolveDoc(doc) {
  if (doc) return doc;
  if (typeof document !== "undefined") return document;
  throw new Error("No DOM document available");
}

/**
 * Create a safe Text node.
 */
export function text(value, doc) {
  const d = resolveDoc(doc);
  return d.createTextNode(value == null ? "" : String(value));
}

/**
 * Safely clear all children of a node using child-node APIs.
 */
export function clear(node) {
  if (!node) return node;
  if (typeof node.replaceChildren === "function") {
    node.replaceChildren();
    return node;
  }
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
  if (Array.isArray(node.children)) {
    node.children.length = 0;
  }
  if ("textContent" in node) {
    node.textContent = "";
  }
  return node;
}

function appendNormalizedChild(parent, child, doc) {
  if (child == null || child === false || child === true) return;
  if (Array.isArray(child)) {
    for (const item of child) {
      appendNormalizedChild(parent, item, doc);
    }
    return;
  }
  if (typeof child === "string" || typeof child === "number") {
    parent.appendChild(text(String(child), doc));
    return;
  }
  if (typeof child === "object" && ("nodeType" in child || typeof child.appendChild === "function")) {
    parent.appendChild(child);
    return;
  }
  parent.appendChild(text(String(child), doc));
}

/**
 * Replace all children of a node with normalized safe child nodes/strings.
 */
export function replaceChildren(node, children, doc) {
  if (!node) return node;
  clear(node);
  const d = resolveDoc(doc || node.ownerDocument);
  appendNormalizedChild(node, children, d);
  return node;
}

/**
 * Construct an HTML element safely.
 * Blocks dangerous tags (`script`, `iframe`, `object`, `embed`, etc.), drops `on*` event attributes,
 * and enforces URL protocol allowlisting on `href`/`src`/`action`/`formaction`.
 * Attach event handlers explicitly via `attrs.listeners = { click: fn }`.
 */
export function el(tag, attrs = null, children = null, doc = null) {
  const tagName = String(tag || "").trim().toLowerCase();
  if (!tagName || BLOCKED_TAGS.has(tagName) || !/^[a-z][a-z0-9-]*$/.test(tagName)) {
    throw new Error(`Unsafe or invalid element tag: ${tag}`);
  }
  const d = resolveDoc(doc);
  const node = d.createElement(tagName);

  if (attrs && typeof attrs === "object") {
    for (const [rawKey, val] of Object.entries(attrs)) {
      if (val == null || val === false) continue;
      if (rawKey === "listeners" && typeof val === "object") {
        for (const [evName, handler] of Object.entries(val)) {
          if (typeof handler === "function" && typeof node.addEventListener === "function") {
            node.addEventListener(String(evName), handler);
          }
        }
        continue;
      }
      if (rawKey === "dataset" && typeof val === "object") {
        for (const [dKey, dVal] of Object.entries(val)) {
          if (dVal == null) continue;
          const attrName = "data-" + String(dKey).replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
          if (typeof node.setAttribute === "function") {
            node.setAttribute(attrName, String(dVal));
          }
          if (node.dataset) {
            node.dataset[dKey] = String(dVal);
          }
        }
        continue;
      }
      if (rawKey === "style" && typeof val === "object") {
        if (node.style) {
          for (const [prop, styleVal] of Object.entries(val)) {
            if (styleVal != null) node.style[prop] = String(styleVal);
          }
        }
        continue;
      }
      if (rawKey === "class" || rawKey === "className") {
        const cls = Array.isArray(val) ? val.filter(Boolean).join(" ") : String(val);
        if (cls) {
          if (typeof node.setAttribute === "function") node.setAttribute("class", cls);
          node.className = cls;
        }
        continue;
      }
      if (rawKey === "text") {
        node.textContent = String(val);
        continue;
      }
      const lower = rawKey.toLowerCase();
      if (!isSafeAttr(rawKey, val)) continue;
      if (URL_ATTRS.has(lower)) {
        const safeUrl = sanitizeHref(val);
        if (safeUrl && typeof node.setAttribute === "function") {
          node.setAttribute(lower, safeUrl);
        }
        continue;
      }
      if (BOOLEAN_ATTRS.has(lower)) {
        if (val === true || val === "") {
          if (typeof node.setAttribute === "function") node.setAttribute(lower, "");
          node[lower] = true;
        }
        continue;
      }
      if (lower === "value" && "value" in node) {
        node.value = String(val);
      }
      if (typeof node.setAttribute === "function") {
        node.setAttribute(rawKey, String(val));
      }
    }
  }

  if (children != null) {
    appendNormalizedChild(node, children, d);
  }
  return node;
}

/**
 * Construct a local SVG sprite `<svg><use href="/static/icons.svg#id"></use></svg>` element.
 */
export function svgIcon(id, opts = {}, doc = null) {
  const safeId = String(id || "").replace(/[^a-zA-Z0-9_-]/g, "");
  const d = resolveDoc(doc);
  const size = Number(opts.size || 16);
  const spriteUrl = `/static/icons.svg#ico-${safeId.replace(/^ico-/, "")}`;

  const createSvg = (tag) =>
    typeof d.createElementNS === "function" ? d.createElementNS(SVG_NS, tag) : d.createElement(tag);

  const svg = createSvg("svg");
  const cls = ["wings-ico", opts.className || ""].filter(Boolean).join(" ");
  svg.setAttribute("class", cls);
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", String(opts.strokeWidth || 1.9));
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  if (opts.label) {
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", String(opts.label));
  } else {
    svg.setAttribute("aria-hidden", "true");
  }
  const use = createSvg("use");
  use.setAttribute("href", spriteUrl);
  svg.appendChild(use);
  return svg;
}

// Only a locally minted URL may bypass the generic URL allowlist, and only for
// the lifetime of this download. Never accept a URL supplied by the caller.
export function downloadBlob(blob, filename, doc = null) {
  const d = resolveDoc(doc);
  const anchor = el("a", { download: filename }, null, d);
  const url = URL.createObjectURL(blob);
  try {
    anchor.href = url;
    d.body.appendChild(anchor);
    anchor.click();
  } finally {
    anchor.remove();
    // Navigation consumes the URL asynchronously, particularly on WebKit.
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

function cloneSanitizedTree(sourceNode, targetDoc) {
  if (!sourceNode) return null;
  if (sourceNode.nodeType === 3) {
    return targetDoc.createTextNode(sourceNode.nodeValue || "");
  }
  if (sourceNode.nodeType !== 1) return null;
  const tag = String(sourceNode.tagName || "").toLowerCase();
  if (BLOCKED_TAGS.has(tag)) return null;
  const clone = targetDoc.createElement(tag);
  const attrs = sourceNode.attributes ? Array.from(sourceNode.attributes) : [];
  for (const attr of attrs) {
    if (!isSafeAttr(attr.name, attr.value)) continue;
    const lower = attr.name.toLowerCase();
    const value = URL_ATTRS.has(lower) ? sanitizeHref(attr.value) : attr.value;
    if (URL_ATTRS.has(lower) && !value) continue;
    clone.setAttribute(attr.name, value);
  }
  const kids = sourceNode.childNodes ? Array.from(sourceNode.childNodes) : [];
  for (const child of kids) {
    const cleanChild = cloneSanitizedTree(child, targetDoc);
    if (cleanChild) clone.appendChild(cleanChild);
  }
  return clone;
}

/**
 * Parse sanitized HTML (such as `WingsMD.renderMarkdown` output) into a DocumentFragment
 * using DOMParser tree cloning rather than raw HTML sink assignment.
 */
export function parseSafeHtmlFragment(htmlString, doc = null) {
  const d = resolveDoc(doc);
  const frag = d.createDocumentFragment();
  if (!htmlString) return frag;
  if (typeof DOMParser === "function") {
    const parsed = new DOMParser().parseFromString(String(htmlString), "text/html");
    const body = parsed && parsed.body;
    if (body) {
      for (const child of Array.from(body.childNodes)) {
        const clean = cloneSanitizedTree(child, d);
        if (clean) frag.appendChild(clean);
      }
    }
    return frag;
  }
  frag.appendChild(text(String(htmlString), d));
  return frag;
}

/**
 * Render Markdown safely into a target element using `WingsMD` + sanitized DOMParser tree cloning.
 */
export function renderSafeMarkdown(container, markdownText, doc = null) {
  if (!container) return container;
  const mdLib =
    (typeof window !== "undefined" && (window.WingsMD || window.WingsMarkdown)) ||
    (typeof globalThis !== "undefined" && (globalThis.WingsMD || globalThis.WingsMarkdown));
  if (typeof DOMParser === "function" && mdLib && typeof mdLib.renderMarkdown === "function") {
    const html = mdLib.renderMarkdown(String(markdownText || ""));
    const frag = parseSafeHtmlFragment(html, doc || container.ownerDocument);
    return replaceChildren(container, frag, doc || container.ownerDocument);
  }
  return replaceChildren(container, el("pre", { className: "wings-step-pre" }, String(markdownText || ""), doc), doc);
}
