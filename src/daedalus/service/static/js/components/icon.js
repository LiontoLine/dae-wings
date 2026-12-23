/**
 * Local SVG Sprite icon helper component (P1-REQ-15).
 */
import { svgIcon } from "../dom.js";

export const ICON_IDS = Object.freeze([
  "chat",
  "brief",
  "followups",
  "about",
  "nebula",
  "evidence",
  "sandbox",
  "shield",
  "verified",
  "warning",
  "document",
  "export",
  "redteam",
  "settings",
  "search",
  "folder",
  "theme-moon",
  "theme-sun",
  "plus",
  "persona",
  "undo",
  "close",
  "more",
  "attach",
  "bolt",
  "scale",
  "brain",
]);

export function Icon(id, opts = {}, doc = null) {
  return svgIcon(id, opts, doc);
}
