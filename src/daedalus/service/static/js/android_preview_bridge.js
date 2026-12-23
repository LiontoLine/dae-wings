/**
 * Externalized Android preview native bridge for loopback preview framing.
 * Loaded only when `android_preview=1` is served to a local loopback client.
 */
(function (root) {
  "use strict";

  var scriptEl = typeof document !== "undefined" ? document.currentScript : null;
  var settingsChannel =
    (scriptEl && scriptEl.dataset && scriptEl.dataset.previewChannel) ||
    "daewings_preview_open_settings";
  var themeChannel =
    (scriptEl && scriptEl.dataset && scriptEl.dataset.previewThemeChannel) ||
    "daewings_preview_theme";

  root.DaeWingsNative = {
    isAndroidApp: function () {
      return true;
    },
    getMode: function () {
      return "standalone";
    },
    openSettings: function () {
      try {
        root.parent.postMessage({ type: settingsChannel }, root.location.origin);
      } catch (_err) {
        /* ignore cross-frame postMessage errors */
      }
    },
    setTheme: function (theme) {
      try {
        root.parent.postMessage(
          { type: themeChannel, theme: String(theme || "light") },
          root.location.origin
        );
      } catch (_err) {
        /* ignore cross-frame postMessage errors */
      }
    },
  };
})(typeof window !== "undefined" ? window : globalThis);
