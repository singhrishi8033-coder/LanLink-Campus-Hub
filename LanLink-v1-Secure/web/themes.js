/* LanLink themes: built-in palettes + user-uploaded JSON themes.
 * Themes are only colour values for a fixed list of CSS variables. Uploaded files are validated against strict
 * patterns (no url(), no scripts, no unknown keys) and stored in this browser only (localStorage). */
(function () {
  "use strict";
  var KEYS = { bg: "--bg", surface: "--surface", surfaceSolid: "--surface-solid", surface2: "--surface-2", border: "--border",
    text: "--text", muted: "--muted", grad: "--grad", gradSoft: "--grad-soft", cyan: "--cyan", accent: "--accent",
    inputBg: "--input-bg", badgeText: "--badge-text", miniBg: "--mini-bg", miniText: "--mini-text" };
  var COLOR = /^(#[0-9a-fA-F]{3,8}|rgba?\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}\s*(,\s*(0|1|0?\.\d+)\s*)?\))$/;
  var GRAD = /^linear-gradient\(\s*\d{1,3}deg\s*(,\s*(#[0-9a-fA-F]{3,8}|rgba?\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}\s*(,\s*(0|1|0?\.\d+)\s*)?\))(\s+\d{1,3}%)?\s*){2,5}\)$/;
  var MAX_CUSTOM = 6, MAX_FILE = 8192;

  function g(a, b, c) { return "linear-gradient(135deg, " + a + " 0%, " + b + " 52%, " + c + " 100%)"; }
  function soft(a, b) { return "linear-gradient(135deg, " + a + ", " + b + ")"; }

  var BUILTIN = [
    { id: "midnight", name: "Midnight", vars: {} },
    { id: "light", name: "Daylight", vars: {
      bg: "#f1f5f9", surface: "rgba(255,255,255,0.92)", surfaceSolid: "#ffffff", surface2: "#e2e8f0", border: "rgba(15,23,42,0.12)",
      text: "#0f172a", muted: "#475569", inputBg: "#ffffff", badgeText: "#4c1d95", miniBg: "#e0e7ff", miniText: "#3730a3" } },
    { id: "ocean", name: "Ocean", vars: {
      bg: "#06121f", surface: "rgba(10,31,51,0.9)", surfaceSolid: "#0a1f33", surface2: "#12324f", border: "rgba(125,211,252,0.18)",
      text: "#eaf6ff", muted: "#8db4d0", grad: g("#0ea5e9", "#06b6d4", "#2dd4bf"), gradSoft: soft("rgba(14,165,233,0.25)", "rgba(45,212,191,0.18)"),
      cyan: "#5eead4", accent: "#22d3ee", inputBg: "#071827", badgeText: "#cffafe", miniBg: "rgba(14,165,233,0.22)", miniText: "#bae6fd" } },
    { id: "forest", name: "Forest", vars: {
      bg: "#07130c", surface: "rgba(13,32,21,0.9)", surfaceSolid: "#0d2015", surface2: "#173625", border: "rgba(134,239,172,0.17)",
      text: "#ecfdf3", muted: "#8fb9a0", grad: g("#16a34a", "#65a30d", "#ca8a04"), gradSoft: soft("rgba(22,163,74,0.25)", "rgba(202,138,4,0.18)"),
      cyan: "#86efac", accent: "#4ade80", inputBg: "#08170e", badgeText: "#dcfce7", miniBg: "rgba(22,163,74,0.24)", miniText: "#bbf7d0" } },
    { id: "sunset", name: "Sunset", vars: {
      bg: "#1a0b12", surface: "rgba(43,18,28,0.9)", surfaceSolid: "#2b121c", surface2: "#40202c", border: "rgba(253,186,116,0.2)",
      text: "#fff4ec", muted: "#c9a08c", grad: g("#f97316", "#ef4444", "#d946ef"), gradSoft: soft("rgba(249,115,22,0.26)", "rgba(217,70,239,0.18)"),
      cyan: "#fdba74", accent: "#fb923c", inputBg: "#21101a", badgeText: "#ffedd5", miniBg: "rgba(249,115,22,0.24)", miniText: "#fed7aa" } },
    { id: "rose", name: "Rose Quartz", vars: {
      bg: "#fdf2f6", surface: "rgba(255,255,255,0.93)", surfaceSolid: "#ffffff", surface2: "#fce7f0", border: "rgba(131,24,67,0.14)",
      text: "#3b0a22", muted: "#8a4a66", grad: g("#ec4899", "#f43f5e", "#fb923c"), gradSoft: soft("rgba(236,72,153,0.2)", "rgba(251,146,60,0.16)"),
      cyan: "#be185d", accent: "#ec4899", inputBg: "#ffffff", badgeText: "#831843", miniBg: "#fce7f3", miniText: "#9d174d" } },
    { id: "hacker", name: "Terminal", vars: {
      bg: "#020a04", surface: "rgba(4,18,8,0.92)", surfaceSolid: "#04120a", surface2: "#0a2314", border: "rgba(74,222,128,0.28)",
      text: "#c8ffd6", muted: "#5fae78", grad: g("#15803d", "#16a34a", "#4ade80"), gradSoft: soft("rgba(21,128,61,0.3)", "rgba(74,222,128,0.14)"),
      cyan: "#4ade80", accent: "#22c55e", inputBg: "#010602", badgeText: "#bbf7d0", miniBg: "rgba(34,197,94,0.2)", miniText: "#86efac" } },
    { id: "contrast", name: "High Contrast", vars: {
      bg: "#000000", surface: "rgba(0,0,0,0.96)", surfaceSolid: "#000000", surface2: "#1a1a1a", border: "rgba(255,255,255,0.55)",
      text: "#ffffff", muted: "#d4d4d4", grad: g("#facc15", "#facc15", "#fde047"), gradSoft: soft("rgba(250,204,21,0.25)", "rgba(250,204,21,0.15)"),
      cyan: "#67e8f9", accent: "#facc15", inputBg: "#000000", badgeText: "#fef08a", miniBg: "#262626", miniText: "#fef08a" } }
  ];

  var TEMPLATE = {
    name: "My Theme",
    vars: { bg: "#0f172a", surface: "rgba(30,41,59,0.9)", surfaceSolid: "#1e293b", surface2: "#334155", border: "rgba(148,163,184,0.2)",
      text: "#f8fafc", muted: "#94a3b8", grad: g("#6366f1", "#a855f7", "#ec4899"), gradSoft: soft("rgba(99,102,241,0.22)", "rgba(236,72,153,0.18)"),
      cyan: "#22d3ee", accent: "#a855f7", inputBg: "#0b1120", badgeText: "#e9d5ff", miniBg: "rgba(99,102,241,0.2)", miniText: "#c7d2fe" }
  };

  function safeGet(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function safeSet(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* storage blocked */ } }

  // ----- validation
  function lum(c) {                       // relative luminance of #rgb/#rrggbb/rgb()/rgba()
    var r, gg, b, m;
    if ((m = /^#([0-9a-f]{3})$/i.exec(c))) { r = parseInt(m[1][0] + m[1][0], 16); gg = parseInt(m[1][1] + m[1][1], 16); b = parseInt(m[1][2] + m[1][2], 16); }
    else if ((m = /^#([0-9a-f]{6})([0-9a-f]{2})?$/i.exec(c))) { r = parseInt(m[1].slice(0, 2), 16); gg = parseInt(m[1].slice(2, 4), 16); b = parseInt(m[1].slice(4, 6), 16); }
    else if ((m = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/.exec(c))) { r = +m[1]; gg = +m[2]; b = +m[3]; }
    else return null;
    function ch(v) { v = v / 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }
    return 0.2126 * ch(r) + 0.7152 * ch(gg) + 0.0722 * ch(b);
  }
  function contrast(a, b) {
    var la = lum(a), lb = lum(b);
    if (la == null || lb == null) return 21;
    var hi = Math.max(la, lb), lo = Math.min(la, lb);
    return (hi + 0.05) / (lo + 0.05);
  }

  /** Returns {ok:true, theme} or {ok:false, error}. */
  function validate(obj) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return { ok: false, error: "Theme file must be a JSON object." };
    var name = typeof obj.name === "string" ? obj.name.replace(/[^\p{L}\p{N} _.\-]/gu, "").trim().slice(0, 28) : "";
    if (!name) return { ok: false, error: 'Theme needs a "name" (letters, numbers, spaces).' };
    var v = obj.vars;
    if (!v || typeof v !== "object" || Array.isArray(v)) return { ok: false, error: 'Theme needs a "vars" object.' };
    var out = {};
    for (var k in v) {
      if (!Object.prototype.hasOwnProperty.call(v, k)) continue;
      if (!Object.prototype.hasOwnProperty.call(KEYS, k)) return { ok: false, error: 'Unknown setting "' + k.slice(0, 20) + '".' };
      var val = v[k];
      if (typeof val !== "string" || val.length > 200) return { ok: false, error: 'Bad value for "' + k + '".' };
      val = val.trim();
      var good = (k === "grad" || k === "gradSoft") ? GRAD.test(val) : COLOR.test(val);
      if (!good) return { ok: false, error: 'Invalid value for "' + k + '". Use #hex, rgb()/rgba(), or linear-gradient(135deg, c1, c2).' };
      out[k] = val;
    }
    if (!out.bg || !out.text) return { ok: false, error: 'Theme must define at least "bg" and "text".' };
    if (contrast(out.text, out.bg) < 3) return { ok: false, error: "Text and background colours are too similar to read (contrast under 3:1)." };
    if (out.surfaceSolid && contrast(out.text, out.surfaceSolid) < 3) return { ok: false, error: "Text is unreadable on surfaceSolid (contrast under 3:1)." };
    return { ok: true, theme: { name: name, vars: out } };
  }

  // ----- storage
  function loadCustom() {
    var list = [];
    try {
      var raw = JSON.parse(safeGet("lanlink_custom_themes") || "[]");
      if (Array.isArray(raw)) raw.slice(0, MAX_CUSTOM).forEach(function (t, i) {
        var r = validate(t);
        if (r.ok) list.push({ id: "custom" + i, name: r.theme.name, vars: r.theme.vars, custom: true });
      });
    } catch (e) { /* ignore corrupt storage */ }
    return list;
  }
  function saveCustom(list) {
    safeSet("lanlink_custom_themes", JSON.stringify(list.map(function (t) { return { name: t.name, vars: t.vars }; })));
  }
  function all() { return BUILTIN.concat(loadCustom()); }

  // ----- applying
  function apply(theme) {
    var root = document.documentElement;
    Object.keys(KEYS).forEach(function (k) { root.style.removeProperty(KEYS[k]); });
    if (theme && theme.vars) Object.keys(theme.vars).forEach(function (k) { if (KEYS[k]) root.style.setProperty(KEYS[k], theme.vars[k]); });
    var bg = theme && theme.vars && theme.vars.bg;
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", /^#[0-9a-f]{6}$/i.test(bg || "") ? bg : "#0b0f19");
  }
  function currentId() {
    var id = safeGet("lanlink_theme_id");
    if (!id) id = safeGet("lanlink_theme") === "light" ? "light" : "midnight";   // migrate the v1.1 light/dark switch
    return id;
  }
  function select(id) {
    var t = all().filter(function (x) { return x.id === id; })[0] || BUILTIN[0];
    apply(t);
    safeSet("lanlink_theme_id", t.id);
    return t;
  }
  function importText(text) {
    if (text.length > MAX_FILE) return { ok: false, error: "Theme file is too large (max 8 KB)." };
    var obj;
    try { obj = JSON.parse(text); } catch (e) { return { ok: false, error: "That file is not valid JSON." }; }
    var r = validate(obj);
    if (!r.ok) return r;
    var list = loadCustom();
    list = list.filter(function (t) { return t.name !== r.theme.name; });
    if (list.length >= MAX_CUSTOM) return { ok: false, error: "You can keep up to " + MAX_CUSTOM + " custom themes. Delete one first." };
    list.push(r.theme);
    saveCustom(list);
    var id = "custom" + (list.length - 1);
    return { ok: true, id: id, name: r.theme.name };
  }
  function remove(id) {
    var list = loadCustom().filter(function (t) { return t.id !== id; });
    saveCustom(list);
    if (currentId() === id) select("midnight");
  }

  window.LanLinkThemes = { all: all, select: select, currentId: currentId, importText: importText, remove: remove,
    template: function () { return JSON.stringify(TEMPLATE, null, 2); }, validate: validate };

  select(currentId());      // apply before first paint
})();
