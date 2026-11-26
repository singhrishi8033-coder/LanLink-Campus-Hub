// Run: node test/web/themes.test.js  (from the project root)
const fs = require("fs"), vm = require("vm");
const store = {};
const ctx = { window: {}, localStorage: { getItem: (k) => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } },
  document: { documentElement: { style: { setProperty() {}, removeProperty() {} } }, querySelector: () => null }, console };
ctx.window = ctx; vm.createContext(ctx);
vm.runInContext(fs.readFileSync("web/themes.js", "utf8"), ctx);
const T = ctx.LanLinkThemes;
let n = 0;
function check(c, l) { if (!c) { console.log("[FAIL] " + l); process.exit(1); } n++; console.log("[PASS] " + l); }

check(T.all().length >= 8, "At least 8 built-in themes");
check(T.all().every((t) => t.id && t.name), "Built-ins have ids and names");
const tpl = JSON.parse(T.template());
check(T.validate(tpl).ok, "The downloadable template is itself valid");
check(T.importText(T.template()).ok && T.all().some((t) => t.custom), "Importing the template stores a custom theme");
check(!T.importText("not json").ok, "Non-JSON rejected");
check(!T.importText(JSON.stringify({ name: "x", vars: { bg: "#000", text: "#fff", evil: "#fff" } })).ok, "Unknown keys rejected");
check(!T.importText(JSON.stringify({ name: "x", vars: { bg: "url(http://evil/x.png)", text: "#fff" } })).ok, "url() values rejected");
check(!T.importText(JSON.stringify({ name: "x", vars: { bg: "#000", text: "#fff", grad: "linear-gradient(135deg, red, url(x))" } })).ok, "Gradient with url() rejected");
check(!T.importText(JSON.stringify({ name: "x", vars: { bg: "#000", text: "#fff; background:url(x)" } })).ok, "CSS injection through a value rejected");
check(!T.importText(JSON.stringify({ name: "x", vars: { bg: "#101010", text: "#151515" } })).ok, "Unreadable text/background contrast rejected");
check(!T.importText(JSON.stringify({ name: "<img onerror=1>", vars: { bg: "#000", text: "#fff" } })).ok === false, "HTML in name is stripped, not trusted");
check(!/[<>]/.test(T.all().map((t) => t.name).join("")), "Stored names contain no angle brackets");
check(!T.importText("x".repeat(9000)).ok, "Oversized file rejected");
check(!T.validate({ name: "", vars: { bg: "#000", text: "#fff" } }).ok, "Empty name rejected");
for (let i = 0; i < 10; i++) T.importText(JSON.stringify({ name: "T" + i, vars: { bg: "#000", text: "#fff" } }));
check(T.all().filter((t) => t.custom).length <= 6, "At most 6 custom themes are kept");
console.log("\nALL " + n + " THEME CHECKS PASSED");
