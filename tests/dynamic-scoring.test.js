const assert = require("assert");
const fs = require("fs");
const vm = require("vm");
const html = fs.readFileSync("index.html", "utf8");
const m = html.match(/<script>(\/\* Движок[\s\S]*?)<\/script>/);
if (!m) throw new Error("Engine script not found");
const ctx = { module: { exports: {} } };
vm.runInNewContext(m[1], ctx);
const E = ctx.module.exports;
const MIN = 6e4, H = 36e5, D = 864e5;
const base = Date.UTC(2026, 0, 1, 9, 0, 0);
const acc = { "u1": { dept: "IT", role: "Dev" } };
const mkHist = (n, user="u1", ip="10.0.0.1", dev="PC Windows") =>
  Array.from({ length: n }, (_, i) => ({ t: base + i * D, user, ok: true, ip, dev }));
const mkFails = (n, startT, ip="10.0.0.1", stepMs=5000, sc="") =>
  Array.from({ length: n }, (_, i) => ({ t: startT + i * stepMs, user: "u1", ok: false, ip, dev: "PC Windows", sc }));

// 1. Динамическая шкала series
assert.strictEqual(E.DEFAULTS.noEntryCap, undefined, "noEntryCap must be removed");
const hist = mkHist(10);
const t0 = base + 22 * D;
const checkTier = (n, expectedMin) => {
  const r = E.analyze([...hist, ...mkFails(n, t0)], acc);
  const ev = r.events.find(e => e.signs.some(s => s.k === "series"));
  assert(ev, "Expected series event for " + n + " fails");
  assert(ev.score >= expectedMin, "Expected >= " + expectedMin + " for " + n + " fails, got " + ev.score);
  return ev;
};
const ev5 = checkTier(5, 30);
const ev12 = checkTier(12, 45);
const ev25 = checkTier(25, 65);
const ev55 = checkTier(55, 85);
assert(ev55.score > ev25.score && ev25.score > ev12.score && ev12.score > ev5.score, "Higher intensity must yield higher score");

// 2. Высокий риск возможен без успешного входа
assert.strictEqual(ev25.entered, false);
assert.strictEqual(ev25.level, "high", "Failed brute force of 25 attempts must reach high risk");
assert.strictEqual(ev25.isProbability, false, "Risk index must not be marked as probability");

// 3. Корреляция subnet + external (не 25+10=35, а 25+5=30)
const rCorr = E.analyze([...hist, { t: t0, user: "u1", ok: true, ip: "203.0.113.5", dev: "PC Windows" }], acc);
const evCorr = rCorr.events.find(e => e.ip === "203.0.113.5");
assert(evCorr, "External login should generate event");
const sSub = evCorr.signs.find(s => s.k === "subnet");
const sExt = evCorr.signs.find(s => s.k === "external");
assert(sSub && sExt, "Both subnet and external should be recorded");
assert.strictEqual(sExt.pts, Math.round(E.DEFAULTS.w.external * 0.5), "Secondary correlated sign must be dampened");
assert.strictEqual(sExt.adj, sExt.pts - sExt.rawPts, "Adjustment must be explainable");

// 4. Ограниченное накопление риска
const rAcc = E.analyze([
  ...hist,
  { t: t0, user: "u1", ok: true, ip: "10.0.9.1", dev: "Phone" },
  { t: t0 + H, user: "u1", ok: true, ip: "10.0.9.1", dev: "Phone" },
  { t: t0 + 2 * H, user: "u1", ok: true, ip: "10.0.9.1", dev: "Phone" }
], acc);
const evAcc = rAcc.events.find(e => e.detectedAt === t0 + 2 * H);
assert(evAcc && evAcc.accumBonus > 0 && evAcc.accumBonus <= E.DEFAULTS.accumMax, "Bounded accumulation bonus must apply");

// 5. Сравнение fixed vs dynamic на независимом тестовом наборе
const testRows = [
  ...hist,
  ...mkFails(25, t0, "10.0.0.1", 4000, "S_brute_25"),
  ...mkFails(60, t0 + D, "10.0.0.1", 2000, "S_brute_60"),
  { t: t0 + 2 * D, user: "u1", ok: true, ip: "203.0.113.9", dev: "Phone", sc: "S_ext_phone" },
  { t: t0 + 3 * D, user: "u1", ok: false, ip: "10.0.0.1", dev: "PC Windows" }
];
const scenarios = [
  { id: "S_brute_25", type: "brute" },
  { id: "S_brute_60", type: "brute" },
  { id: "S_ext_phone", type: "stolen" }
];
const fixedCfg = { ...E.DEFAULTS, dynamic: false };
const evFixed = E.evaluate(E.analyze(testRows, acc, fixedCfg), scenarios);
const evDyn = E.evaluate(E.analyze(testRows, acc, E.DEFAULTS), scenarios);
console.log("Comparison (test split):", JSON.stringify({
  fixed: { found: evFixed.found, high: evFixed.high, missed: evFixed.missed, fpHigh: evFixed.fpHigh, fpFail: evFixed.fpFail, cards: evFixed.cardsAttention, f1: +evFixed.f1.toFixed(3) },
  dynamic: { found: evDyn.found, high: evDyn.high, missed: evDyn.missed, fpHigh: evDyn.fpHigh, fpFail: evDyn.fpFail, cards: evDyn.cardsAttention, f1: +evDyn.f1.toFixed(3) }
}));
assert(evDyn.high > evFixed.high, "Dynamic model should classify intense brute-force scenarios as high risk");
console.log("ALL DYNAMIC SCORING TESTS PASSED");
