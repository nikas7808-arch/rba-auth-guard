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
const mkHist = (n, user="u1", ip="10.0.0.1", dev="PC") =>
  Array.from({ length: n }, (_, i) => ({ t: base + i * D, user, ok: true, ip, dev }));

// 1. Будущие записи не меняют ранее рассчитанные оценки риска
const hist = mkHist(10);
const evT = base + 22 * D;
const r1 = E.analyze([...hist, { t: evT, user: "u1", ok: true, ip: "10.0.9.9", dev: "Phone" }], acc);
const r2 = E.analyze([...hist, { t: evT, user: "u1", ok: true, ip: "10.0.9.9", dev: "Phone" },
  { t: evT + 10 * MIN, user: "u1", ok: true, ip: "10.0.9.9", dev: "Phone" }], acc);
const e1 = r1.events.find(e => e.user === "u1" && e.detectedAt === evT);
const e2 = r2.events.find(e => e.user === "u1" && e.detectedAt === evT);
assert(e1 && e2, "Event should exist in both runs");
assert.strictEqual(e1.score, e2.score, "Future rows must not alter earlier risk score");
assert.deepStrictEqual(e1.signs, e2.signs, "Future rows must not alter earlier signs");

// 2. Пересекающиеся эпизоды обрабатываются строго хронологически
const overlap = [
  ...hist,
  { t: evT, user: "u1", ok: true, ip: "10.0.1.1", dev: "PC" },
  { t: evT + 2 * MIN, user: "u1", ok: true, ip: "10.0.2.2", dev: "PC" },
  { t: evT + 5 * MIN, user: "u1", ok: true, ip: "10.0.1.1", dev: "PC" }
];
const ro = E.analyze(overlap, acc);
const evA = ro.events.find(e => e.ip === "10.0.1.1" && e.detectedAt === evT);
const evB = ro.events.find(e => e.ip === "10.0.2.2" && e.detectedAt === evT + 2 * MIN);
assert(evA && evB, "Both overlapping events detected");
assert(evA.signs.some(s => s.k === "subnet"), "First IP is new at evT");
assert(evB.signs.some(s => s.k === "subnet"), "Second IP is new at evT+2m");

// 3. 5 попыток за 4 минуты != 5 попыток за несколько часов
const fast = [...hist, ...Array.from({ length: 5 }, (_, i) => ({ t: evT + i * MIN, user: "u1", ok: false, ip: "10.0.0.1", dev: "PC" }))];
const slow = [...hist, ...Array.from({ length: 5 }, (_, i) => ({ t: evT + i * 9 * MIN, user: "u1", ok: false, ip: "10.0.0.1", dev: "PC" }))];
const rFast = E.analyze(fast, acc);
const rSlow = E.analyze(slow, acc);
assert(rFast.events.some(e => e.signs.some(s => s.k === "series")), "Fast burst must trigger series");
assert(!rSlow.events.some(e => e.signs.some(s => s.k === "series")), "Stretched attempts must NOT trigger series");

// 4. Раздельные start, detectedAt, end
const fastEv = rFast.events.find(e => e.signs.some(s => s.k === "series"));
assert.strictEqual(fastEv.start, evT, "Incident start equals first failed attempt");
assert.strictEqual(fastEv.detectedAt, evT + 4 * MIN, "detectedAt equals 5th failed attempt");
assert.strictEqual(fastEv.end, evT + 4 * MIN, "end equals latest activity");

// 5. Детерминизм
const d1 = E.analyze(fast, acc);
const d2 = E.analyze(fast, acc);
assert.deepStrictEqual(d1.events, d2.events, "Repeated runs must yield identical results");
console.log("ALL CHRONOLOGY TESTS PASSED");
