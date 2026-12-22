const assert = require("assert");
const fs = require("fs");
const vm = require("vm");
const html = fs.readFileSync("index.html", "utf8");
const m = html.match(/<script>(\/\* Движок[\s\S]*?)<\/script>/);
if (!m) throw new Error("Engine script not found");
const ctx = { module: { exports: {} } };
vm.runInNewContext(m[1], ctx);
const E = ctx.module.exports;
const D = 864e5, H = 36e5;
const base = Date.UTC(2026, 0, 1, 9, 0, 0);
const acc = {
  "u1": { dept: "IT", role: "Dev" },
  "night1": { dept: "Ops", role: "Operator" },
  "new1": { dept: "Ops", role: "Operator" },
  "iso1": { dept: "Solo", role: "Unique" }
};
const mkHist = (n, user, ip, dev, hourOffset=0) =>
  Array.from({ length: n }, (_, i) => ({ t: base + i * D + hourOffset * H, user, ok: true, ip, dev }));

// 1. Повторные подозрительные входы не загрязняют доверенный профиль (baseline poisoning)
const hist = mkHist(10, "u1", "10.0.0.1", "PC Windows");
const t1 = base + 22 * D;
const poison = [
  ...hist,
  { t: t1, user: "u1", ok: true, ip: "10.0.9.9", dev: "Phone" },
  { t: t1 + D, user: "u1", ok: true, ip: "10.0.9.9", dev: "Phone" },
  { t: t1 + 2 * D, user: "u1", ok: true, ip: "10.0.9.9", dev: "Phone" }
];
const rp = E.analyze(poison, acc);
assert.strictEqual(rp.baselineInfo.assumption, "conditionally_trusted");
const ev1 = rp.events.find(e => e.user === "u1" && e.detectedAt === t1);
const ev3 = rp.events.find(e => e.user === "u1" && e.detectedAt === t1 + 2 * D);
assert(ev1 && ev3, "Both initial and repeated anomalous logins must trigger events");
assert(ev3.signs.some(s => s.k === "subnet"), "Repeated suspicious subnet must NOT become trusted automatically");
assert(ev3.signs.some(s => s.k === "device"), "Repeated suspicious device must NOT become trusted automatically");
assert.strictEqual(rp.quarantine.length, 3, "All 3 unapproved anomalous successes must stay in quarantine");

// 2. Контролируемая адаптация после подтверждения администратором (fp)
const marks = {};
marks["u1|10.0.9.9|" + t1] = { st: "fp", r: "Новое рабочее устройство" };
const adapted = E.analyze(poison, acc, E.DEFAULTS, marks);
const afterAdapt = adapted.events.find(e => e.user === "u1" && e.detectedAt === t1 + D);
assert(!afterAdapt, "After admin fp approval, subsequent identical login should be treated as normal");

// 3. Штатная ночная смена не считается угрозой
const nightHist = mkHist(10, "night1", "10.1.0.1", "Panel", 14); // 23:00 UTC
const rn = E.analyze([...nightHist, { t: base + 22 * D + 14 * H, user: "night1", ok: true, ip: "10.1.0.1", dev: "Panel" }], acc);
assert(!rn.events.some(e => e.user === "night1" && e.signs.some(s => s.k === "time")), "Regular night shift must NOT trigger time anomaly");

// 4. Холодный старт: недостаточно данных у новой записи без профиля отдела/роли
const ri = E.analyze([...hist, { t: base + 22 * D + 14 * H, user: "iso1", ok: true, ip: "10.2.0.1", dev: "PC Windows" }], acc);
const coldEv = ri.events.find(e => e.user === "iso1");
assert(!coldEv, "Isolated cold-start account with no dept/role baseline must not raise unfounded time alert");

console.log("ALL BASELINE POISONING TESTS PASSED");
