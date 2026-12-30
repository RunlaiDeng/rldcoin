import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

const html = readFileSync(new URL("./mining-demo.html", import.meta.url), "utf8");
const script = /<script>([\s\S]*?)<\/script>/.exec(html)[1];
const api = {};
runInNewContext(script, { __rldOfflineDemoTestHook: x => Object.assign(api, x) });

const { initial, dispatch: step, primary, fixtureEvent: ev, displayAtoms, REWARD } = api;
const action = (s, t) => step(s, ev(s, t));
const toQueue = () => ["wallet", "start", "found", "queue"].reduce(action, initial());

test("one primary-control path, queue is not money, exact 24-decimal reward", () => {
  let s = initial();
  for (const next of ["wallet", "start", "found", "queue", "credit"]) {
    assert.equal(primary(s)[1], next);
    assert.equal(s.balance, 0n);
    s = action(s, next);
  }
  assert.equal(s.phase, "credited");
  assert.equal(s.balance, REWARD);
  assert.equal(displayAtoms(s.balance), "1");
  assert.equal(REWARD, 10n ** 24n);
  assert.equal(displayAtoms(1n), "0.000000000000000000000001");
  assert.equal(displayAtoms(REWARD * 4_096_000_000n), "4096000000");
  assert.equal(action(s, "credit"), s);
});

test("out-of-order, wrong wallet/identity/checkpoint and wrong amount do not add balance", () => {
  const q = toQueue();
  const valid = ev(q, "credit");
  for (const patch of [{ id: "other" }, { scope: "production-mainnet" }, { owner: "other" },
    { atoms: REWARD - 1n }, { checkpoint: "" }]) {
    assert.equal(step(q, { ...valid, ...patch }), q);
  }
  let s = ["wallet", "start"].reduce(action, initial());
  assert.equal(action(s, "credit"), s);
  s = action(s, "queue");
  assert.equal(s.phase, "working");
});

test("pause, disconnect/unknown, recheck and expiry do not credit or wipe history", () => {
  let s = ["wallet", "start", "pause"].reduce(action, initial());
  assert.equal(action(s, "found"), s);
  assert.equal(action(s, "resume").paused, false);
  const q = toQueue();
  const lost = action(q, "disconnect");
  assert.equal(lost.phase, "unknown");
  assert.equal(action(lost, "credit"), lost);
  assert.equal(action(lost, "reconnect").phase, "queued");
  assert.equal(action(q, "reject").balance, 0n);
  const history = action(action(q, "credit"), "disconnect");
  assert.equal(history.balance, REWARD);
  assert.equal(history.phase, "unknown");
});

test("only local, exact CSP script hash, no external resources or runtime APIs", () => {
  assert.match(html, /default-src 'none'; script-src 'sha256-/);
  assert.match(html, /connect-src 'none'/);
  assert.ok(html.includes("sha256-" + createHash("sha256").update(script).digest("base64")));
  assert.doesNotMatch(html, /\b(?:src|href)=["'](?:https?:|\/\/)/i);
  assert.doesNotMatch(script, /\b(?:fetch|XMLHttpRequest|WebSocket|localStorage|sessionStorage)\b/);
});

test("UI event handlers drive a simple path and disconnect shows unknown", () => {
  const ids = ["status","detail","balance","history","wallet","primary","secondary","reject","reset","offline"];
  const elements = Object.fromEntries(ids.map(id => [id, {
    textContent: "", listeners: {}, addEventListener(type, callback) { this.listeners[type] = callback; },
    click() { if (!this.disabled && !this.hidden) this.listeners.click?.(); },
  }]));
  runInNewContext(script, { document: { getElementById: id => elements[id] } });
  assert.equal(elements.primary.textContent, "建演示钱包");
  elements.primary.click();
  assert.equal(elements.primary.textContent, "开始演示挖矿");
  elements.primary.click();
  elements.secondary.click();
  assert.equal(elements.status.textContent, "演示已暂停");
  elements.primary.click();
  elements.primary.click();
  elements.primary.click();
  assert.equal(elements.status.textContent, "模拟已入队");
  assert.equal(elements.balance.textContent, "0 演示 RLD");
  elements.offline.click();
  assert.equal(elements.balance.textContent, "未知");
  elements.primary.click();
  elements.primary.click();
  assert.equal(elements.balance.textContent, "1 演示 RLD");
  elements.reset.click();
  assert.equal(elements.wallet.textContent, "尚未建立演示钱包");
});
