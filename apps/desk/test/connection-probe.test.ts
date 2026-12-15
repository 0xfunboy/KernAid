import assert from "node:assert/strict";
import test from "node:test";
import { setImmediate } from "node:timers/promises";
import { startConnectionProbe } from "../src/rescue-connection-wizard.js";

const profile = {
  label: "Local",
  baseUrl: "https://example.test",
  model: "test",
};
const service = {
  ok: true,
  config: { ...profile, surface: "custom" },
  defaults: { surfaces: { custom: profile } },
  credentialPresent: false,
  verified: false,
};
const adapter = { name: "eth1", type: "ethernet", state: "connected" };

test("status and Ethernet enumeration share an 8 s deadline, including an unresponsive response body", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const status = Promise.withResolvers<Response>();
  const body = Promise.withResolvers<unknown>();
  const calls: string[] = [];
  const signals: AbortSignal[] = [];
  const fetch = t.mock.method(
    globalThis,
    "fetch",
    (_url: string, init: RequestInit) => {
      calls.push(JSON.parse(String(init.body)).action);
      signals.push(init.signal!);
      return calls.length === 1
        ? status.promise
        : { ok: true, json: () => body.promise };
    },
  );
  const events: string[] = [];
  startConnectionProbe({
    restore: () => events.push("restored"),
    ready: () => events.push("ready"),
    failed: (message) => events.push(message),
  });
  t.mock.timers.tick(6_000);
  status.resolve(Response.json(service));
  await setImmediate();
  assert.deepEqual(calls, ["status", "networks"]);
  assert.deepEqual(events, ["restored"]);
  t.mock.timers.tick(2_000);
  assert.equal(events.length, 2);
  assert.match(events[1], /schede non disponibile/);
  assert.equal(signals[0], signals[1]);
  assert.equal(signals[1].aborted, true);

  // Retry without resetting the provider while the first transport is stuck.
  fetch.mock.mockImplementation((_url: string, init: RequestInit) => {
    assert.deepEqual(JSON.parse(String(init.body)), { action: "networks" });
    return Response.json({ ok: true, adapters: [adapter] });
  });
  startConnectionProbe({
    ready: (items) => events.push(items[0].name),
    failed: (message) => events.push(message),
  });
  await setImmediate();
  body.resolve({ ok: true, adapters: [{ ...adapter, name: "eth0" }] });
  await setImmediate();
  t.mock.timers.tick(10_000);
  assert.equal(events.length, 3);
  assert.equal(events[2], "eth1");
});

test("cancelled or expired service status cannot overwrite a later provider or launch a scan", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const status = Promise.withResolvers<Response>();
  const fetch = t.mock.method(globalThis, "fetch", () => status.promise);
  const events: string[] = [];
  const handlers = {
    restore: () => events.push("restored"),
    ready: () => events.push("ready"),
    failed: (message: string) => events.push(message),
  };
  const cancel = startConnectionProbe(handlers);
  cancel();
  startConnectionProbe(handlers);
  t.mock.timers.tick(8_000);
  status.resolve(Response.json(service));
  await setImmediate();
  assert.equal(fetch.mock.callCount(), 2);
  assert.equal(events.length, 1);
  assert.match(events[0], /Assistente locale non disponibile/);
});

test("an empty adapter list differs from a failed scan and raw errors stay private", async (t) => {
  const events: string[] = [];
  const handlers = {
    ready: (items: unknown[]) => events.push(String(items.length)),
    failed: (message: string) => events.push(message),
  };
  const fetch = t.mock.method(globalThis, "fetch", () =>
    Response.json({ ok: true, adapters: [] }),
  );
  startConnectionProbe(handlers);
  await setImmediate();
  fetch.mock.mockImplementation(() =>
    Response.json({ ok: false, error: "untrusted diagnostic" }),
  );
  startConnectionProbe(handlers);
  await setImmediate();
  assert.equal(events.length, 2);
  assert.equal(events[0], "0");
  assert.match(events[1], /schede non disponibile/);
  assert.doesNotMatch(events[1], /untrusted/);
});

test("malformed success replies cannot reach the React tree", async (t) => {
  const events: string[] = [];
  const handlers = {
    ready: () => events.push("ready"),
    failed: (message: string) => events.push(message),
  };
  t.mock.method(globalThis, "fetch", () =>
    Response.json({ ...service, config: null, adapters: [null] }),
  );
  startConnectionProbe({ ...handlers, restore: () => events.push("restored") });
  await setImmediate();
  startConnectionProbe(handlers);
  await setImmediate();
  assert.equal(events.length, 2);
  assert.match(events[0], /Assistente locale non disponibile/);
  assert.match(events[1], /schede non disponibile/);
});
