import assert from "node:assert/strict";
import test from "node:test";
import { parseMacosChecks, macosSelection } from "../src/macos-checks";
import {
  collectMacosP0Inventory,
  collectRequestedMacosChecks,
} from "../src/native";

const initial = [
  { tool: "power", source: "battery", percent: 62 },
  { tool: "memory", swapOutPages: 8 },
];

test("Desk separates local macOS checks from the evidence array and denies Rescue IPC", async () => {
  const saved = ["window", "location"].map((key) => ({
    key,
    descriptor: Object.getOwnPropertyDescriptor(globalThis, key),
  }));
  const observations = [
    {
      collector: "macos.storage.inventory",
      trust: "observed-untrusted",
      output: "{}",
      success: true,
      truncated: false,
    },
  ];
  let calls = 0;
  const invoke = async (command: string, args: unknown) => {
    calls++;
    assert.equal(command, "collect_macos_p0_inventory");
    if (calls === 2) {
      assert.deepEqual(args, { followUp: { mode: "prepare" } });
      return { observations, checks: initial, ticket: "17" };
    }
    if (calls === 3) {
      assert.deepEqual(args, {
        followUp: { mode: "execute", ticket: "17", tools: ["network"] },
      });
      return {
        observations: [],
        checks: [{ tool: "network", before: "configured", after: "no-route" }],
      };
    }
    assert.deepEqual(args, {});
    return { observations, checks: initial };
  };
  try {
    Object.defineProperty(globalThis, "window", {
      value: { __TAURI_INTERNALS__: { invoke } },
      configurable: true,
    });
    Object.defineProperty(globalThis, "location", {
      value: new URL("tauri://localhost"),
      configurable: true,
    });
    const result = await collectMacosP0Inventory();
    assert.deepEqual(result.observations, observations);
    assert.deepEqual(result.checks, parseMacosChecks(initial));
    const prepared = await collectMacosP0Inventory(true);
    assert.equal(prepared.ticket, "17");
    assert.deepEqual(prepared.observations, observations);
    const repeat = await collectRequestedMacosChecks(prepared.ticket, [
      "network",
    ]);
    assert.match(repeat[0], /percorso predefinito assente/);
    for (const invalid of [
      [],
      ["network", "network"],
      ["unknown"],
      ["network", "power", "memory", "snapshots"],
    ])
      await assert.rejects(collectRequestedMacosChecks("17", invalid));
    assert.equal(calls, 3);
    Object.defineProperty(globalThis, "location", {
      value: new URL("http://127.0.0.1:4173"),
      configurable: true,
    });
    await assert.rejects(collectMacosP0Inventory(), /KernAid Resident/);
    await assert.rejects(collectRequestedMacosChecks("17", ["power"]));
    assert.equal(calls, 3);
  } finally {
    for (const { key, descriptor } of saved) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else Reflect.deleteProperty(globalThis, key);
    }
  }
});

test("requested macOS checks accept healthy baselines, reject mismatched receipts and honor storage guards", () => {
  const wanted = macosSelection(["snapshots", "user-services"]);
  const result = parseMacosChecks(
    [
      { tool: "user-services", before: 0, after: 1 },
      { tool: "snapshots", before: 1, after: 2 },
    ],
    wanted,
  );
  assert.match(result[0], /0 → 1/);
  assert.doesNotMatch(result[1], /ridotto/);
  assert.throws(() => parseMacosChecks(initial, wanted));
  assert.throws(() =>
    parseMacosChecks([{ tool: "snapshots", before: 1, after: 0 }], wanted),
  );
  assert.match(
    parseMacosChecks([{ tool: "smart-failure" }], wanted)[0],
    /sospesi/,
  );
});

test("macOS local summaries distinguish repeat observations from repairs", () => {
  const results = parseMacosChecks([
    ...initial,
    { tool: "network", before: "no-route", after: "configured" },
    { tool: "user-services", before: 3, after: 0 },
    { tool: "snapshots", before: 28, after: null },
  ]);
  assert.match(results[0], /62%/);
  assert.match(results[1], /8/);
  assert.match(
    results[2],
    /percorso predefinito assente.*Internet non verificato/,
  );
  assert.match(results[3], /3 → 0/);
  assert.match(results[4], /28 → seconda misura non disponibile/);
});

test("macOS unknown values and a SMART failure do not imply healthy results", () => {
  const results = parseMacosChecks([
    { tool: "power", source: null, percent: null },
    { tool: "memory", swapOutPages: null },
    { tool: "network", before: "no-interface", after: "no-dns" },
  ]);
  assert.match(results[0], /non rilevata/);
  assert.match(results[1], /non misurabile/);
  assert.match(results[2], /nessun server DNS/);
  assert.match(parseMacosChecks([{ tool: "smart-failure" }])[0], /sospesi/);
});

test("macOS rejects identifiers, out of range values, conflicting or unknown tools", () => {
  for (const payload of [
    [],
    [{ tool: "storage-unavailable", disk: "/dev/disk0" }],
    [initial[0]],
    [initial[0], initial[0]],
    [...initial, { tool: "smart-failure" }],
    [...initial, { tool: "shell" }],
    [{ ...initial[0], source: "raw device id" }, initial[1]],
    [{ ...initial[0], percent: 101 }, initial[1]],
    [initial[0], { ...initial[1], swapOutPages: -1 }],
    [...initial, { tool: "network", before: "no-dns", after: "raw address" }],
    [
      ...initial,
      { tool: "network", before: "no-dns", after: null, ip: "192.0.2.1" },
    ],
    [...initial, { tool: "user-services", before: 0, after: 0 }],
    [...initial, { tool: "snapshots", before: 1, after: 100001 }],
  ])
    assert.throws(() => parseMacosChecks(payload), /non valido/);
});
