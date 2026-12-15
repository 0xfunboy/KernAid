import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { Writable } from "node:stream";
import test from "node:test";
import { AssistantRuntime } from "../runtime.mjs";

function fixture(t) {
  const runtime = new AssistantRuntime({ stateDir: "/unused" });
  const commands = [];
  t.mock.timers.enable({ apis: ["setTimeout"] });
  t.mock.method(childProcess, "execFile", (file, args, options, done) => {
    assert.equal(file, "/usr/bin/nmcli");
    assert.equal(options.maxBuffer, 128 * 1024);
    assert.equal(options.shell, undefined);
    const kill = t.mock.fn();
    commands.push({ args, done, kill });
    return { kill, stdin: new Writable({ write: (_, _enc, cb) => cb() }) };
  });
  return { runtime, commands };
}

test("startup and Desk share one bounded scan even if nmcli never emits close", async (t) => {
  const { runtime, commands } = fixture(t);
  const request = { action: "networks" };
  const first = runtime.dispatch(request);
  const second = runtime.dispatch(request);
  assert.equal(commands.length, 1);
  assert.deepEqual(commands[0].args, [
    "--colors",
    "no",
    "--wait",
    "4",
    "-t",
    "-f",
    "DEVICE,TYPE,STATE,CONNECTION",
    "device",
    "status",
  ]);
  assert.deepEqual(
    await runtime.dispatch({ action: "status" }),
    runtime.status(),
  );
  const rejected = Promise.all([
    assert.rejects(first, /timed out/),
    assert.rejects(second, /timed out/),
  ]);
  t.mock.timers.tick(5_000);
  await rejected;
  assert.deepEqual(commands[0].kill.mock.calls[0].arguments, ["SIGKILL"]);

  const retry = runtime.dispatch(request);
  assert.equal(commands.length, 2);
  commands[0].done(null, "old:ethernet:disconnected:\n");
  commands[1].done(
    null,
    "lo:loopback:connected:\neth1:ethernet:connected:LAN\n",
  );
  assert.deepEqual(await retry, {
    adapters: [
      { name: "eth1", type: "ethernet", state: "connected", connection: "LAN" },
    ],
  });
  t.mock.timers.tick(10_000);
  assert.equal(commands[1].kill.mock.callCount(), 0);
});

test("a slow adapter scan never locks AI and concurrent changes stay serialized", async (t) => {
  const { runtime, commands } = fixture(t);
  const answer = Promise.withResolvers();
  runtime.chat = () => answer.promise;
  const scan = runtime.dispatch({ action: "networks" });
  const chat = runtime.dispatch({ action: "chat" });
  await assert.rejects(
    runtime.dispatch({ action: "configure" }),
    /in progress/,
  );
  assert.deepEqual(
    await runtime.dispatch({ action: "status" }),
    runtime.status(),
  );
  commands[0].done(null, "lo:loopback:connected:\n");
  assert.deepEqual(await scan, { adapters: [] });
  await assert.rejects(runtime.dispatch({ action: "connect" }), /in progress/);
  answer.resolve({ answer: "ok" });
  assert.deepEqual(await chat, { answer: "ok" });
  await assert.rejects(runtime.dispatch({ action: "shell" }), /Unknown/);
});

test("network failures are redacted and retries use a fresh device list", async (t) => {
  const { runtime, commands } = fixture(t);
  const scan = runtime.dispatch({ action: "networks" });
  commands[0].done(new Error("untrusted network detail"));
  await assert.rejects(scan, { message: "Network operation failed." });
  const connect = runtime.dispatch({ action: "connect", adapter: "eth0" });
  commands[1].done(null, "");
  await assert.rejects(connect, /no longer available/);
  assert.equal(commands.length, 2);
});
