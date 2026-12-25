// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

import assert from "node:assert/strict";
import test from "node:test";
import { Hub, pollPlan } from "./poll_slot.js";

test("only ongoing, non-multiplexed long polls take a slot", () => {
  for (const protocol of ["h2", "h3", "h3-29"]) {
    assert.equal(pollPlan(30_000, true, protocol), "multiplexed");
  }
  for (const protocol of ["http/1.1", ""]) {
    assert.equal(pollPlan(30_000, true, protocol), "limited");
    assert.equal(pollPlan(30_000, false, protocol), "immediate");
    assert.equal(pollPlan(1_000, true, protocol), "short");
    assert.equal(pollPlan(0, true, protocol), "short");
  }
});

test("foreground handover leaves four admissions with or without Web Locks", () => {
  const sent = [];
  const channel = {
    postMessage: (message) => sent.push(message),
    close: () => {},
  };
  const hub = new Hub(channel, "front");
  const origin = "https://matrix.example.org";
  const request = (slot, kind) =>
    hub.receive({ type: "request", id: `${slot}-${kind}`, origin, slot });
  const release = (id) => hub.receive({ type: "release", id });
  const ids = (type) =>
    sent
      .filter((message) => message.type === type)
      .map((message) => message.id);
  const connections = ["room", "encryption"];
  try {
    // Both background slots are occupied before the visible account asks.
    for (const slot of ["second", "next", "front"]) {
      for (const kind of connections) request(slot, kind);
    }
    assert.deepEqual(ids("grant"), [
      "second-room",
      "second-encryption",
      "front-room",
      "front-encryption",
    ]);

    hub.foreground("next", true);
    assert.deepEqual(ids("revoke"), ["front-room", "front-encryption"]);
    assert.equal(ids("grant").length, 4);
    release("front-room");
    release("front-encryption");
    assert.deepEqual(ids("grant").slice(4), ["next-room", "next-encryption"]);
    assert.ok(
      sent
        .filter(({ type, id }) => type === "grant" && id.startsWith("next-"))
        .every(({ background }) => !background)
    );

    // The demoted account can resume without displacing either new foreground
    // request, or an earlier background waiter.
    for (const kind of connections) request("front", kind);
    release("second-room");
    release("second-encryption");
    assert.deepEqual(ids("grant").slice(6), ["front-room", "front-encryption"]);
  } finally {
    hub.close();
  }
});

/** A hub with a list of what it sent, its requests all for one homeserver. */
const hubOf = (active) => {
  const sent = [];
  const channel = {
    postMessage: (message) => sent.push(message),
    close: () => {},
  };
  const hub = new Hub(channel, active);
  return {
    hub,
    request: (id, origin = "https://matrix.example.org") =>
      hub.receive({ type: "request", id, origin, slot: id.split("-")[0] }),
    release: (id) => hub.receive({ type: "release", id }),
    grants: () =>
      sent
        .filter(({ type }) => type === "grant")
        .map(({ id, background }) => `${id}${background ? " short" : ""}`),
    revoked: () =>
      sent.filter(({ type }) => type === "revoke").map(({ id }) => id),
  };
};

test("a background poll nobody waits behind is a long one, left alone", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const { hub, request, release, grants, revoked } = hubOf("front");
  try {
    for (const id of ["front-room", "front-crypto", "back-room", "back-crypto"])
      request(id);
    // Not `short`: the account in the background asks as seldom as the shown.
    assert.deepEqual(grants(), [
      "front-room",
      "front-crypto",
      "back-room",
      "back-crypto",
    ]);
    t.mock.timers.tick(29_000);
    // One answered and asked again finds its own slot free.
    release("back-room");
    request("back-room2");
    t.mock.timers.tick(29_000);
    assert.equal(grants().at(-1), "back-room2");
    assert.deepEqual(revoked(), []);
  } finally {
    hub.close();
  }
});

test("a long background poll makes way once another waits, after its turn", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const { hub, request, release, grants, revoked } = hubOf("front");
  try {
    request("one-room");
    t.mock.timers.tick(2_000);
    request("one-crypto");
    // The third connection waits no longer than for a poll of five seconds.
    request("two-room");
    assert.deepEqual(revoked(), []);
    t.mock.timers.tick(2_999);
    assert.deepEqual(revoked(), []);
    t.mock.timers.tick(1);
    assert.deepEqual(revoked(), ["one-room"]);
    // It is asked once, and no other poll with it.
    request("two-room");
    t.mock.timers.tick(1_900);
    assert.deepEqual(revoked(), ["one-room"]);
    release("one-room");
    assert.equal(grants().at(-1), "two-room");
    // Nobody waits any more: the other one stays.
    t.mock.timers.tick(20_000);
    assert.deepEqual(revoked(), ["one-room"]);
    // One that has had its turn makes way at once, the longest held first.
    request("one-room2");
    assert.deepEqual(revoked(), ["one-room", "one-crypto"]);
    release("one-crypto");
    assert.equal(grants().at(-1), "one-room2");
  } finally {
    hub.close();
  }
});

test("where background accounts take turns, polls are short and none is cut", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const { hub, request, release, grants, revoked } = hubOf("front");
  try {
    request("one-room");
    request("one-crypto");
    request("two-room");
    request("two-crypto");
    t.mock.timers.tick(4_000);
    // A worker repeats a request that waits.
    request("two-room");
    request("two-crypto");
    t.mock.timers.tick(1_000);
    assert.deepEqual(revoked(), ["one-room", "one-crypto"]);
    // Each one that ends asks again behind those that wait, as before.
    let turn = 0;
    for (const [ended, next] of [
      ["one-room", "one-room2"],
      ["one-crypto", "one-crypto2"],
      ["two-room", "two-room2"],
      ["two-crypto", "two-crypto2"],
    ]) {
      release(ended);
      request(next);
      turn += 1;
      if (turn % 2 === 0) t.mock.timers.tick(4_990);
    }
    assert.deepEqual(revoked(), ["one-room", "one-crypto"]);
    assert.deepEqual(grants().slice(2), [
      "two-room short",
      "two-crypto short",
      "one-room2 short",
      "one-crypto2 short",
    ]);
  } finally {
    hub.close();
  }
});

test("a waiting poll of the shown account or another homeserver cuts none", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const { hub, request, grants, revoked } = hubOf("front");
  try {
    for (const id of ["back-room", "back-crypto", "front-room", "front-crypto"])
      request(id);
    request("front-third");
    request("other-room", "https://other.example.org");
    t.mock.timers.tick(5_000);
    assert.deepEqual(revoked(), []);
    assert.equal(grants().at(-1), "other-room");
  } finally {
    hub.close();
  }
});

test("a poll that waited and gave up, and a closed hub, cut none", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const { hub, request, release, revoked } = hubOf("front");
  request("one-room");
  request("one-crypto");
  request("two-room");
  release("two-room");
  t.mock.timers.tick(10_000);
  assert.deepEqual(revoked(), []);
  request("two-room2");
  assert.deepEqual(revoked(), ["one-room"]);
  hub.close();
  t.mock.timers.tick(100_000);
  assert.deepEqual(revoked(), ["one-room"]);
});

test("an account taken out of view makes way like any in the background", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const { hub, request, release, grants, revoked } = hubOf("one");
  try {
    request("one-room");
    request("one-crypto");
    hub.foreground("two", true);
    request("two-room");
    request("two-crypto");
    assert.deepEqual(revoked(), []);
    assert.deepEqual(grants().slice(2), ["two-room", "two-crypto"]);
    t.mock.timers.tick(20_000);
    request("three-room");
    assert.deepEqual(revoked(), ["one-room"]);
    release("one-room");
    assert.equal(grants().at(-1), "three-room");
  } finally {
    hub.close();
  }
});

test("a new worker has the slots of the one that ended before it", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { hub, request, grants } = hubOf("front");
  // The worker held both of its slots, and waited for a third.
  ["front-1", "front-2", "front-3", "back-1", "back-2", "other-1"].forEach(
    (id) => request(id)
  );
  assert.deepEqual(grants(), ["front-1", "front-2", "back-1", "back-2"]);
  hub.receive({ type: "started", slot: "front" });
  assert.equal(grants().length, 4, "nothing for a worker that is gone");
  request("front-4");
  request("front-5");
  assert.deepEqual(grants().slice(4), ["front-4", "front-5"]);

  // The slots of one in the background go to who waits for them.
  hub.receive({ type: "started", slot: "back" });
  assert.deepEqual(grants().slice(6), ["other-1"]);
  hub.close();
});

test("a slot is kept for as long as its poll may take", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "setInterval", "Date"] });
  // Every channel of a name hears what the others say.
  const open = new Set();
  class Channel {
    constructor() {
      open.add(this);
    }
    postMessage(data) {
      for (const other of open) if (other !== this) other.onmessage?.({ data });
    }
    close() {
      open.delete(this);
    }
  }
  const globals = {
    BroadcastChannel: Channel,
    PerformanceObserver: undefined,
    addEventListener: () => {},
    removeEventListener: () => {},
  };
  const before = Object.fromEntries(
    Object.keys(globals).map((name) => [name, globalThis[name]])
  );
  Object.assign(globalThis, globals);
  const hub = new Hub(new Channel(), "front");
  // Its own copy of the module's state.
  const worker = await import("./poll_slot.js?worker");
  try {
    worker.startPollScheduler("test", "front");
    const origin = "https://matrix.example.org";
    const take = async (wait) => {
      const lifetime = new AbortController();
      const [revoked, short, needed] = await worker.acquirePollSlot(
        origin,
        lifetime.signal
      );
      assert.equal(short, false);
      if (wait) needed(wait);
      return { lifetime, revoked };
    };
    // The longest poll and the time its answer gets.
    const long = await take(70_000);
    const unsaid = await take();
    t.mock.timers.tick(65_000);
    assert.equal(unsaid.revoked.aborted, true);
    assert.equal(long.revoked.aborted, false);
    unsaid.lifetime.abort();
    t.mock.timers.tick(5_000);
    assert.equal(long.revoked.aborted, false);
    assert.equal(hub.held(origin).length, 1);
    // One whose worker is gone is given to others all the same.
    t.mock.timers.tick(5_000);
    assert.equal(long.revoked.aborted, true);
    t.mock.timers.tick(1_000);
    assert.equal(hub.held(origin).length, 0);
  } finally {
    worker.stopPollScheduler();
    hub.close();
    Object.assign(globalThis, before);
  }
});
