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
