// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

const LONG_POLL_MS = 30_000;
/** How long a slot is kept, until its poll says how long it takes at the most
 * (`needed`). */
const LEASE_MS = 65_000;
/** How long it is kept beyond that: the poll ends by itself. */
const LEASE_MARGIN_MS = 5_000;
const QUEUE_RETRY_MS = 1_000;
const PROTOCOL_MAX_AGE_MS = 120_000;
const SLOTS_PER_GROUP = 2;
/** How long a background poll keeps its slot while others wait for one: the
 * short polls (poll_slot.rs) last as long. */
const TURN_MS = 5_000;

let scheduler;

/** A first request or a catch-up needs an immediate server response. */
export function pollPlan(timeout, ongoing, protocol) {
  if (timeout < LONG_POLL_MS) return "short";
  if (!ongoing) return "immediate";
  if (protocol === "h2" || /^h3(?:-|$)/.test(protocol)) return "multiplexed";
  return "limited";
}

const protocols = new Map();
let networkSince = 0;
function observeProtocol(entry) {
  if (!entry.nextHopProtocol || entry.responseEnd < networkSince) return;
  const origin = new URL(entry.name).origin;
  if (entry.responseEnd >= (protocols.get(origin)?.at ?? 0)) {
    protocols.set(origin, {
      at: entry.responseEnd,
      protocol: entry.nextHopProtocol,
    });
  }
}

function protocolOf(origin) {
  // Entries that completed before the observer delivered its first batch.
  if (!protocols.has(origin))
    performance.getEntriesByType("resource").forEach(observeProtocol);
  const known = protocols.get(origin);
  return known && performance.now() - known.at < PROTOCOL_MAX_AGE_MS
    ? known.protocol
    : "";
}

export function browserPollPlan(origin, timeout, ongoing) {
  if (!scheduler) return "short";
  return pollPlan(timeout, ongoing, protocolOf(origin));
}

export function startPollScheduler(name, slot, savedForeground) {
  scheduler?.close();
  const channel = new BroadcastChannel(`dirac-sliding-sync:${name}`);
  scheduler =
    slot == null
      ? new Hub(channel, savedForeground)
      : new Account(channel, slot);
}

export function pollForeground(slot, visible) {
  if (scheduler instanceof Hub) scheduler.foreground(slot, visible);
}

export function stopPollScheduler() {
  scheduler?.close();
  scheduler = undefined;
}

export function acquirePollSlot(origin, lifetime) {
  return scheduler instanceof Account
    ? scheduler.take(origin, lifetime)
    : undefined;
}

export function waitForPollRevocation(signal) {
  if (signal.aborted) return Promise.resolve();
  return new Promise((resolve) =>
    signal.addEventListener("abort", () => resolve(), { once: true })
  );
}

export class Hub {
  constructor(channel, savedForeground) {
    this.channel = channel;
    this.active = savedForeground;
    this.tickets = new Map();
    channel.onmessage = ({ data }) => this.receive(data);
    channel.postMessage({ type: "restart" });
  }

  foreground(slot, visible) {
    if (!visible && this.visible) return;
    if (visible) this.visible = true;
    if (slot === this.active) return;
    const prior = this.active;
    this.active = slot;
    for (const origin of new Set(
      Array.from(this.tickets.values(), (ticket) => ticket.origin)
    )) {
      // Keep requests of the newly focused account. Reuse an empty background
      // slot for a demoted poll or revoke it if both background slots are busy.
      const background = this.held(origin).filter(
        (ticket) => ticket.slot !== slot
      );
      const others = background.filter((ticket) => ticket.slot !== prior);
      const demoted = background.filter((ticket) => ticket.slot === prior);
      for (const ticket of [...others, ...demoted].slice(SLOTS_PER_GROUP)) {
        this.revoke(ticket);
      }
      this.grant(origin);
    }
  }

  held(origin) {
    return Array.from(this.tickets.values()).filter(
      (ticket) => ticket.origin === origin && ticket.held
    );
  }

  grant(origin) {
    const held = this.held(origin);
    const queued = Array.from(this.tickets.values()).filter(
      (ticket) => ticket.origin === origin && !ticket.held
    );
    let foreground = held.filter(
      (ticket) => ticket.slot === this.active
    ).length;
    let background = held.length - foreground;
    const granted = [];
    for (const ticket of queued) {
      // Revoked requests still count until their worker drops the HTTP future.
      if (foreground + background === 2 * SLOTS_PER_GROUP) break;
      if (ticket.slot === this.active) {
        if (foreground === SLOTS_PER_GROUP) continue;
        foreground += 1;
      } else {
        if (background >= SLOTS_PER_GROUP) continue;
        background += 1;
      }
      clearTimeout(ticket.expiry);
      ticket.held = true;
      this.keep(ticket, LEASE_MS);
      ticket.turn = setTimeout(() => {
        ticket.hadTurn = true;
        this.makeWay(origin);
      }, TURN_MS);
      granted.push(ticket);
    }
    const waited = this.waiting(origin).length > 0;
    for (const ticket of granted) {
      // Where others wait already, a poll in the background is a short one:
      // it ends by itself, answered. Everywhere else it is as long as the
      // foreground's, and makes way when somebody comes.
      ticket.short = waited && ticket.slot !== this.active;
      this.channel.postMessage({
        type: "grant",
        id: ticket.id,
        // The name is from when every background poll was short: a worker of
        // an earlier version still reads it.
        background: ticket.short,
      });
    }
    this.makeWay(origin);
  }

  /** Gives the slot to others after `lease`, a moment after its worker does. */
  keep(ticket, lease) {
    clearTimeout(ticket.expiry);
    ticket.expiry = setTimeout(
      () => this.release(ticket.id),
      lease + QUEUE_RETRY_MS
    );
  }

  /** The requests that wait for one of the background's slots. */
  waiting(origin) {
    return Array.from(this.tickets.values()).filter(
      (ticket) =>
        ticket.origin === origin && !ticket.held && ticket.slot !== this.active
    );
  }

  /**
   * Ends as many long background polls as there are requests waiting for a
   * slot, those that have had their turn, the oldest first. The others follow
   * when their turn is over.
   */
  makeWay(origin) {
    const background = this.held(origin).filter(
      (ticket) => ticket.slot !== this.active
    );
    const ending = background.filter(
      (ticket) => ticket.short || ticket.revoked
    ).length;
    background
      .filter((ticket) => ticket.hadTurn && !ticket.short && !ticket.revoked)
      .slice(0, Math.max(0, this.waiting(origin).length - ending))
      .forEach((ticket) => this.revoke(ticket));
  }

  revoke(ticket) {
    if (ticket.revoked) return;
    ticket.revoked = true;
    this.channel.postMessage({ type: "revoke", id: ticket.id });
  }

  release(id) {
    const ticket = this.tickets.get(id);
    if (!ticket) return;
    this.forget(ticket);
    this.grant(ticket.origin);
  }

  forget(ticket) {
    clearTimeout(ticket.expiry);
    clearTimeout(ticket.turn);
    this.tickets.delete(ticket.id);
  }

  receive(message) {
    if (message.type === "started") {
      // The slot's worker is a new one: the browser ended the one before, or
      // it broke, and nobody else gives back what it held.
      const left = Array.from(this.tickets.values()).filter(
        (ticket) => ticket.slot === message.slot
      );
      left.forEach((ticket) => this.forget(ticket));
      new Set(left.map(({ origin }) => origin)).forEach((origin) =>
        this.grant(origin)
      );
    } else if (message.type === "release") {
      this.release(message.id);
    } else if (message.type === "keep") {
      const ticket = this.tickets.get(message.id);
      if (ticket?.held) this.keep(ticket, message.lease);
    } else if (message.type === "request") {
      let ticket = this.tickets.get(message.id);
      if (ticket?.held) return;
      if (!ticket) {
        ticket = { id: message.id, slot: message.slot, origin: message.origin };
        this.tickets.set(message.id, ticket);
      }
      clearTimeout(ticket.expiry);
      ticket.expiry = setTimeout(
        () => this.release(ticket.id),
        5 * QUEUE_RETRY_MS
      );
      this.grant(ticket.origin);
    }
  }

  close() {
    this.tickets.forEach((ticket) => {
      clearTimeout(ticket.expiry);
      clearTimeout(ticket.turn);
    });
    this.channel.close();
  }
}

class Account {
  constructor(channel, slot) {
    this.channel = channel;
    this.slot = slot;
    this.tickets = new Map();
    this.observer =
      typeof PerformanceObserver === "undefined"
        ? undefined
        : new PerformanceObserver((batch) =>
            batch.getEntries().forEach(observeProtocol)
          );
    this.observer?.observe({ type: "resource", buffered: true });
    this.networkChanged = () => {
      networkSince = performance.now();
      protocols.clear();
    };
    globalThis.addEventListener("online", this.networkChanged);
    globalThis.addEventListener("offline", this.networkChanged);
    channel.onmessage = ({ data }) => {
      const ticket = this.tickets.get(data.id);
      if (data.type === "restart") {
        this.tickets.forEach(({ controller, request }) => {
          if (controller) controller.abort();
          else request();
        });
      } else if (data.type === "grant" && ticket && !ticket.controller) {
        clearInterval(ticket.retry);
        ticket.controller = new AbortController();
        ticket.expiry = setTimeout(() => ticket.controller.abort(), LEASE_MS);
        ticket.ready([
          ticket.controller.signal,
          data.background,
          (wait) => this.needed(data.id, wait),
        ]);
      } else if (data.type === "revoke" && ticket) {
        ticket.controller?.abort();
      }
    };
    // Before it asks for anything.
    channel.postMessage({ type: "started", slot });
  }

  /** The poll in slot `id` ends after `wait` at the latest. */
  needed(id, wait) {
    const ticket = this.tickets.get(id);
    const lease = wait + LEASE_MARGIN_MS;
    if (!ticket?.controller || lease <= LEASE_MS) return;
    clearTimeout(ticket.expiry);
    ticket.expiry = setTimeout(() => ticket.controller.abort(), lease);
    this.channel.postMessage({ type: "keep", id, lease });
  }

  take(origin, lifetime) {
    const id = crypto.randomUUID();
    return new Promise((ready) => {
      const request = () =>
        this.channel.postMessage({
          type: "request",
          id,
          slot: this.slot,
          origin,
        });
      const ticket = {
        ready,
        request,
        retry: setInterval(request, QUEUE_RETRY_MS),
      };
      this.tickets.set(id, ticket);
      lifetime.addEventListener("abort", () => this.release(id), {
        once: true,
      });
      request();
    });
  }

  release(id) {
    const ticket = this.tickets.get(id);
    if (!ticket) return;
    this.tickets.delete(id);
    clearInterval(ticket.retry);
    clearTimeout(ticket.expiry);
    ticket.controller?.abort();
    ticket.ready(undefined);
    this.channel.postMessage({ type: "release", id });
  }

  close() {
    this.tickets.forEach((_, id) => this.release(id));
    this.observer?.disconnect();
    globalThis.removeEventListener("online", this.networkChanged);
    globalThis.removeEventListener("offline", this.networkChanged);
    this.channel.close();
  }
}
