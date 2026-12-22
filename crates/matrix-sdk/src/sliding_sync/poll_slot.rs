// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

use js_sys::Array;
use wasm_bindgen::prelude::*;
use web_sys::{AbortController, AbortSignal};

#[wasm_bindgen(module = "/src/sliding_sync/poll_slot.js")]
extern "C" {
    #[wasm_bindgen(js_name = startPollScheduler)]
    fn start_poll_scheduler(name: &str, slot: Option<String>, foreground: Option<String>);
    #[wasm_bindgen(js_name = pollForeground)]
    fn poll_foreground(slot: &str, visible: bool);
    #[wasm_bindgen(js_name = stopPollScheduler)]
    fn stop_poll_scheduler();
    #[wasm_bindgen(js_name = browserPollPlan)]
    pub(super) fn browser_poll_plan(origin: &str, timeout: f64, ongoing: bool) -> String;
    #[wasm_bindgen(js_name = acquirePollSlot)]
    async fn acquire_poll_slot(origin: &str, until: AbortSignal) -> JsValue;
    #[wasm_bindgen(js_name = waitForPollRevocation)]
    async fn wait_for_poll_revocation(signal: &AbortSignal);
}

/// Changed for Dirac: starts this worker's side of the browser poll scheduler.
pub fn start_browser_poll_scheduler(name: &str, slot: Option<String>, foreground: Option<String>) {
    start_poll_scheduler(name, slot, foreground);
}

/// Changed for Dirac: gives the shown account priority, or sets the fallback
/// from the account registry until a tab reports what it shows.
pub fn set_browser_poll_foreground(slot: &str, visible: bool) {
    poll_foreground(slot, visible);
}

/// Changed for Dirac: releases this worker's scheduler state.
pub fn stop_browser_poll_scheduler() {
    stop_poll_scheduler();
}

struct Lifetime(AbortController);

impl Drop for Lifetime {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A browser long-poll slot, released on completion or cancellation.
pub(super) struct PollSlot {
    _lifetime: Lifetime,
    revoked: AbortSignal,
    /// Others wait for the slot already: the poll is a short one.
    pub(super) short: bool,
}

impl PollSlot {
    pub(super) async fn acquire(origin: &str) -> Option<Self> {
        let lifetime = Lifetime(AbortController::new().ok()?);
        let grant = acquire_poll_slot(origin, lifetime.0.signal()).await;
        let grant = grant.dyn_into::<Array>().ok()?;
        let revoked = grant.get(0).dyn_into::<AbortSignal>().ok()?;
        let short = grant.get(1).as_bool().unwrap_or(false);
        Some(Self { _lifetime: lifetime, revoked, short })
    }

    pub(super) async fn revoked(&self) {
        wait_for_poll_revocation(&self.revoked).await;
    }
}
