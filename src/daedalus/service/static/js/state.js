/**
 * Single immutable-snapshot state store and lightweight pub/sub event bus for Dae-Wings.
 * Pure state layer: zero DOM manipulation, zero network side effects.
 */

export function createStore(initialState = {}) {
  let current = Object.freeze({ ...initialState });
  const stateListeners = new Set();
  const busListeners = new Map();

  function getState() {
    return current;
  }

  function setState(patchOrFn) {
    const patch = typeof patchOrFn === "function" ? patchOrFn(current) : patchOrFn;
    if (!patch || typeof patch !== "object") return current;
    const next = Object.freeze({ ...current, ...patch });
    current = next;
    for (const fn of Array.from(stateListeners)) {
      try {
        fn(next);
      } catch (_err) {
        /* isolate subscriber failures */
      }
    }
    return next;
  }

  function subscribe(fn) {
    if (typeof fn !== "function") return () => {};
    stateListeners.add(fn);
    return () => stateListeners.delete(fn);
  }

  function on(eventName, fn) {
    if (!eventName || typeof fn !== "function") return () => {};
    let bucket = busListeners.get(eventName);
    if (!bucket) {
      bucket = new Set();
      busListeners.set(eventName, bucket);
    }
    bucket.add(fn);
    return () => bucket.delete(eventName);
  }

  function emit(eventName, payload) {
    const bucket = busListeners.get(eventName);
    if (bucket) {
      for (const fn of Array.from(bucket)) {
        try {
          fn(payload);
        } catch (_err) {
          /* isolate subscriber failures */
        }
      }
    }
    const wildcard = busListeners.get("*");
    if (wildcard) {
      for (const fn of Array.from(wildcard)) {
        try {
          fn({ type: eventName, payload });
        } catch (_err) {
          /* isolate wildcard failures */
        }
      }
    }
  }

  function dispatchSseEvent(sseEvent) {
    if (!sseEvent || typeof sseEvent !== "object") return;
    setState({ lastSseEvent: Object.freeze({ ...sseEvent }) });
    emit("sse", sseEvent);
    if (sseEvent.type) {
      emit(`sse:${sseEvent.type}`, sseEvent);
    }
  }

  return {
    getState,
    setState,
    subscribe,
    on,
    emit,
    dispatchSseEvent,
  };
}

export const INITIAL_APP_STATE = Object.freeze({
  activeMissionId: "",
  activeView: "chat",
  activeRole: "general",
  hasConfiguredModel: false,
  onboardingDismissed: false,
  onboardingSteps: Object.freeze({
    sandboxDone: false,
    sourceIngested: false,
    modelConnected: false,
  }),
  owletState: "idle",
  personas: Object.freeze([]),
  missions: Object.freeze([]),
  recipes: Object.freeze([]),
  workspaceFiles: Object.freeze([]),
  activeDraftPath: "",
  truthSeal: null,
  redteamReport: null,
  lastSseEvent: null,
  tainted: false,
});

export const appStore = createStore(INITIAL_APP_STATE);
