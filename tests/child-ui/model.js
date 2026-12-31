/* MIT. Synthetic display model only. */
(function (root) {
  'use strict';
  const targets = Object.freeze([
    Object.freeze({ title: 'Cloud sketchbook', detail: 'Fictional drawing app', icon: '✎' }),
    Object.freeze({ title: 'Moon library', detail: 'Fictional reading site', icon: '☾' }),
    Object.freeze({ title: 'Number garden', detail: 'Fictional learning app', icon: '✿' }),
  ]);
  const fixture = Object.freeze({ name: 'Robin · fictional profile', remainingSeconds: 270, targets });
  const decision = Object.freeze({ accessGranted: false, reason: 'Play time is paused in this fictional policy.' });
  // An independent, immutable value, NOT a running or authenticated service.
  const fixtureService = Object.freeze({ readDecision: () => decision });
  const scenarios = Object.freeze(['ready', 'long', 'empty', 'loading', 'error']);
  const messages = Object.freeze({
    ready: 'Example activities · display only',
    empty: 'No activities are assigned. Ask a parent to review the setup.',
    loading: 'Waiting for a fictional service snapshot. Access stays restricted.',
    error: 'Snapshot unavailable or invalid. Access stays restricted; parent recovery is needed.',
  });
  const noTargets = Object.freeze([]);

  function createModel(input = fixture) {
    // Identity allowlist for this local fixture, not policy validation/authentication.
    let invalid = input !== fixture;
    let layout = 'guided';
    let state = invalid ? 'error' : 'ready';
    let remaining = invalid ? 0 : fixture.remainingSeconds;
    let online = false;
    let pending = false;
    let closed = false;

    function failClosed() { invalid = true; state = 'error'; remaining = 0; pending = false; }
    function dispatch(action) {
      // Inspection can invoke Proxy traps/getters. Keep failures generic and latched.
      try { applyAction(action); } catch { failClosed(); }
    }
    function applyAction(action) {
      if (!action || Object.getPrototypeOf(action) !== Object.prototype || typeof action.type !== 'string') {
        failClosed(); return;
      }
      const fields = ['layout', 'scenario', 'online'].includes(action.type) ? ['type', 'value']
        : action.type === 'tick' ? ['type', 'seconds'] : ['type'];
      if (Object.keys(action).length !== fields.length || !fields.every(key => Object.hasOwn(action, key))) {
        failClosed(); return;
      }
      switch (action.type) {
        case 'layout':
          if (!['guided', 'standard'].includes(action.value)) return failClosed();
          layout = action.value; break;
        case 'scenario':
          if (!scenarios.includes(action.value)) return failClosed();
          if (!invalid) {
            state = action.value === 'long' ? 'ready' : action.value;
            remaining = state === 'ready' ? (action.value === 'long' ? 301 : 270) : 0;
            pending = false;
          }
          break;
        case 'online':
          if (typeof action.value !== 'boolean') return failClosed();
          online = action.value;
          if (!online) pending = false;
          break;
        case 'request':
          if (online && state === 'ready' && !invalid && !closed) pending = true;
          break;
        case 'tick':
          if (!Number.isInteger(action.seconds) || action.seconds < 0 || action.seconds > 600) return failClosed();
          remaining = Math.max(0, remaining - action.seconds); break;
        case 'close': closed = true; break;
        case 'reopen': closed = false; break;
        default: failClosed();
      }
    }

    function view() {
      const minutes = String(Math.floor(remaining / 60)).padStart(2, '0');
      const seconds = String(remaining % 60).padStart(2, '0');
      return Object.freeze({
        name: fixture.name, layout, state, closed, online,
        countdown: `${minutes}:${seconds}`,
        warning: state === 'ready' && remaining > 0 && remaining <= 300,
        reason: state !== 'ready' ? messages[state]
          : remaining === 0 ? 'Synthetic time expired. Access remains restricted.' : decision.reason,
        stateMessage: messages[state],
        targets: state === 'ready' ? targets : noTargets,
        accessGranted: fixtureService.readDecision().accessGranted,
        canRequest: online && state === 'ready' && !pending && !invalid && !closed,
        requestStatus: !online ? 'Offline — approval unavailable. Nothing is sent or queued.'
          : state !== 'ready' ? 'Request unavailable until a valid snapshot is displayed.'
            : pending ? 'Pending — display only; not sent. Access remains restricted.'
              : 'Online simulation — requests are display only; no parent is connected.',
      });
    }
    return Object.freeze({ dispatch, view });
  }
  const api = Object.freeze({ createModel, fixture, fixtureService });
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.ChildPreview = api;
})(globalThis);
