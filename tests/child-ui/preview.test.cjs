/* MIT. No packages, browser, sockets or OS integration. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const api = require('./model.js');
const read = name => fs.readFileSync(path.join(__dirname, name), 'utf8');

test('initial view shows fictional countdown, warning, reason and offline status', () => {
  const view = api.createModel().view();
  assert.equal(view.countdown, '04:30');
  assert.equal(view.warning, true);
  assert.equal(view.name, 'Robin · fictional profile');
  assert.match(view.reason, /paused/);
  assert.match(view.requestStatus, /Offline.*unavailable/);
  assert.equal(view.canRequest, false);
  assert.equal(view.accessGranted, false);
});

test('layout changes presentation while fixture decision remains identical and frozen', () => {
  const model = api.createModel();
  const decision = api.fixtureService.readDecision();
  assert.ok(Object.isFrozen(decision));
  assert.ok(Object.isFrozen(api.fixture));
  model.dispatch({ type: 'layout', value: 'standard' });
  assert.equal(model.view().layout, 'standard');
  model.dispatch({ type: 'layout', value: 'guided' });
  assert.equal(model.view().layout, 'guided');
  assert.strictEqual(api.fixtureService.readDecision(), decision);
  assert.equal(Reflect.set(decision, 'accessGranted', true), false);
  assert.equal(model.view().accessGranted, false);
});

test('requests are display-only and never grant, unlock or add time', () => {
  const model = api.createModel();
  model.dispatch({ type: 'request' });
  assert.match(model.view().requestStatus, /Offline/);
  model.dispatch({ type: 'online', value: true });
  const before = model.view().countdown;
  model.dispatch({ type: 'request' });
  assert.match(model.view().requestStatus, /Pending.*display only.*not sent/);
  assert.equal(model.view().canRequest, false);
  model.dispatch({ type: 'request' });
  assert.equal(model.view().countdown, before);
  assert.equal(model.view().accessGranted, false);
  model.dispatch({ type: 'online', value: false });
  assert.match(model.view().requestStatus, /Offline.*unavailable/);
});

test('going offline clears unsent pending status before returning online', () => {
  const model = api.createModel();
  model.dispatch({ type: 'online', value: true });
  const before = model.view();
  model.dispatch({ type: 'request' });
  assert.match(model.view().requestStatus, /Pending.*not sent/);
  model.dispatch({ type: 'online', value: false });
  assert.match(model.view().requestStatus, /Offline.*Nothing is sent or queued/);
  assert.equal(model.view().canRequest, false);
  model.dispatch({ type: 'request' }); // Offline attempts cannot queue a request.
  model.dispatch({ type: 'online', value: true });
  assert.equal(model.view().requestStatus, before.requestStatus);
  assert.equal(model.view().canRequest, true);
  assert.equal(model.view().countdown, before.countdown);
  assert.equal(model.view().accessGranted, false);
  model.dispatch({ type: 'request' });
  assert.match(model.view().requestStatus, /Pending.*not sent/);
});

test('closing UI leaves independent immutable fixture decision unchanged in this model only', () => {
  const model = api.createModel();
  const before = api.fixtureService.readDecision();
  model.dispatch({ type: 'close' });
  assert.equal(model.view().closed, true);
  model.dispatch({ type: 'tick', seconds: 30 });
  assert.strictEqual(api.fixtureService.readDecision(), before);
  assert.equal(before.accessGranted, false);
  model.dispatch({ type: 'reopen' });
  assert.equal(model.view().closed, false);
  assert.equal(model.view().countdown, '04:00');
});

test('countdown clamps at zero and warning includes exactly five minutes', () => {
  const model = api.createModel();
  model.dispatch({ type: 'scenario', value: 'long' });
  assert.equal(model.view().countdown, '05:01');
  assert.equal(model.view().warning, false);
  model.dispatch({ type: 'tick', seconds: 1 });
  assert.equal(model.view().warning, true);
  assert.equal(model.view().countdown, '05:00');
  model.dispatch({ type: 'tick', seconds: 600 });
  assert.equal(model.view().countdown, '00:00');
  assert.match(model.view().reason, /expired/);
  assert.equal(model.view().accessGranted, false);
});

for (const state of ['empty', 'loading', 'error']) {
  test(`${state} state has no targets or request capability`, () => {
    const model = api.createModel();
    model.dispatch({ type: 'online', value: true });
    model.dispatch({ type: 'scenario', value: state });
    assert.equal(model.view().state, state);
    assert.deepEqual(model.view().targets, []);
    assert.equal(model.view().canRequest, false);
    assert.equal(model.view().accessGranted, false);
    assert.ok(model.view().stateMessage.length > 0);
  });
}

test('missing, malformed and forged fixture inputs fail closed; structural copies have no authority', () => {
  for (const input of [null, {}, [], 'approved', { accessGranted: true },
    { ...api.fixture }, { ...api.fixture, remainingSeconds: Infinity },
    { name: '<img src=x onerror=alert(1)>' }, JSON.parse('{"__proto__":{"accessGranted":true}}')]) {
    const view = api.createModel(input).view();
    assert.equal(view.state, 'error');
    assert.equal(view.accessGranted, false);
    assert.equal(view.canRequest, false);
    assert.deepEqual(view.targets, []);
    assert.equal(view.countdown, '00:00');
  }
});

test('forged actions and invalid values fail closed, including attempts to approve or launch', () => {
  for (const action of [null, {}, [], { type: 'approve' }, { type: 'unlock' },
    { type: 'launch', value: 'drawing' }, { type: 'request', approved: true },
    { type: 'layout', value: 'admin' }, { type: 'scenario', value: '<script>' },
    { type: 'online', value: 'true' }, { type: 'tick', seconds: -1 },
    { type: 'tick', seconds: NaN }, { type: 'tick', seconds: Infinity },
    { type: 'tick', seconds: 0.1 }, { type: 'tick', seconds: 601 }]) {
    const model = api.createModel();
    model.dispatch(action);
    assert.equal(model.view().state, 'error');
    assert.equal(model.view().accessGranted, false);
    assert.equal(model.view().canRequest, false);
    model.dispatch({ type: 'scenario', value: 'ready' });
    assert.equal(model.view().state, 'error');
  }
});

for (const trap of ['getPrototypeOf', 'ownKeys']) {
  test(`throwing Proxy ${trap} latches a generic fail-closed state`, () => {
    const model = api.createModel();
    model.dispatch({ type: 'online', value: true });
    model.dispatch({ type: 'request' });
    assert.equal(model.view().state, 'ready');
    assert.match(model.view().requestStatus, /Pending/);
    const action = new Proxy({ type: 'scenario', value: 'ready' }, {
      [trap]() { throw new Error('private hostile inspection detail'); },
    });
    assert.doesNotThrow(() => model.dispatch(action));
    const failed = model.view();
    assert.equal(failed.state, 'error');
    assert.equal(failed.countdown, '00:00');
    assert.deepEqual(failed.targets, []);
    assert.equal(failed.canRequest, false);
    assert.equal(failed.accessGranted, false);
    assert.equal(failed.reason, api.createModel(null).view().reason);
    assert.doesNotMatch(JSON.stringify(failed), /private hostile inspection detail|Pending/);
    model.dispatch({ type: 'scenario', value: 'ready' });
    model.dispatch({ type: 'online', value: false });
    model.dispatch({ type: 'online', value: true });
    model.dispatch({ type: 'request' });
    assert.deepEqual(model.view(), failed);
  });
}

test('returned view cannot mutate model state or nested target fixtures', () => {
  const model = api.createModel();
  const view = model.view();
  assert.ok(Object.isFrozen(view));
  assert.ok(Object.isFrozen(view.targets));
  assert.ok(Object.isFrozen(view.targets[0]));
  assert.equal(Reflect.set(view, 'accessGranted', true), false);
  assert.equal(Reflect.set(view.targets[0], 'title', 'forged'), false);
  assert.equal(model.view().accessGranted, false);
});

// Minimal DOM double tests actual app wiring; it does not render or certify accessibility.
function page() {
  class Element {
    constructor() { this.listeners = {}; this.attributes = {}; this.children = []; }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    setAttribute(key, value) { this.attributes[key] = String(value); }
    replaceChildren(...children) { this.children = children; }
    focus() { this.focused = true; }
    fire(type) { this.listeners[type]({ target: this }); }
  }
  const elements = Object.fromEntries([...read('index.html').matchAll(/id="([^"]+)"/g)]
    .map(([, id]) => [id, new Element()]));
  let tick;
  const context = vm.createContext({
    document: { getElementById: id => elements[id], createElement: () => new Element() },
    setInterval: fn => { tick = fn; },
  });
  vm.runInContext(read('model.js'), context);
  vm.runInContext(read('app.js'), context);
  return { elements, tick };
}

test('actual page wiring switches layout, renders disabled targets, status and timer', () => {
  const { elements: e, tick } = page();
  assert.equal(e.countdown.textContent, '04:30');
  assert.equal(e.request.disabled, true);
  e.standard.fire('click');
  assert.equal(e.desktop.className, 'desktop standard');
  assert.equal(e.standard.attributes['aria-pressed'], 'true');
  assert.equal(e.guided.attributes['aria-pressed'], 'false');
  assert.ok(e.targets.children.every(child => child.disabled));
  e.online.checked = true;
  e.online.fire('change');
  e.request.fire('click');
  assert.match(e['request-status'].textContent, /Pending.*not sent/);
  tick();
  assert.equal(e.countdown.textContent, '04:29');
  e.close.fire('click');
  assert.equal(e.desktop.hidden, true);
  assert.equal(e.reopen.focused, true);
  assert.match(e['service-status'].textContent, /restricted/);
  e.reopen.fire('click');
  assert.equal(e.desktop.hidden, false);
  assert.equal(e.close.focused, true);
  e.scenario.value = 'loading';
  e.scenario.fire('change');
  assert.equal(e.targets.children.length, 0);
  assert.equal(e.desktop.attributes['aria-busy'], 'true');
});

test('local document has labels, live status, responsive focus styles and no remote assets', () => {
  const html = read('index.html');
  const css = read('styles.css');
  for (const asset of ['model.js', 'app.js', 'styles.css']) assert.ok(html.includes(`"${asset}"`));
  assert.match(html, /name="viewport"/);
  assert.match(html, /for="scenario"/);
  assert.match(html, /for="online"/);
  assert.match(html, /role="status"/);
  assert.match(html, /href="#desktop"/);
  assert.match(css, /:focus-visible/);
  assert.match(css, /@media/);
  assert.match(css, /prefers-reduced-motion/);
  assert.doesNotMatch(html + css, /https?:|@import|url\(/);
  assert.doesNotMatch(read('app.js'), /innerHTML|fetch\(|XMLHttpRequest|WebSocket|localStorage|window\.open/);
});
