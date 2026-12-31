/* MIT. Local DOM adapter; no transport, persistence, launch or approval API. */
(function () {
  'use strict';
  const model = ChildPreview.createModel();
  const element = id => document.getElementById(id);
  const write = (id, value) => {
    if (element(id).textContent !== value) element(id).textContent = value;
  };
  function render() {
    const view = model.view();
    element('desktop').className = `desktop ${view.layout}`;
    element('desktop').hidden = view.closed;
    element('closed-panel').hidden = !view.closed;
    element('desktop').setAttribute('aria-busy', view.state === 'loading');
    for (const layout of ['guided', 'standard']) {
      element(layout).setAttribute('aria-pressed', view.layout === layout);
    }
    write('profile', view.name);
    write('workspace', view.layout === 'guided' ? 'Guided · one simple space' : 'Standard · workspace illustration');
    write('layout-description', view.layout === 'guided'
      ? 'Big targets. A simple space. The same restrictions.'
      : 'Compact targets and a familiar workspace bar. The same restrictions.');
    write('reason', view.reason);
    write('countdown', view.countdown);
    element('warning').hidden = !view.warning;
    write('state-message', view.stateMessage);
    write('request-status', view.requestStatus);
    element('request').disabled = !view.canRequest;
    // Stable text nodes for status; no HTML insertion or user-controlled markup.
    if (render.targets !== view.targets) {
      element('targets').replaceChildren(...view.targets.map(target => {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'activity';
        button.disabled = true;
        button.textContent = `${target.icon}  ${target.title} · ${target.detail} · unavailable`;
        return button;
      }));
      render.targets = view.targets;
    }
    write('service-status', 'Fixture service decision: restricted · immutable synthetic value. No real service tested.');
  }
  function dispatch(action) { model.dispatch(action); render(); }
  for (const layout of ['guided', 'standard']) {
    element(layout).addEventListener('click', () => dispatch({ type: 'layout', value: layout }));
  }
  element('scenario').addEventListener('change', event => dispatch({ type: 'scenario', value: event.target.value }));
  element('online').addEventListener('change', event => dispatch({ type: 'online', value: event.target.checked }));
  element('request').addEventListener('click', () => {
    dispatch({ type: 'request' });
    element('request-status').focus();
  });
  element('close').addEventListener('click', () => {
    dispatch({ type: 'close' });
    element('reopen').focus();
  });
  element('reopen').addEventListener('click', () => {
    dispatch({ type: 'reopen' });
    element('close').focus();
  });
  render();
  // Browser scheduling can throttle: this is deliberately not an elapsed-time authority.
  setInterval(() => dispatch({ type: 'tick', seconds: 1 }), 1000);
})();
