'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../../portal/public/assets/js/terminal.js'), 'utf8');
const flush = () => new Promise(resolve => setImmediate(resolve));

// Open through the real picker and put the socket into the state where onData sends input.
async function session(selection = '', clipboardAvailable = true) {
  const frames = [], writes = [], pastes = [], dialogs = [], listeners = {};
  let click, socket, term, reads = 0, clears = 0;
  const button = {
    getAttribute: key => ({'data-term-open': '17', 'data-name': 'Sample', 'data-platform': 'windows'})[key],
    addEventListener: (_, fn) => { click = fn; },
  };
  const root = { getAttribute: () => null, querySelectorAll: () => [button] };
  const toasts = [];
  const screen = {
    addEventListener(type, fn, options) { (listeners[type] ||= []).push({fn, options}); },
  };
  const elements = {'mp-term': root, 'mp-term-session': {}, 'mp-term-device': {}, 'mp-term-screen': screen};
  const clipboard = {
    async writeText(text) { writes.push(text); },
    async readText() { reads++; return 'a\nb'; },
  };
  const navigator = { clipboard: clipboardAvailable ? clipboard : undefined };
  const window = {
    navigator, addEventListener() {}, mpToast(message) { toasts.push(message); },
    mpConfirm(options) {
      if (options.field) return Promise.resolve('Sample');
      return new Promise(resolve => dialogs.push({options, resolve}));
    },
  };
  class Terminal {
    constructor(options) { term = this; this.options = options; }
    loadAddon() {}
    open(element) { this.element = element; }
    reset() {}
    focus() {}
    onData(fn) { this.input = fn; }
    attachCustomKeyEventHandler(fn) { this.handler = fn; }
    hasSelection() { return !!selection; }
    getSelection() { return selection; }
    clearSelection() { selection = ''; clears++; }
    paste(text) { pastes.push(text); this.input(text); }
  }
  class WebSocket {
    constructor() { socket = this; this.readyState = 1; }
    send(data) { frames.push(JSON.parse(data).t); }
  }
  vm.runInNewContext(source, {
    window, navigator, document: { getElementById: id => elements[id] || null },
    Terminal, FitAddon: { FitAddon: class { fit() {} } }, WebSocket, URLSearchParams, TextEncoder, btoa,
    fetch: async () => ({json: async () => ({ok: true})}), setInterval() {}, clearInterval() {},
  });
  click();
  await flush();
  socket.onopen();
  socket.onmessage({data: JSON.stringify({t: 'term_ready', d: {sid: 'sample'}})});
  function key(key, shiftKey = false, type = 'keydown') {
    assert.equal(typeof term.handler, 'function', 'terminal needs a custom clipboard key handler');
    return term.handler({type, key, shiftKey, ctrlKey: true, preventDefault() {}, stopPropagation() {}});
  }
  function fire(type, text, shiftKey = false) {
    assert.ok(listeners[type], 'missing terminal ' + type + ' listener');
    const event = {
      type, shiftKey, defaultPrevented: false, clipboardData: { getData: () => text },
      stopped: false,
      preventDefault() { this.defaultPrevented = true; },
      stopPropagation() { this.stopped = true; },
      stopImmediatePropagation() { this.stopped = true; },
    };
    for (const {fn, options} of listeners[type]) {
      // xterm stops paste at its textarea or element. Only capture sees it first.
      if (type === 'paste') assert.ok(options === true || options?.capture === true, 'capture paste before xterm');
      fn(event);
    }
    if (type === 'paste') assert.equal(event.stopped, event.defaultPrevented, 'only guarded pastes stop before xterm');
    return event.defaultPrevented;
  }
  return {key, fire, term, frames, writes, pastes, dialogs, clipboard, toasts,
    get reads() { return reads; }, get clears() { return clears; }};
}

test('Ctrl+C copies and clears the selection without sending an interrupt', async () => {
  const s = await session('selected');
  assert.equal(s.key('c'), false);
  await flush();
  assert.deepEqual(s.writes, ['selected']);
  assert.deepEqual(s.toasts, ['Copied']);
  assert.equal(s.clears, 1);
  assert.ok(!s.frames.includes('term_in'));
});

test('Ctrl+C without a selection still interrupts', async () => {
  assert.equal((await session()).key('c'), true);
});

test('Ctrl+Shift+C copies selected text', async () => {
  const s = await session('selected');
  assert.equal(s.key('C', true), false);
  await flush();
  assert.deepEqual(s.writes, ['selected']);
  assert.deepEqual(s.toasts, ['Copied']);
});

test('Ctrl+V and Ctrl+Shift+V leave reading to the paste event', async () => {
  const s = await session();
  assert.equal(s.key('v'), false);
  assert.equal(s.key('V', true), false);
  await flush();
  assert.equal(s.reads, 0);
});

test('clipboard shortcuts ignore events other than keydown', async () => {
  const s = await session('selected');
  for (const type of ['keyup', 'keypress']) {
    for (const key of ['c', 'v']) assert.equal(s.key(key, false, type), true);
  }
  assert.deepEqual(s.writes, []);
});

test('a short single line goes through the native paste', async () => {
  const s = await session();
  assert.equal(s.fire('paste', 'dir'), false);
  assert.equal(s.dialogs.length, 0);
  assert.deepEqual(s.pastes, []);
});

test('multiline paste sends exactly once on confirmation and never on cancel', async () => {
  for (const answer of [true, false]) {
    const s = await session();
    assert.equal(s.fire('paste', 'a\nb'), true);
    assert.equal(s.dialogs.length, 1);
    assert.match(JSON.stringify(s.dialogs[0].options), /2 lines/);
    assert.deepEqual(s.pastes, []);
    s.dialogs[0].resolve(answer);
    await flush();
    assert.deepEqual(s.pastes, answer ? ['a\nb'] : []);
  }
});

test('a trailing Enter sends its original bytes without adding a phantom line', async () => {
  for (const [text, count] of [['dir\n', '1 line'], ['dir\r', '1 line'], ['dir\r\n', '1 line'],
    ['one\r\ntwo\r\n', '2 lines'], ['one\n\ntwo\n', '3 lines'], ['one\n\n', '2 lines']]) {
    const s = await session();
    assert.equal(s.fire('paste', text), true);
    assert.equal(s.dialogs.length, 1);
    assert.equal(s.dialogs[0].options.title, 'Paste ' + count + ' into the terminal?');
    assert.deepEqual(s.pastes, []);
    s.dialogs[0].resolve(true);
    await flush();
    assert.deepEqual(s.pastes, [text]);
  }
});

test('a single line over 2,000 characters needs confirmation', async () => {
  const s = await session();
  assert.equal(s.fire('paste', 'x'.repeat(2001)), true);
  assert.equal(s.dialogs.length, 1);
  assert.deepEqual(s.pastes, []);
});

test('1 MiB with controls and 5,000 lines previews at most five lines before sending', async () => {
  const s = await session();
  const text = ('first\x1b\x00\n2\n3\n4\n5\n' + 'beyond\n'.repeat(4994) + 'end').padEnd(1024 * 1024, 'x');
  assert.equal(s.fire('paste', text), true);
  await flush();
  assert.equal(s.dialogs.length, 1);
  const preview = JSON.stringify(s.dialogs[0].options);
  assert.match(preview, /first/);
  assert.doesNotMatch(preview, /beyond|xxxxxx/);
  assert.equal(s.pastes.length, 0);
  assert.ok(!s.frames.includes('term_in'));
  s.dialogs[0].resolve(true);
  await flush();
  assert.equal(s.pastes.length, 1);
  assert.ok(s.pastes[0] === text);
});

test('right-click copies or guards a paste and preserves native menu fallbacks', async () => {
  const selected = await session('selection');
  assert.equal(selected.fire('contextmenu'), true);
  await flush();
  assert.deepEqual(selected.writes, ['selection']);
  assert.deepEqual(selected.toasts, ['Copied']);
  assert.equal(selected.reads, 0);
  assert.equal(selected.term.options.rightClickSelectsWord, false);
  const s = await session();
  assert.equal(s.fire('contextmenu'), true);
  await flush();
  assert.equal(s.reads, 1);
  assert.equal(s.dialogs.length, 1);
  assert.deepEqual(s.pastes, []);
  s.dialogs[0].resolve(true);
  await flush();
  assert.deepEqual(s.pastes, ['a\nb']);
  delete s.clipboard.readText;
  assert.equal(s.fire('contextmenu'), false);
  for (const selection of ['', 'selected']) {
    const native = await session(selection);
    assert.equal(native.fire('contextmenu', '', true), false);
    assert.equal(native.reads, 0);
    assert.deepEqual(native.writes, []);
  }
});

test('missing clipboard API never turns selected Ctrl+C into an interrupt', async () => {
  const s = await session('selected', false);
  assert.equal(s.key('c'), false);
  assert.doesNotThrow(() => s.fire('contextmenu'));
  await flush();
  assert.deepEqual(s.toasts, []);
  assert.ok(!s.frames.includes('term_in'));
});
