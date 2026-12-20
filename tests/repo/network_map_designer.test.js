'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Script } = require('node:vm');
const source = fs.readFileSync(path.resolve(__dirname, '../../portal/public/assets/js/network_map_designer.js'), 'utf8');
const js = source
  .replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/[^\n]*/g, '$1');

test('network_map_designer swaps only parsed fragments and uses no unsafe markup, dialogs, storage or console', () => {
  assert.doesNotThrow(() => new Script(source, { filename: 'network_map_designer.js' }));
  assert.doesNotMatch(js, /\b(?:innerHTML|insertAdjacentHTML|outerHTML|localStorage|sessionStorage|cookie)\b/);
  assert.doesNotMatch(js, /\b(?:confirm|alert|prompt)\s*\(|\bconsole\s*(?:\.|\[)/);
  assert.match(js, /new\s+DOMParser\s*\(/);
  assert.match(js, /\.replaceWith\s*\(/);
});

test('network_map_designer fetches only the edit endpoint and its own canvas', () => {
  const calls = [...js.matchAll(/\bfetch\s*\(\s*/g)];
  const targets = calls.map(call => {
    const argument = js.slice(call.index + call[0].length);
    const literal = argument.match(/^['"](network_map_edit\.php|network_map_designer\.php)(?:\?[^'"]*['"]|['"]\s*[,)]|['"]\s*\+\s*['"]\?)/);
    assert.ok(literal, 'fetch must start with a fixed map endpoint: ' + argument.slice(0, 80));
    return literal[1];
  });
  assert.deepEqual([...new Set(targets)].sort(), ['network_map_designer.php', 'network_map_edit.php']);
  assert.doesNotMatch(js, /\b(?:XMLHttpRequest|sendBeacon|WebSocket)\b/);
});
