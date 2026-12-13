'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const read = file => fs.readFileSync(path.join(__dirname, '../..', file), 'utf8').replace(/\r/g, '');

test('the every-PR PHP job requires the cross-domain proof with Go installed', () => {
  const ci = read('.github/workflows/ci.yml');
  assert.match(ci, /^  pull_request: *\n(?!    )/m);
  const php = ci.match(/^  php:\n([\s\S]*?)(?=^  [\w-]+:\n)/m)[1];
  assert.match(php, /uses: actions\/setup-go@[0-9a-f]{40}[\s\S]*php portal\/tests\/native_operations_test\.php --go-verifier/);
});

test('the protocol preserves polling and portal ownership and explains the terminal exception', () => {
  const protocol = read('realtime/PROTOCOL.md');
  assert.match(protocol, /Real-time is \*\*purely additive\*\*/);
  assert.match(protocol, /every RT feature has a polling fallback; the PHP portal\s+\+ MySQL remain the single source of truth at all times/);
  assert.match(protocol, /interactive terminal[^\n]*live socket[\s\S]{0,160}new administrator open/i);
});

test('terminal rotation and key delivery always take an explicit platform', () => {
  const source = read('portal/lib/rt_hello.php') + read('portal/lib/terminal_grant.php');
  for (const name of ['mp_enroll_capabilities_json', 'mp_version_below_hello_v2', 'mp_version_sends_hello_v2',
    'mp_heartbeat_rotated', 'mp_heartbeat_revoke_reason', 'mp_heartbeat_caps_under_lock', 'mp_rotation_needed', 'mp_term_heartbeat_key']) {
    const parameters = source.match(new RegExp('function ' + name + '\\(([^)]*)\\)'))[1];
    assert.match(parameters, /string \$platform$/, name);
  }
});

test('Linux terminal has its own platform and version keys and no job type or native operation', () => {
  const caps = read('portal/lib/capabilities.php');
  for (const key of ['linux_realtime_ws', 'linux_terminal', 'linux_terminal_key', 'linux_terminal_off', 'linux_terminal_blocked']) {
    const row = caps.split('\n').find(line => line.trimStart().startsWith("'" + key + "' =>"));
    assert.ok(row && row.includes("'platforms' => ['linux']") && row.includes("'min_version' => '0.3.0'"), key);
  }
  for (const key of ['realtime_ws', 'terminal', 'terminal_v2', 'terminal_v2_capable']) {
    assert.match(caps.split('\n').find(line => line.trimStart().startsWith("'" + key + "'")), /'platforms' => \['windows'\]/);
  }
  const jobs = caps.slice(caps.indexOf('function mp_job_requirements'), caps.indexOf('function mp_agent_job_decision'));
  assert.doesNotMatch(jobs + read('portal/lib/native_contract.php'), /['"][^'"]*terminal[^'"]*['"]/i);
});

test('only Linux admins get the shared reason, and only after the open readiness check refuses', () => {
  const page = read('portal/lib/native_workspace.php');
  const endpoint = read('portal/public/terminal_open.php');
  assert.match(endpoint.slice(0, endpoint.indexOf('enforce_https();')), /^require_once __DIR__ \. '\/\.\.\/lib\/render\.php';$/m);
  assert.match(page, /\$isAdmin && \$platform === 'linux' && !\$canTerminal\s*\? mp_term_linux_status_text\(\$agent, \$online\)/);
  assert.match(endpoint, /if \(!mp_term_linux_ready\(\$agent\)\) \{[^}]*json_err\(mp_term_linux_status_text\(\$agent, \$online\), 409\);/);
  assert.ok(endpoint.indexOf('mp_term_linux_status_text(') < endpoint.indexOf("audit($uid, $agentId, 'terminal_open'"));
});

test('only the Linux branch calls the v3 minter and a signing refusal ends the request', () => {
  const endpoint = read('portal/public/terminal_open.php').replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '');
  assert.match(endpoint, /\$isLinux = mp_agent_platform\(\$agent\) === 'linux';/);
  assert.match(endpoint, /if \(\$isLinux\) \{\s*if \(\$mode !== 'system'\) json_err\([^;]+400\);\s*if \(!mp_term_linux_ready/,
    'Linux refuses other modes even if the shared role table later permits a user shell');
  const mint = endpoint.indexOf('mp_term_mint_grant_v3(');
  const start = endpoint.lastIndexOf('if ($isLinux) {', mint);
  const end = endpoint.indexOf('} else {', mint);
  assert.ok(start > 0 && mint > start && end > mint);
  assert.doesNotMatch(endpoint.slice(start, end), /mp_term_mint_grant(?:_v2)?\(/);
  assert.match(endpoint.slice(mint, end), /if \(\$grant === ''\)[\s\S]*json_err\([^;]+503\);/);
  assert.ok(endpoint.indexOf('mp_term_mint_grant_v2(', end) > end && endpoint.indexOf('mp_term_mint_grant(', end) > end);
  assert.match(endpoint, /if \(\$signedOpen\) \{\s*\$proved = mp_term_verify_ack/);
});

// Allow whitespace and PHP comments between tokens, including in templates and cron sources.
const trivia = String.raw`(?:\s|\/\*[\s\S]*?\*\/|\/\/[^\n]*\n|#[^\n]*\n)*`;
const authorityReference = new RegExp(String.raw`\bMpNativeAuthority${trivia}::${trivia}linuxTerminal\b`, 'i');
const authorityCallable = new RegExp(String.raw`\bMpNativeAuthority(?:${trivia}::${trivia}class|['"])${trivia},${trivia}['"]linuxTerminal['"]`, 'i');
const mintCall = new RegExp(String.raw`\bmp_term_mint_grant_v3${trivia}\(`, 'i');
const mintDeclaration = new RegExp(String.raw`\bfunction\b${trivia}${mintCall.source}`, 'i');

function unauthorizedTerminalCall(file, source) {
  const grantLibrary = file === 'portal/lib/terminal_grant.php';
  if (!grantLibrary && (authorityReference.test(source) || authorityCallable.test(source))) return true;
  if (file === 'portal/public/terminal_open.php') return false;
  const calls = grantLibrary ? source.replace(mintDeclaration, '') : source;
  return mintCall.test(calls) || /['"]\\?mp_term_mint_grant_v3['"]/i.test(calls);
}

test('terminal authority stays in the grant library and admin endpoint, status reports stay display-only', () => {
  const violations = [];
  for (const root of ['portal/lib', 'portal/public', 'portal/cron', 'portal/resources']) {
    const entries = fs.readdirSync(path.join(__dirname, '../..', root), {recursive: true, withFileTypes: true});
    for (const entry of entries) {
      if (!entry.isFile()) continue;
      const file = path.relative(path.join(__dirname, '../..'), path.join(entry.parentPath, entry.name)).split(path.sep).join('/');
      const source = read(file);
      if (unauthorizedTerminalCall(file, source)) violations.push(file);
      let rest = source;
      if (file === 'portal/lib/capabilities.php') {
        rest = rest.replace(/^function mp_capabilities_registry\([\s\S]*?^}/m, '')
          .replace(/in_array\(\$capability, \[[^\]]*\], true\)/, '');
      }
      if (file === 'portal/lib/terminal_grant.php') rest = rest.replace(/^function mp_term_linux_status\([\s\S]*?^}/m, '');
      if (/linux_terminal_(off|blocked)/i.test(rest)) violations.push(file);
    }
  }
  assert.deepEqual(violations, []);
});

test('the call-site guard catches calls in jobs, actions, tasks, pages and the minter library itself', () => {
  const library = 'portal/lib/terminal_grant.php';
  const declaration = 'function mp_term_mint_grant_v3($key) {}';
  const call = '\\MP_TERM_MINT_GRANT_V3 ( $key );';
  const sign = '\\MpNativeAuthority /* authority */ :: linuxTerminal(...);';
  for (const file of ['portal/lib/jobs.php', 'portal/lib/westy.php', 'portal/cron/check.php', 'portal/public/customer.php', 'portal/resources/page.phtml']) {
    assert.equal(unauthorizedTerminalCall(file, call), true, file);
    assert.equal(unauthorizedTerminalCall(file, sign), true, file);
  }
  assert.equal(unauthorizedTerminalCall(library, declaration + sign), false);
  assert.equal(unauthorizedTerminalCall(library, declaration + call), true);
  assert.equal(unauthorizedTerminalCall('portal/public/terminal_open.php', call), false);
  assert.equal(unauthorizedTerminalCall('portal/public/terminal_open.php', sign), true);
  assert.equal(unauthorizedTerminalCall('portal/lib/jobs.php', "call_user_func('mp_term_mint_grant_v3', ...$args);"), true);
  assert.equal(unauthorizedTerminalCall('portal/lib/jobs.php', "[MpNativeAuthority::class, 'linuxTerminal']"), true);
});

test('the picker asks for the computer name and describes the selected operating system', () => {
  for (const platform of ['linux', 'windows']) {
    let click, dialog;
    const name = 'Device <1>';
    const button = {
      getAttribute: key => ({'data-term-open':'17', 'data-name':name, 'data-platform':platform})[key],
      addEventListener: (_, fn) => { click = fn; },
    };
    const root = { getAttribute: () => null, querySelectorAll: () => [button] };
    const window = { addEventListener() {}, mpConfirm(opts) { dialog = opts; return Promise.resolve(null); } };
    vm.runInNewContext(read('portal/public/assets/js/terminal.js'), {
      document: { getElementById: id => id === 'mp-term' ? root : null }, window,
    });
    click();
    assert.ok(dialog.title.includes(name));
    assert.equal(dialog.field.label, 'Type the computer name to continue');
    if (platform === 'linux') {
      assert.match(dialog.body, /a root shell on this Linux computer/);
      assert.doesNotMatch(dialog.body, /PowerShell|SYSTEM/);
    } else assert.equal(dialog.body, 'This opens PowerShell as SYSTEM. Commands have full control of the computer.');
  }
});

test('a fleet without the Linux transport keeps the existing Windows page messages', () => {
  const picker = read('portal/public/terminal.php');
  assert.match(picker, /if \(\$hasLinuxTransport\):[\s\S]*?Windows or Linux computer[\s\S]*?else:[\s\S]*?Type commands on a Windows computer as they run/);
  assert.match(picker, /if \(\$hasLinuxTransport\):[\s\S]*?supported agent with its terminal available[\s\S]*?else:[\s\S]*?It needs a Windows computer with a current/);
});
