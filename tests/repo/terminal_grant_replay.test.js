'use strict';

/**
 * A terminal grant opens at most one terminal on the agent.
 * Runs in CI via `node --test "tests/repo/*.test.js"`.
 *
 *   1. The memory of used grants is one object for the whole process, handed to TerminalManager by
 *      RealtimeClient. The supervisor rebuilds RealtimeClient after a dropped socket; a memory owned
 *      by the manager would be emptied inside the same process.
 *   2. The estimate that retires a nonce never falls, and it also rejects the retired grant.
 *      Forward gaps and service starts cover a full grant window.
 *   3. A full memory refuses new grants (it never forgets a live one) and logs a warning.
 *   4. A grant may expire at most 150 s ahead; the portal mints 120 s or less. The portal, the
 *      agent and the realtime backend all use that one ceiling.
 *   5. The heartbeat reads the portal's rotate_token directive after the terminal key step, which
 *      never throws, so a failed state save cannot skip it.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

const read = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const stripCs = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '').replace(/([^:"'])\/\/.*$/gm, '$1');
const GUARD = read('agent/EightWestAgent/TerminalGrantReplayGuard.cs');
const CLOCK = read('agent/EightWestAgent/TerminalClockFile.cs');
const MANAGER = read('agent/EightWestAgent/TerminalManager.cs');
const RT = read('agent/EightWestAgent/RealtimeClient.cs');
const WORKER = read('agent/EightWestAgent/Worker.cs');
const STATE = read('agent/EightWestAgent/AgentState.cs');
const TESTS = read('agent/EightWestAgent.Tests/TerminalGrantV2Tests.cs');

test('the used-grant memory is process-wide and outlives a rebuilt realtime client', () => {
  assert.match(GUARD, /public static readonly TerminalGrantReplayGuard ProcessWide = new TerminalGrantReplayGuard\(\);/,
    'one memory exists for the life of the process');
  assert.match(stripCs(RT), /TerminalGrantReplayGuard\.ProcessWide\.Start\(\);\s*_terminal = new TerminalManager\(/,
    'realtime starts the shared clock before constructing its manager');
  assert.match(RT, /_terminal = new TerminalManager\(tokenProvider, _terminalSink,\s*terminalCredentialsProvider: \(\) => _state\.GetTerminalCredentials\(\),\s*replayGuard: TerminalGrantReplayGuard\.ProcessWide\);/,
    'the realtime client hands the process-wide memory to its terminal manager');
  assert.equal((stripCs(RT).match(/new TerminalManager\(/g) || []).length, 1, 'and builds a terminal manager in one place only');
  assert.match(MANAGER, /_replayGuard = replayGuard \?\? TerminalGrantReplayGuard\.ProcessWide;/,
    'a manager given no memory of its own uses the process-wide one, never a private empty one');
  const code = stripCs(MANAGER);
  assert.doesNotMatch(code, /_usedGrantNonces|Dictionary<string, long>/, 'the terminal manager keeps no used-grant memory of its own');
  assert.doesNotMatch(code, /new TerminalGrantReplayGuard\(/, 'and never creates one');
});

test('a grant is checked, then recorded in one step, before any shell is started', () => {
  const open = stripCs(MANAGER.slice(MANAGER.indexOf('public TerminalOpenResult Open('), MANAGER.indexOf('private void OnShellOutput(') > 0
    ? MANAGER.indexOf('private void OnShellOutput(') : MANAGER.length));
  const at = (needle) => { const i = open.indexOf(needle); assert.ok(i >= 0, `${needle} must be in Open()`); return i; };
  const pruneAt = at('_replayGuard.Prune();');
  const validateAt = at('TryValidateGrant(grant,');
  const refuseAt = at('_replayGuard.WouldRefuse(snonce, expiry)');
  const busyAt = at('_sessions.Count >= MaxSessions');
  const useAt = at('if (!_replayGuard.TryUse(snonce, expiry, now))');
  const spawnAt = at('_spawner.Spawn(');
  assert.ok(pruneAt < validateAt && validateAt < refuseAt && refuseAt < useAt && useAt < busyAt && busyAt < spawnAt,
    'prune, validate, refuse a used grant, record, busy check, then spawn');
  assert.match(open, /if \(!_replayGuard\.TryUse\(snonce, expiry, now\)\)\s*return TerminalOpenResult\.Denied\(ReasonGrantInvalid\);/,
    'a grant that cannot be recorded is refused');
  assert.match(stripCs(GUARD), /public bool TryUse\([^)]*\)\s*\{\s*lock \(_gate\)\s*\{\s*AdvanceLocked\(wallNowUnix\);\s*if \(RefusedLocked\(snonce, expiryUnix, _lastMono\)\) return false;\s*_expiryByNonce\.Add\(snonce, expiryUnix\);/,
    'the shared guard rechecks and consumes the nonce under one lock');
});

test('the elapsed estimate retires nonces and refuses grants through their expiry', () => {
  const code = stripCs(GUARD);
  assert.match(code, /_monotonicSeconds = monotonicSeconds \?\? \(\(\) => \(long\)\(GetTickCount64\(\) \/ 1000\)\);/,
    'elapsed seconds come from the boot tick counter');
  assert.match(code, /var mono = _monotonicSeconds\(\);\s*if \(mono > _lastMono\) _lastMono = mono;/,
    'a timer that steps back is held at its highest value');
  assert.match(code, /if \(!TryReadElapsedLocked\(\)\) return;\s*var mono = _lastMono;\s*if \(_file != null\) wall = _wallSeconds\(\);/,
    'the running guard pairs each elapsed reading with its own wall reading');
  assert.match(code, /if \(_elapsedFailed\) return true;/, 'grants require an elapsed reading');
  assert.match(code, /if \(_expiryByNonce\[nonce\] \+ TerminalManager\.GrantReplayClockSkewSecs <= _clock\.est\)\s*_expiryByNonce\.Remove\(nonce\);/,
    'only the estimate can retire an entry after the retention margin');
  assert.equal((code.match(/_expiryByNonce\.(Remove|Clear)\(/g) || []).length, 1, 'one retirement path');
  assert.match(code, /if \(_clock != null && _clock\.Refuses\(expiryUnix\)\)\s*\{[^{}]*return true;\s*\}/);
  assert.match(code, /if \(expiry <= Math\.Max\(_floor, est\)\) return true;/);
  assert.match(code, /foreach \(var span in closed\)\s*if \(expiry >= span\.from && expiry <= span\.to \+ Window\) return true;/,
    'each closed span covers both endpoints and one grant window');
  assert.match(code, /var elapsed = mono - tick;[\s\S]*?est \+= elapsed;/);
  assert.match(code, /Tolerance = 5, AgreementSeconds = 600;/);
  assert.match(code, /var high = open\.to \+ elapsed;\s*if \(now < high - Tolerance \|\| now > high \+ Window\) Close\(high\);\s*else open\.to = Math\.Max\(high, now\);/,
    'the projected high reading covers small adjustments and separates jumps beyond a grant window');
  assert.match(code, /else if \(duration >= AgreementSeconds\)\s*\{\s*if \(now > est \+ Tolerance\) adopted = true;\s*est = Math\.Max\(est, now\);/,
    'wall agreement can only raise the estimate');
  assert.match(code, /if \(gap > Tolerance\) _floor = Math\.Max\(_floor, est \+ Window\);/);
  assert.match(code, /const int Window = TerminalManager\.MaxGrantFutureSecs;/);
  assert.match(code, /var elapsed = identity != null && boot == identity && mono >= tick \? mono - tick : 0;\s*est \+= elapsed;[\s\S]*?if \(persisted\) _floor = est \+ Window \+ SaveSeconds \+ SaveMargin \+ 1;\s*if \(open != null\) Close\(open\.to \+ elapsed\);/,
    'startup advances the estimate and span together and includes the save interval, retry margin and rounding');
  assert.match(code, /const int SaveMargin = 5;/);
  assert.match(code, /_clock\.tick - _savedTick > SaveSeconds \+ TerminalClockState\.SaveMargin;/,
    'saves use the same retry margin as startup');
  assert.match(code, /if \(_storageFailed \|\| string\.IsNullOrEmpty\(snonce\)\) return true;/);
  assert.match(code, /const int SaveSeconds = 30;/);
  assert.match(code, /new Timer\(_ => Tick\(\), null, SaveSeconds \* 1000, SaveSeconds \* 1000\);[\s\S]*?AppDomain\.CurrentDomain\.ProcessExit \+=[\s\S]*?Tick\(\);/,
    'both the periodic timer and process exit checkpoint the clock');
  assert.match(stripCs(CLOCK), /RegistryOptions\.Volatile,\s*AgentRegistryAcl\.BuildMachineOnly\(\)/,
    'the boot key is volatile and machine-only at creation');
});

test('a full memory refuses new grants and says so', () => {
  const code = stripCs(GUARD);
  assert.match(code, /if \(_expiryByNonce\.Count >= _capacity\)\s*\{[\s\S]*?_warn\("Terminal: the memory of used terminal grants is full \("[\s\S]*?return true;\s*\}/,
    'full means refuse, with a warning');
  assert.doesNotMatch(code.slice(code.indexOf('if (_expiryByNonce.Count >= _capacity)')), /_expiryByNonce\.Remove|_expiryByNonce\.Clear/,
    'a full memory never forgets a live grant to make room');
  assert.match(code, /mono - _lastFullWarningMono >= FullWarningEverySecs/, 'the warning is rate-limited');
  assert.match(MANAGER, /public const int MaxUsedGrantNonces = 256;/, 'the capacity is pinned');
});

test('a grant may expire at most 150 s ahead', () => {
  assert.match(MANAGER, /public const int MaxGrantFutureSecs = 150;/, 'the agent accepts at most 150 s of future expiry');
  assert.equal((stripCs(MANAGER).match(/exp - now > MaxGrantFutureSecs/g) || []).length, 2, 'for both grant versions');
  assert.match(read('portal/lib/terminal_grant.php'), /const MP_TERM_GRANT_TTL\s*=\s*(\d+);/, 'the portal lifetime is a named constant');
  const ttl = Number(read('portal/lib/terminal_grant.php').match(/const MP_TERM_GRANT_TTL\s*=\s*(\d+);/)[1]);
  assert.ok(ttl > 0 && ttl <= 120, `the portal mints grants of 120 s or less (found ${ttl})`);
  // The portal's own check has the same ceiling as the agent's, for both grant versions.
  const PORTAL = read('portal/lib/terminal_grant.php');
  const portalCeiling = Number((PORTAL.match(/const MP_TERM_GRANT_MAX_FUTURE = (\d+);/) || [])[1]);
  const agentCeiling = Number((MANAGER.match(/public const int MaxGrantFutureSecs = (\d+);/) || [])[1]);
  assert.equal(portalCeiling, 150, 'the portal accepts at most 150 s of future expiry');
  assert.equal(portalCeiling, agentCeiling, 'the portal and the agent use the same ceiling');
  assert.ok(ttl < portalCeiling, 'and it is above what the portal mints');
  assert.equal((PORTAL.match(/\$expN - \$now > MP_TERM_GRANT_MAX_FUTURE/g) || []).length, 2, 'applied to v1 and v2 grants');
  // The realtime backend's shape check uses the same ceiling too, so the three can never drift.
  const BACKEND = read('realtime/backend/src/terminal.js');
  const backendCeiling = Number((BACKEND.match(/const GRANT_MAX_FUTURE_SECS = (\d+);/) || [])[1]);
  assert.equal(backendCeiling, 150, 'the realtime backend accepts at most 150 s of future expiry');
  assert.deepEqual([portalCeiling, agentCeiling, backendCeiling], [150, 150, 150], 'portal, agent and realtime backend use one ceiling');
  assert.match(BACKEND, /if \(grant\.exp - now > GRANT_MAX_FUTURE_SECS\) return \{ ok: false \};/, 'applied when the backend parses a grant');
  assert.match(read('realtime/backend/test/terminal.test.js'), /assert\.strictEqual\(terminal\.GRANT_MAX_FUTURE_SECS, 150\);/,
    'and pinned by the realtime backend test');
});

test('a failed terminal-state save cannot skip the rotate_token directive', () => {
  const beat = stripCs(WORKER.slice(WORKER.indexOf('private int Heartbeat()'), WORKER.indexOf('private void PushHeartbeatQuiet(') > 0
    ? WORKER.indexOf('private void PushHeartbeatQuiet(') : WORKER.indexOf('private int Heartbeat()') + 6000));
  const applyAt = beat.indexOf('_state.ApplyTerminalHeartbeat(_cfg.PortalUrl, resp);');
  const rotateAt = beat.indexOf('if (resp.ContainsKey("rotate_token") && resp["rotate_token"] is bool && (bool)resp["rotate_token"])');
  assert.ok(applyAt > 0 && rotateAt > applyAt, 'the directive is read after the terminal key step, on every heartbeat');
  const apply = STATE.slice(STATE.indexOf('public bool ApplyTerminalHeartbeat('), STATE.indexOf('public bool ApplyTerminalHeartbeat(') + 2600);
  assert.match(apply, /try \{ Save\(\); \}\s*catch \(Exception ex\)\s*\{[\s\S]*?return false;\s*\}/, 'a failed save is caught there and reported, never thrown');
  assert.match(WORKER, /!resp\.TryGetValue\("token", out var value\) \|\| !\(value is string token\) \|\| string\.IsNullOrWhiteSpace\(token\)\)[\s\S]*?return false;[\s\S]*?_state\.ApplyEnrollmentToken\(token\);/,
    'enrollment validates its new token before storing it through the state and resetting the terminal identity pin');
  assert.match(TESTS, /"terminal save failure does not skip the portal's rotate_token directive"/, 'and the harness proves it end to end');
});
