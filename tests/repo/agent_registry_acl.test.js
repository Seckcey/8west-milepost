'use strict';

/**
 * The agent's registry key (HKLM\SOFTWARE\8WestIT\Agent holds the EnrollKey) is SYSTEM + Administrators
 * only: created that way by the installer, and re-applied and verified by the service at every start.
 * Runs in CI via `node --test "tests/repo/*.test.js"`.
 *
 *   1. Product.wxs creates the key with a protected DACL (MsiLockPermissionsEx SDDL), not the util
 *      extension's PermissionEx, which can only add entries.
 *   2. The legacy-file marker is decided only in the execute sequence, from a clean 0: with the key
 *      locked, a non-elevated UI-sequence search cannot read the existing PortalUrl and would carry a
 *      wrong marker of 1 into the server.
 *   3. The service restricts the key before it loads configuration, warns when it cannot, and the
 *      EnrollKey value is kept (401 recovery and upgrades read it).
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

const read = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const stripXmlComments = (s) => s.replace(/<!--[\s\S]*?-->/g, '');
const WXS = stripXmlComments(read('agent/installer/Product.wxs'));
const ACL = read('agent/EightWestAgent/AgentRegistryAcl.cs');
const WORKER = read('agent/EightWestAgent/Worker.cs');

function block(src, open, close) {
  const i = src.indexOf(open);
  assert.ok(i >= 0, `${open} must exist`);
  const j = src.indexOf(close, i);
  assert.ok(j > i, `${close} must close ${open}`);
  return src.slice(i, j + close.length);
}

test('the installer creates the key locked: SYSTEM + Administrators, protected, inherited by subkeys', () => {
  const key = block(WXS, '<RegistryKey Root="HKLM" Key="SOFTWARE\\8WestIT\\Agent"', '</RegistryKey>');
  assert.match(key, /<RegistryKey Root="HKLM" Key="SOFTWARE\\8WestIT\\Agent" ForceCreateOnInstall="yes">/,
    'the key row must exist for the permission entry to attach to');
  assert.match(key, /<PermissionEx Id="pxAgentRegistryKey" Sddl="D:PAI\(A;CI;KA;;;SY\)\(A;CI;KA;;;BA\)" \/>/,
    'protected DACL (P), SYSTEM and Administrators full control (KA), container-inherit (CI), nothing else');
  assert.doesNotMatch(key, /util:PermissionEx/, 'the util extension only adds entries; it cannot remove the inherited Users read');
  assert.match(key, /<RegistryValue Type="string" Name="EnrollKey" Value="\[ENROLLKEY\]" \/>/, 'the EnrollKey value is still written');
});

test('the legacy-file marker is reset and decided only in the execute sequence', () => {
  const exec = block(WXS, '<InstallExecuteSequence>', '</InstallExecuteSequence>');
  const ui = block(WXS, '<InstallUISequence>', '</InstallUISequence>');
  assert.match(WXS, /<CustomAction Id="ResetPortalDefaultedForLegacyFile"\s+Property="PORTALDEFAULTEDFORLEGACYFILE" Value="0" \/>/);
  assert.match(exec, /<Custom Action="ResetPortalDefaultedForLegacyFile" After="AppSearch" \/>/, 'reset unconditionally, right after the search');
  assert.match(exec, /<Custom Action="MarkPortalDefaultedForLegacyFile" After="ResetPortalDefaultedForLegacyFile"/, 'then decided from that clean 0');
  assert.match(exec, /<Custom Action="PreserveEnrollKey32" After="MarkPortalDefaultedForLegacyFile"/, 'the preserve chain still follows');
  assert.doesNotMatch(ui, /PortalDefaultedForLegacyFile/, 'the UI sequence never touches the marker');
  assert.match(ui, /<Custom Action="PreserveEnrollKey32" After="AppSearch"/, 'the UI preserve chain starts at the search');
});

test('the service restricts the key before loading configuration, and warns when it cannot', () => {
  const applyAt = WORKER.indexOf('AgentRegistryAcl.Apply()');
  const loadAt = WORKER.indexOf('SetWorkerConfig(Config.Load());');
  assert.ok(applyAt > 0 && loadAt > applyAt, 'the ACL step runs before Config.Load');
  assert.match(read('agent/EightWestAgent/WorkerFrontera.cs'), /private void SetWorkerConfig\(Config config\)\s*\{[\s\S]{0,400}_cfg = config;/,
    'what was loaded becomes the configuration of this run');
  assert.match(WORKER, /if \(AgentRegistryAcl\.NeedsAttention\(registryAcl\)\)\s*Log\.Warn\(/, 'a failed or unverified result is logged as a warning');
  assert.match(ACL, /r\.Inheritance != InheritanceFlags\.ContainerInherit \|\| r\.Propagation != PropagationFlags\.None/,
    'both rules must be ContainerInherit with no propagation flags');
  assert.match(ACL, /security\.SetAccessRuleProtection\(isProtected: true, preserveInheritance: false\);/, 'inheritance from HKLM\\SOFTWARE is cut');
  assert.doesNotMatch(ACL, /GetValue\(|SetValue\(|DeleteValue\(/, 'the ACL step never reads, writes or deletes a value (the EnrollKey stays)');
});

test('the enrollment key is remembered in the machine-only state file and restored over a placeholder, never logged', () => {
  const GUARD = read('agent/EightWestAgent/EnrollKeyGuard.cs');
  const STATE = read('agent/EightWestAgent/AgentState.cs');
  assert.match(STATE, /public string LastGoodEnrollKey \{ get; set; \} = "";/, 'the last-good key lives in state.json');
  const loadAt = WORKER.indexOf('_state = AgentState.Load();');
  const guardAt = WORKER.indexOf('EnrollKeyGuard.Apply(_state)');
  assert.ok(loadAt > 0 && guardAt > loadAt, 'the guard runs after the state file is loaded');
  assert.match(WORKER, /if \(enrollKeyGuard == "restored"\)\s*\{[\s\S]{0,400}SetWorkerConfig\([^;]*Config\.Load\(\)[^;]*\);/, 'a restored key is picked up for this run');
  assert.match(GUARD, /public const string Placeholder = "8WESTIT-ENROLLKEY-PLACEHOLDER-0000000000000000000000000000000000";/,
    'the placeholder matches Product.wxs EnrollDefault');
  assert.match(read('agent/installer/Product.wxs'), /EnrollDefault = "8WESTIT-ENROLLKEY-PLACEHOLDER-0000000000000000000000000000000000"/);
  assert.match(GUARD, /if \(IsMissingOrPlaceholder\(registryValue\) && IsRealKey\(lastGood\)\) return Action\.RestoreRegistry;/,
    'only a real remembered key is ever written back');
  assert.doesNotMatch(GUARD, /\bLog\.|RuntimeDiagnostics\.Phase\(/, 'the guard itself logs nothing: it returns a key-free summary');
  assert.doesNotMatch(WORKER, /(Log\.\w+|RuntimeDiagnostics\.Phase)\([^;]*(LastGoodEnrollKey|_cfg\.EnrollKey)/, 'Worker.cs never logs the key or puts it in diagnostics');
});

test('the agent harness never crashes on a denied registry or an unhandled error', () => {
  const HARNESS = read('agent/EightWestAgent.Tests/Program.cs');
  const main = block(HARNESS, 'private static int Main(string[] args)', 'private static int RunAll(string[] args)');
  assert.match(main, /^\s*private static int Main\(string\[\] args\)\s*\{\s*InstallCrashGuard\(\);/, 'the crash guard is installed before anything runs');
  assert.match(main, /return RunAll\(args\);\s*\}\s*catch \(Exception ex\)\s*\{[\s\S]*?return CrashExitCode;/, 'an error thrown out of the run becomes an exit code');
  const guard = block(HARNESS, 'private static void InstallCrashGuard()', 'private static int RunSelf(');
  assert.match(guard, /SetErrorMode\(SetErrorMode\(0\) \| SEM_FAILCRITICALERRORS \| SEM_NOGPFAULTERRORBOX \| SEM_NOOPENFILEERRORBOX\)/, 'Windows error boxes are off for the harness');
  assert.match(guard, /AppDomain\.CurrentDomain\.UnhandledException \+=[\s\S]*?Environment\.Exit\(CrashExitCode\);/, 'an error on any thread is written and exits non-zero');

  // Every check against a real registry key runs through RealKeyCheck.
  assert.ok((HARNESS.match(/RealKeyCheck\("the real-key [a-z ]+ check", \(\) =>/g) || []).length >= 2,
    'the real-key registry checks run inside RealKeyCheck');
  const check = block(HARNESS, 'private static void RealKeyCheck(string what, Action body, Action cleanup)', 'internal static string SummaryLine(');
  assert.match(check, /try \{ body\(\); \}\s*catch \(TestKeyDenied ex\)\s*\{[\s\S]*?\}\s*catch \(Exception ex\)\s*\{\s*_failed\+\+;/,
    'only a denied test key can be a skip; anything else the body throws is a failure');
  assert.match(check, /finally\s*\{\s*try \{ cleanup\(\); \} catch \{ \}\s*\}/, 'a clean-up error never replaces the original one');
  const testKey = block(HARNESS, 'private static void TestKey(Action step)', 'private static void RealKeyCheck(');
  assert.match(testKey, /try \{ step\(\); \}\s*catch \(UnauthorizedAccessException ex\) \{ throw new TestKeyDenied\(ex\); \}\s*catch \(System\.Security\.SecurityException ex\) \{ throw new TestKeyDenied\(ex\); \}/,
    'a denial is marked only for the harness\'s own steps on its test key');
  // The code under test is never run through TestKey, so its access errors stay failures.
  for (const m of HARNESS.matchAll(/TestKey\(\(\) =>\s*\{?[^;]*;/g)) {
    assert.doesNotMatch(m[0], /AgentRegistryAcl\.|EnrollKeyGuard\.ApplyTo/, 'the code under test is not wrapped in TestKey');
  }
  assert.match(HARNESS, /internal static string TestKeyDeniedKind\(bool sandboxDeclared, bool ci\)\s*\{\s*return sandboxDeclared && !ci \? "skip" : "fail";/,
    'a denied test key fails by default; it is skipped only in a declared sandbox, never in CI');
  assert.match(HARNESS, /return EnvFlagOn\(env\("CI"\)\) \|\| EnvFlagOn\(env\("GITHUB_ACTIONS"\)\) \|\| EnvFlagOn\(env\("TF_BUILD"\)\);/, 'CI is recognised from three variables');
  assert.match(HARNESS, /return skipped > 0 \? passed \+ " passed, " \+ skipped \+ " SKIPPED" : "ALL " \+ passed \+ " ASSERTIONS PASSED";/,
    'the last line says ALL PASSED only when nothing was skipped');
});
