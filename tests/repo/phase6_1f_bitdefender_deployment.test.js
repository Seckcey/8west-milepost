'use strict';
/**
 * Phase 6.1f / Bitdefender 2D — deployment contract guard.
 *
 * This guard exists because the deployment surface is the first Milepost path that downloads and
 * runs third-party software as SYSTEM. Every assertion below is a property that, if it silently
 * stopped holding, would not fail any other test: a generic execution capability quietly
 * satisfying the job, an old agent becoming eligible, a private installer link acquiring a
 * storage location, or a switch drifting on in the sample config.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { REPO_ROOT } = require('./_helpers');

const IN_CI = process.env.GITHUB_ACTIONS === 'true';
const read = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const CAPS = read('portal/lib/capabilities.php');
const DEPLOY = read('portal/lib/bitdefender_deploy.php');
const GATEWAY = read('portal/lib/security_gateway.php');
const CONFIG = read('portal/config/config.sample.php');
const BD_INSTALL = read('portal/public/api/bd_install.php');
const CI = read('.github/workflows/ci.yml');

const runPhp = (t, script, expected) => {
  let stdout;
  try {
    stdout = execFileSync('php', [script], { cwd: REPO_ROOT, encoding: 'utf8' });
  } catch (e) {
    if (e && e.code === 'ENOENT') {
      if (IN_CI) assert.fail(`php is unavailable in CI — ${script} must not skip`);
      t.skip('php CLI not available locally');
      return;
    }
    assert.fail(`${script} failed:\n${(e.stdout || '') + (e.stderr || '')}`);
  }
  assert.match(stdout, expected, stdout);
};

test('the hermetic Bitdefender deployment suite passes', (t) => {
  runPhp(t, 'portal/tests/bitdefender_deploy_test.php', /BITDEFENDER PHASE 2D TESTS PASSED/);
});

test('every SQL statement in the ledger store satisfies the tenancy seam, checked without a database', (t) => {
  runPhp(t, 'portal/tests/bitdefender_deploy_store_seam_test.php', /BITDEFENDER DEPLOY STORE SEAM TESTS PASSED/);
});

test('the computer panel and Protection show client links only when the destination is available', (t) => {
  runPhp(t, 'portal/tests/bitdefender_deploy_panel_test.php', /BITDEFENDER DEPLOY PANEL TESTS PASSED/);
});

test('the capability suite still passes with the new job type in the enum', (t) => {
  runPhp(t, 'portal/tests/capabilities_test.php', /PHASE 6 R3 CAPABILITY TESTS PASSED/);
});

test('the install job has its own capability and its own version floor', () => {
  assert.match(CAPS, /'bitdefender_install' => \['label' => '[^']+', 'platforms' => \['windows'\], 'min_version' => '1\.25\.0'\]/);
  assert.match(
    CAPS,
    /'bitdefender_install' => \['platforms' => \['windows'\], 'capability' => 'bitdefender_install', 'min_agent_version' => '1\.25\.0'\]/,
  );
});

test('the install job never rides a generic execution capability', () => {
  // The job requirement line must name its own capability. If someone ever repoints it at
  // powershell_jobs, winget or lan_scan, an already-deployed agent would instantly become
  // eligible without shipping any installer code.
  const requirement = CAPS.match(/'bitdefender_install' => \['platforms'[^\]]+\]/);
  assert.ok(requirement, 'the bitdefender_install job requirement is missing');
  for (const generic of ['powershell_jobs', 'winget_scan', 'action_winget_install', 'lan_scan', 'action_host_isolate']) {
    assert.ok(!requirement[0].includes(generic), `bitdefender_install must not use ${generic}`);
  }
});

test('deployment cannot be expressed as a generic command payload', () => {
  // Nothing in the deployment library may name a shell, an interpreter or an automation surface.
  for (const forbidden of ['powershell', 'cmd.exe', 'Invoke-', 'shell_exec', 'proc_open', 'automation_template']) {
    assert.ok(!DEPLOY.toLowerCase().includes(forbidden.toLowerCase()),
      `the deployment library must not reference ${forbidden}`);
  }
});

test('only provider evidence can close a deployment', () => {
  // Success may follow either legacy EDR or customer package modules. An agent-reported state
  // reaching succeeded would mean "the installer exited 0" was accepted as "the endpoint is
  // protected", which is the exact failure this slice is designed to prevent.
  assert.match(DEPLOY, /'edr_active' => \['succeeded'\]/);
  const forward = DEPLOY.slice(DEPLOY.indexOf('$forward = ['), DEPLOY.indexOf('];', DEPLOY.indexOf('$forward = [')));
  const producers = forward.split('\n').filter((line) => line.includes("'succeeded'"));
  assert.equal(producers.length, 2, `unexpected success producer:\n${producers.join('\n')}`);
  assert.ok(producers.every(line => /'(edr_active|modules_active)' =>/.test(line)));
});

test('only provider evidence, read by the reconcile loop, moves a deployment past the install', () => {
  // The endpoint page reconciles before it renders, through READ-ONLY gateway readers. The account's list is
  // read together with the report that says whether it is complete.
  assert.match(STORE, /function bd_deploy_reconcile\(/);
  assert.match(STORE, /bd_deploy_reconcile\(\s*\$pdo,\s*\$agentRow,\s*\$deployment,\s*\$slug,/);
  assert.match(STORE, /bd_deploy_account_list\(\$tenant, \$rawConfig, \$transport\)/);
  const recovery = read('portal/lib/bitdefender_install_recovery.php');
  const list = recovery.slice(recovery.indexOf('function bd_deploy_account_list('), recovery.indexOf('function bd_deploy_settlement_lists('));
  assert.deepEqual([...new Set(list.match(/mp_security_gateway_\w+(?=\()/g))].sort(), ['mp_security_gateway_read_endpoints', 'mp_security_gateway_read_summary']);
  assert.match(STORE, /mp_security_gateway_read_endpoint\(\$tenant, \$ref, \$rawConfig, \$transport\)/);
  // Every reconcile move is recorded as the provider's word, never the agent's.
  assert.match(STORE, /bd_deploy_transition\(\$pdo, \$id, \$to, bd_deploy_reconcile_reason\(\$to\), null, 'reconcile'\)/);
  // The agent channel never reconciles and never names a provider-side state.
  assert.ok(!BD_INSTALL.includes('bd_deploy_reconcile'), 'the agent channel must not drive provider states');
  for (const state of ["'policy_applied'", "'edr_active'", "'succeeded'"]) {
    assert.ok(!BD_INSTALL.includes(state), `api/bd_install.php must never name ${state}`);
  }
  // The verdict reads only complete detail, requires the EDR sensor, and never reads the license.
  const verdict = DEPLOY.slice(DEPLOY.indexOf('function bd_deploy_evidence_state'), DEPLOY.indexOf('function bd_deploy_reconcile_steps'));
  assert.match(verdict, /'detail_state'\] \?\? null\) !== 'complete'/);
  assert.match(verdict, /edr_sensor/);
  assert.ok(!verdict.includes('license'), 'license state must never gate the protection verdict');
  // The reconcile ladder ends at succeeded only through edr_active.
  assert.match(DEPLOY, /\$target = \$evidenceState === 'edr_active' \? 'succeeded' : \$evidenceState;/);
});

test('an ambiguous match is settled only by an authorized operator choosing from what the rule offered', () => {
  assert.match(STORE, /function bd_deploy_handle_match_confirmation\(/);
  assert.match(STORE, /if \(!bd_deploy_role_allowed\(\$user, \$rawConfig\)\) \{\n        return \['err', 'Only an admin or technician can link/);
  // $computer is the row read again under its lock, after Bitdefender answered.
  assert.match(STORE, /bd_deploy_match_confirmable\(\$computer, \$match\['endpoints'\], \$endpointRef, \$match\['must_ask'\]\)/);
  // When Milepost itself cannot be sure — another agent shares the hostname, the provider listing hit
  // its cap, or staff rejected a record of this computer — a name match is never auto-linked. One function
  // decides that for the listing, the evidence and the confirmation.
  assert.match(STORE, /\$unsure = bd_match_account_unsure\(\$pdo, \(int\)\$computer\['id'\]\);/);
  assert.match(STORE, /\$mustAsk = \$unsure \|\| bd_deploy_must_ask\(\$pdo, \$computer, \$listing\);/);
  assert.equal((STORE.match(/(?<!function )bd_deploy_account_match\(\$pdo, \$computer, \$listing(?:\['data'\])?\)/g) || []).length, 3);
  assert.match(STORE, /bd_deploy_match_confidence\(\$computer, \$endpoints, \$mustAsk\)/);
  assert.match(STORE, /bd_deploy_match_choices\(\$computer, \$match\['endpoints'\], \$match\['must_ask'\]\)/);
  assert.match(STORE, /count\(\$listing\) >= MP_SECURITY_GATEWAY_MAX_ENDPOINTS/);
  assert.match(STORE, /\$pdo->prepare\('SELECT COUNT\(\*\) FROM agents\n\s+WHERE tenant_id = :tenant AND id <> :id AND LOWER\(hostname\) = LOWER\(:hostname\)'\)/,
    'agents is not seam-registered: the read must be a direct prepare that still carries the tenant predicate');
  assert.match(DEPLOY, /if \(!\$mustAsk && count\(\$candidates\['name'\]\) === 1 && \$candidates\['fqdn'\] === \[\]\)/);
  // Milepost's own ledger outranks the provider's mapping flag (off in this release): a reference
  // another deployment recorded is removed before scoring, wherever a match can be made.
  assert.match(read('portal/lib/bitdefender_match_store.php'),
    /function bd_match_items\([^)]*\): array\n\{\n    return bd_match_items_from\(bd_deploy_linked_installations\(\$pdo\), bd_match_decision_rows\(\$pdo\), \$agentId, \$endpoints, \$companyRef, \$ownLinks\);\n\}[\s\S]*?function bd_match_items_from\([\s\S]*?bd_deploy_links_from\(\$installations, \$answers, \$companyRef\)[\s\S]*?bd_deploy_apply_ledger_links\(\$endpoints, \$links, \$agentId\)/);
  assert.match(STORE, /\$endpoints = bd_match_items\(\$pdo, \(int\)\$computer\['id'\], \$listing, null, !\$unsure\);/,
    'the ledger must be applied before scoring');
  assert.match(STORE, /SELECT d\.agent_id, d\.endpoint_ref, d\.state, d\.match_confidence FROM bitdefender_deployments d\n\s+JOIN agents a ON a\.id = d\.agent_id AND a\.tenant_id = :agent_tenant\n\s+WHERE d\.tenant_id = :tenant AND d\.endpoint_ref IS NOT NULL AND a\.is_archived = 0'/,
    'the ledger stays inside the tenant, and an archived computer owns nothing');
  assert.ok(!/bd_deploy_match_confidence\(\$(?:agentRow|computer), \$listing/.test(STORE), 'never score the raw listing');
  assert.match(STORE, /\['confidence' => 'confirmed', 'endpoint_ref' => \(string\)\$endpointRef\], true\)/);
  assert.match(AGENT_PAGE, /\$action === 'bitdefender_confirm_match'/);
  assert.match(AGENT_PAGE, /bd_deploy_handle_match_confirmation\(db\(\), \$agent, \$user, \$_POST\)/);
  // The choice form renders only for an authorized operator, only while the rule is unsure.
  assert.match(PANEL, /if \(\$context\['may_confirm_match'\]\)/);
  assert.match(STORE, /'may_confirm_match' => bd_deploy_role_allowed\(\$user, \$rawConfig\) && \$choices !== \[\]/);
  // A person's answer is its own confidence, never laundered as a high-confidence guess.
  assert.match(DEPLOY, /return \['high', 'low', 'none', 'confirmed'\];/);
});


test('the deploy identity is a third, separately keyed, default-off credential', () => {
  assert.match(CONFIG, /'deploy_enabled'\s*=>\s*false/);
  assert.match(CONFIG, /'deploy_key_id'\s*=>\s*''/);
  assert.match(CONFIG, /'deploy_hmac_secret'\s*=>\s*''/);
  // It must be refused when it collides with either existing identity.
  assert.match(GATEWAY, /\$keyId === \$read\['key_id'\]/);
  assert.match(GATEWAY, /\$keyId === \$actionKeyId/);
  assert.match(GATEWAY, /hash_equals\(\$read\['hmac_secret'\], \$secret\)/);
  assert.match(GATEWAY, /hash_equals\(\$actionSecret, \$secret\)/);
});

test('deployment admits only the two authorized human roles behind the deploy gate', () => {
  const gate = DEPLOY.slice(DEPLOY.indexOf('function bd_deploy_role_allowed'), DEPLOY.indexOf('function bd_deploy_states'));
  assert.match(gate, /mp_security_gateway_deploy_config/);
  assert.match(gate, /in_array\(\$user\['role'\] \?\? null, \['admin', 'tech'\], true\)/);
  assert.match(gate, /\$user\['id'\] \?\? 0\) > 0/);
});

test('no installer link may be persisted, rendered or logged by the portal', () => {
  // The link exists in exactly one function's return value. Nothing may write it anywhere.
  const linkFn = GATEWAY.slice(GATEWAY.indexOf('function mp_security_gateway_installation_link'));
  for (const sink of ['audit(', '$_SESSION', 'error_log', 'file_put_contents', 'INSERT', 'UPDATE ']) {
    assert.ok(!linkFn.includes(sink), `the installation link function must not reach ${sink}`);
  }
  // And the deployment library, which is what the page and API share, never handles one at all.
  assert.ok(!/installation_link/.test(DEPLOY),
    'the deployment library must never touch an installation link');
});

test('the package catalogue can never carry an installation link', () => {
  assert.match(GATEWAY, /function mp_security_gateway_contains_installation_link/);
  const readPackages = GATEWAY.slice(
    GATEWAY.indexOf('function mp_security_gateway_read_packages'),
    GATEWAY.indexOf('function mp_security_gateway_installation_link'),
  );
  assert.ok(readPackages.includes('mp_security_gateway_contains_installation_link'),
    'the catalogue read must assert no link is present');
});

test('agent-reported outcomes are a closed vocabulary that can never carry free text', () => {
  assert.match(DEPLOY, /function bd_deploy_outcome_code/);
  assert.match(DEPLOY, /in_array\(\$value, bd_deploy_outcome_codes\(\), true\)\s*\n?\s*\?\s*\$value\s*\n?\s*:\s*'unknown_error'/);
});

/* ── agent-side contract ────────────────────────────────────────────────────────────── */
const INSTALLER = read('agent/EightWestAgent/BitdefenderInstaller.cs');
const WORKER = read('agent/EightWestAgent/Worker.cs');
const RUSTDESK_TRUST = read('agent/EightWestAgent/RustDeskInstallerTrust.cs');
const JOBRUNNER = read('agent/EightWestAgent/JobRunner.cs');
const CSPROJ = read('agent/EightWestAgent/EightWestAgent.csproj');

test('the installer never reaches a shell or an arbitrary command', () => {
  // If any of these appear, the dedicated job type has become a general execution surface
  // wearing a different name — which is the single thing this slice exists to prevent.
  for (const forbidden of ['powershell', 'cmd.exe', 'EncodedCommand', 'ShellExecute = true', 'wscript', 'rundll32']) {
    assert.ok(!INSTALLER.toLowerCase().includes(forbidden.toLowerCase()),
      `BitdefenderInstaller must not reference ${forbidden}`);
  }
});

test('the installer never uninstalls, stops or kills anything', () => {
  // Removing a competing product is the selected GravityZone package's own approved behaviour,
  // performed inside the vendor installer after the technician was warned. Never our code.
  for (const forbidden of ['msiexec', 'Uninstall', 'taskkill', 'sc delete', 'ServiceController.Stop', '.Stop()']) {
    assert.ok(!INSTALLER.includes(forbidden), `BitdefenderInstaller must not perform ${forbidden}`);
  }
});

test('the only installer argument is the downloader stub\'s documented silent invocation', () => {
  // "/bdparams /silent silent" is what the GravityZone downloader stub accepts (the same string
  // every working RMM deployment uses). "/silent" alone left the stub idle — no network, no kit,
  // no log — on the first canary (2026-09-13) until the 30-minute timeout killed it.
  const run = INSTALLER.slice(INSTALLER.indexOf('public static int RunSilently'), INSTALLER.indexOf('ScratchDirectory'));
  assert.match(run, /new ProcessStartInfo\(installerPath, "\/bdparams \/silent silent"\)/,
    'the argument string must be the stub\'s silent invocation, as a literal, never built from a payload or provider value');
  assert.ok(!/\+\s*(plan|payload|url|args)/i.test(run), 'no caller-supplied value may reach the command line');
});

test('the downloader stub is saved under its own validated file name, never a fixed one', () => {
  // The stub identifies its package from its file name (setupdownloader_[id].exe). The first
  // real install attempt (2026-09-13) saved it as bdinstaller.exe and it exited 3 at once;
  // Bitdefender's guidance is "do not alter the installer file name".
  assert.ok(!WORKER.includes('"bdinstaller.exe"'), 'no fixed installer file name');
  assert.match(WORKER, /string installerFileName = BitdefenderInstaller\.InstallerFileName\(link\);/);
  assert.match(WORKER, /string installerPath = System\.IO\.Path\.Combine\(scratch, installerFileName\);/);
  assert.match(INSTALLER, /new Regex\(@"\^setupdownloader_\\\[\[A-Za-z0-9\+=_-\]\{4,255\}\\\]\\\.exe\$"/,
    'the accepted file-name shape is exact: the stub prefix, one bracketed token, .exe');
  const fn = INSTALLER.slice(INSTALLER.indexOf('public static string InstallerFileName'), INSTALLER.indexOf('private static readonly Regex InstallerFileNamePattern'));
  assert.match(fn, /Uri\.UnescapeDataString\(last\)/, 'decoded exactly once');
  assert.ok(!/Log\./.test(fn), 'the file name (it carries the package token) is never logged');
});

test('the payload carries no url and no command, and is closed-world', () => {
  const parse = INSTALLER.slice(INSTALLER.indexOf('public static BitdefenderInstallPlan ParsePayload'), INSTALLER.indexOf('private static bool IsPackageRef'));
  assert.match(parse, /key != "deployment_id" && key != "package_ref" && key != "ticket"\) return null;/,
    'an unexpected payload key must be a refusal, not an ignored extra');
  for (const field of ['url', 'command', 'args', 'path', 'exe']) {
    assert.ok(!new RegExp(`"${field}"`).test(parse), `the payload must not accept a ${field} field`);
  }
});

test('the Bitdefender and RustDesk publisher allowlists are separate and cannot drift together', () => {
  assert.match(INSTALLER, /AllowedIdentities[\s\S]{0,400}?BITDEFENDER/);
  assert.ok(!INSTALLER.includes('PURSLANE') && !INSTALLER.includes('RUSTDESK'),
    'the Bitdefender gate must not admit the RustDesk vendor identities');
  assert.ok(!RUSTDESK_TRUST.includes('BITDEFENDER'),
    'the RustDesk gate must not admit the Bitdefender vendor identity');
  // Both must use the same single reviewed WinVerifyTrust call rather than a second P/Invoke.
  assert.match(INSTALLER, /RustDeskInstallerTrust\.VerifyEmbeddedSignature\(path\)/);
  assert.equal((INSTALLER.match(/DllImport/g) || []).length, 0,
    'the Bitdefender trust gate must not carry its own copy of the trust P/Invoke');
});

test('a trusted signature alone is never sufficient', () => {
  assert.match(INSTALLER, /public bool Success => SignatureTrusted && SignerAllowed;/,
    'both the chain and the publisher allowlist must hold');
});

test('the agent advertises the capability and dispatches the job through its own handler', () => {
  const advertised = WORKER.slice(WORKER.indexOf('AdvertisedCapabilities'), WORKER.indexOf('Heartbeat body'));
  assert.ok(advertised.includes('"bitdefender_install"'),
    'the capability must be advertised now that the handler ships');
  assert.match(WORKER, /if \(type == "bitdefender_install"\)/);
  assert.match(WORKER, /BackgroundWork\.Start\("BitdefenderInstall"/,
    'a vendor install can take many minutes and must not stall the heartbeat loop');
  assert.match(WORKER, /JobRunner\.ExecGate\.Wait\(\);[\s\S]{0,200}?RunBitdefenderInstall/,
    'the install must hold the process-wide execution gate like every other SYSTEM operation');
});

test('the install job never reaches the generic JobRunner shell dispatcher', () => {
  // JobRunner.Execute is the switch that maps a job type onto a shell. bitdefender_install must
  // never appear there: the Worker owns it precisely so there is no path from this job type to
  // powershell.exe or cmd.exe.
  assert.ok(!JOBRUNNER.includes('bitdefender'),
    'JobRunner must not know about the Bitdefender job type at all');
  const execute = JOBRUNNER.slice(JOBRUNNER.indexOf('public static JobResult Execute'), JOBRUNNER.indexOf('private static JobResult RunPowerShell'));
  assert.ok(!execute.includes('bitdefender'), 'the shell dispatcher must not admit the install job');
});

test('the agent never logs, stores or returns the installation link', () => {
  const handler = WORKER.slice(WORKER.indexOf('private JobResult RunBitdefenderInstall'), WORKER.indexOf('private void CompletePolledJob'));
  assert.match(handler, /link = null;/, 'the only reference to the link is dropped as soon as it is used');
  for (const sink of ['Log.Info("' , 'Log.Warn("']) {
    const calls = handler.split(sink).slice(1).map((c) => c.slice(0, 120));
    for (const call of calls) {
      assert.ok(!/link/.test(call), `a log call may not reference the link: ${call}`);
    }
  }
  assert.ok(!/_state\.[A-Za-z]*[Ll]ink/.test(handler), 'the link must never be written to agent state');
});

test('the agent outcome vocabulary is closed and mirrors the portal', () => {
  assert.match(INSTALLER, /OutcomeCodes\.Contains\(value\) \? value : "unknown_error";/);
  // Both sides must agree, or an outcome the agent reports would be silently discarded.
  const agentCodes = (INSTALLER.match(/OutcomeCodes =[\s\S]*?\};/) || [''])[0].match(/"([a-z_]+)"/g) || [];
  const portalCodes = (DEPLOY.match(/function bd_deploy_outcome_codes\(\)[\s\S]*?\];/) || [''])[0].match(/'([a-z_]+)'/g) || [];
  const norm = (list, q) => list.map((v) => v.split(q).join('')).sort();
  assert.deepStrictEqual(norm(agentCodes, '"'), norm(portalCodes, "'"),
    'the agent and portal outcome vocabularies have diverged');
});

test('the agent build that ships the installer is 1.40.2, at or above the 1.25.0 registry minimum', () => {
  // 1.25.0 shipped the installer; 1.25.1 corrected the downloader stub's silent switch; 1.25.2
  // keeps the stub's own file name. The registry minimum stays 1.25.0: every build advertises the
  // capability and speaks the same job.
  assert.match(CSPROJ, /<Version>1\.40\.2<\/Version>/);
  assert.match(CAPS, /'bitdefender_install' => \['label' => '[^']+', 'platforms' => \['windows'\], 'min_version' => '1\.25\.0'\]/);
});

/* ── technician UI ──────────────────────────────────────────────────────────────────── */
const AGENT_PAGE = read('portal/public/agent.php');
const PANEL = read('portal/lib/bitdefender_deploy_panel.php');
const STORE = read('portal/lib/bitdefender_deploy_store.php');

test('agent reports walk the agent-side ladder and can never reach a provider-side state', () => {
  // The canary (2026-09-13) reported "downloading" before its link exchange and "verified" with
  // "downloading" never recorded; a one-step map refused every later report, including the final
  // outcome. The walk is bounded: only the four agent-side states after the link, plus the two
  // hand-off states, plus containment.
  assert.match(DEPLOY, /return \['delivered', 'downloading', 'verified', 'installing'\];/);
  const steps = DEPLOY.slice(DEPLOY.indexOf('function bd_deploy_agent_steps'), DEPLOY.indexOf('function bd_deploy_outcome_from_job'));
  assert.match(steps, /\$target === 'reboot_required' \|\| \$target === 'awaiting_enrollment'/);
  for (const forbidden of ["'policy_applied'", "'edr_active'", "'succeeded'"]) {
    assert.ok(!steps.includes(forbidden), `the agent walk must never name ${forbidden}`);
  }
  assert.match(BD_INSTALL, /\$moved = \$found !== null && bd_deploy_agent_steps\(\(string\)\$locked\['state'\], \$found\[0\]\) !== \[\]\n\s+&& bd_deploy_apply\(\$pdo, \$deploymentId, \$found, 'agent'\);/,
    'only a report the agent-side ladder allows may move the record');
  // Recovery from a job that is over runs before the provider reconcile, for any unfinished installation.
  const recovery = read('portal/lib/bitdefender_install_recovery.php');
  assert.match(STORE, /bd_deploy_state_in_flight\(\(string\)\$deployment\['state'\]\)\) \{\n\s+\$deployment = bd_deploy_recover_from_job\(\$pdo, \$deployment\);/);
  assert.match(recovery, /function bd_deploy_apply\([\s\S]*?bd_deploy_walk\(\$pdo, \$deploymentId, \$state, \$reason, \$source\)/,
    'every report and investigation walks, never single-steps');
  assert.doesNotMatch(recovery, /'(?:policy_applied|edr_active|modules_active)'|\['succeeded'/, 'an investigation can never claim protection');
  assert.doesNotMatch(recovery, /mp_job_insert|bd_deploy_create\(|installation_link/, 'an investigation starts nothing and asks for no link');
  // The job read is a direct prepare (jobs/agents are not seam-registered) that still carries the tenant predicate.
  assert.match(recovery, /FROM jobs j JOIN agents a ON a\.id = j\.agent_id\n\s+WHERE j\.id = :job AND j\.agent_id = :agent AND a\.tenant_id = :tenant/);
});

test('the deploy identity may POST exactly the installation-link route and nothing else', () => {
  // The first canary (2026-09-13) failed at the link exchange: the deploy config carried only
  // can_mutate=false and the request helper refused every POST for it, so the link request never
  // left the portal (502 to the agent, no gateway audit row). The allowance is by route name.
  const deployConfig = GATEWAY.slice(GATEWAY.indexOf('function mp_security_gateway_deploy_config'), GATEWAY.indexOf('function mp_security_gateway_deploy_enabled'));
  assert.match(deployConfig, /\$read\['can_mutate'\] = false;/, 'the deploy identity must not become a general mutation identity');
  assert.match(deployConfig, /\$read\['post_routes'\] = \['installation_link'\];/, 'the deploy identity must be allowed exactly the installation-link POST');
  assert.match(GATEWAY, /\(\$config\['can_mutate'\] \?\? false\) !== true\n\s+&& !in_array\(\$resource, \$config\['post_routes'\] \?\? \[\], true\)\)/,
    'the request gate must consult post_routes by name');
  assert.equal((GATEWAY.match(/'post_routes'/g) || []).length, 2, 'post_routes must be declared once and consulted once');
});

test('every intent-id prefix the deployment path asks for is one the generator accepts', () => {
  // mp_security_gateway_intent_id() throws on any prefix outside its list. The first canary
  // click (2026-09-13) hit exactly that: the request handler asked for prefixes the generator
  // refused, the exception was caught by the "could not be started" catch-all, and nothing
  // explained it. A static check across every call site is cheap and would have caught it.
  const accepted = GATEWAY.match(/function mp_security_gateway_intent_id\(string \$prefix\): string\s*\{\s*if \(!in_array\(\$prefix, \[([^\]]+)\], true\)\)/);
  assert.ok(accepted, 'the generator must declare its accepted prefixes');
  const allowed = new Set([...accepted[1].matchAll(/'([a-z]+)'/g)].map((m) => m[1]));
  assert.ok(allowed.has('idem') && allowed.has('corr'), `unexpected generator list: ${[...allowed].join(',')}`);
  const callers = ['portal/lib/bitdefender_deploy_store.php', 'portal/public/agent.php', 'portal/public/api/bd_install.php',
    'portal/lib/bitdefender_deploy.php', 'portal/lib/security_gateway.php'];
  for (const file of callers) {
    const text = read(file);
    for (const m of text.matchAll(/mp_security_gateway_intent_id\('([^']*)'\)/g)) {
      assert.ok(allowed.has(m[1]), `${file} asks the intent generator for '${m[1]}', which it refuses`);
    }
  }
  assert.match(STORE, /mp_security_gateway_intent_id\('idem'\),\s*\$review\['correlation_id'\] \?\? mp_security_gateway_intent_id\('corr'\)/,
    'the request handler must mint idem + corr');
});

test('the deployment card reaches the workspace layout, which is what production renders', () => {
  // The endpoint page has two layouts. The classic one renders the card inline; the workspace
  // layout (workspace.enabled, DEFAULT-ON) renders only the closures it is handed. The first
  // canary attempt (2026-09-13) found the card missing in production for exactly that reason:
  // it was never passed into the workspace map, so no tab could draw it.
  assert.match(AGENT_PAGE, /'bitdefender' => \$render_bitdefender,/,
    'agent.php must hand the deployment card to the workspace renderer');
  const WORKSPACE = read('portal/lib/agent_workspace.php');
  const start = WORKSPACE.indexOf('id="ws-panel-actions"');
  assert.ok(start > 0, 'the workspace Actions panel must exist');
  const actionsPanel = WORKSPACE.slice(start, WORKSPACE.indexOf('id="ws-panel-', start + 20));
  assert.match(actionsPanel, /\$C\['bitdefender'\]\(\)/,
    'the Actions tab must draw the deployment card');
  // Deployment is not a governed Quick Action: it has its own gates and must not disappear
  // behind tools.enabled.
  const quickBlock = actionsPanel.slice(actionsPanel.indexOf('$toolsOn'), actionsPanel.indexOf("$C['bitdefender']"));
  assert.ok(quickBlock.includes('endif'), 'the card must render after the tools.enabled block closes, not inside it');
});

test('unavailable deployment explains the next step without offering installation controls', () => {
  const unavailable = PANEL.slice(PANEL.indexOf('if ($context === null)'), PANEL.indexOf("$deployment = $context"));
  assert.match(unavailable, /Deployment is not available for this computer/);
  assert.match(unavailable, /href="bitdefender\.php"/);
  assert.match(unavailable, /return\s+'<section/);
  assert.doesNotMatch(unavailable, /<form|<button|bitdefender_deploy["']|method="post"/i,
    'an unavailable computer gets an explanation, never installation controls');
});

test('the deployment form is CSRF-protected and its button is the confirmation', () => {
  assert.match(PANEL, /name="csrf" value="<\?= e\(\$csrf\) \?>"/);
  assert.match(PANEL, /name="action" value="bitdefender_deploy"/);
  // Every form carries the phrase the server checks, from its one definition, and asks nobody to type it.
  const hidden = '<input type="hidden" name="confirm" value="<?= e(bd_deploy_confirmation()) ?>">';
  const view = read('portal/lib/bitdefender_customer_install_view.php');
  assert.equal(PANEL.split(hidden).length - 1, 1, 'the form on the computer page');
  assert.equal(view.split(hidden).length - 1, 3, 'the installation and both replacement forms');
  assert.equal((PANEL + view).split('bd_deploy_confirmation()').length - 1, 4, 'the phrase is never shown');
  assert.doesNotMatch(PANEL + view, /INSTALL BITDEFENDER/);
});

test('the browser can never choose the package facts that get recorded', () => {
  // The form submits only a package reference. The name and the competitor-removal fact that
  // reach the ledger are taken from the catalogue the gateway returns at submit time, so a stale
  // or forged reference cannot smuggle a different package or a reassuring warning.
  const handler = STORE.slice(STORE.indexOf('function bd_deploy_handle_request'), STORE.indexOf('function bd_deploy_reason_text'));
  assert.match(handler, /bd_deploy_page_context\(\$pdo, \$agentRow, \$user, \$rawConfig,\s*mp_security_gateway_within\(mp_security_gateway_deadline\(BD_DEPLOY_SUBMIT_SECONDS\), \$transport\), protection: \[\]\)/,
    'the handler must re-read the live catalogue, not trust the form');
  assert.match(handler, /hash_equals\(\(string\)\$package\['package_ref'\], \$packageRef\)/);
  assert.match(handler, /bd_deploy_create\(\s*\n?\s*\$pdo,\s*\n?\s*\(int\)\$agentRow\['id'\],\s*\n?\s*\$chosen,/,
    'the package passed to create must be the gateway-sourced row, never the posted one');
  for (const posted of ["$post['name']", "$post['package_name']", "$post['removes"]) {
    assert.ok(!handler.includes(posted), `the handler must not read ${posted} from the browser`);
  }
});

test('the deployment action is admin-or-tech and confirmed before anything is minted', () => {
  const handler = STORE.slice(STORE.indexOf('function bd_deploy_handle_request'), STORE.indexOf('function bd_deploy_reason_text'));
  const roleAt = handler.indexOf('bd_deploy_role_allowed');
  const confirmAt = handler.indexOf('hash_equals(bd_deploy_confirmation()');
  const createAt = handler.indexOf('bd_deploy_create(');
  assert.ok(roleAt > 0 && confirmAt > roleAt && createAt > confirmAt,
    'role, then confirmation, then creation — in that order');
});

test('invalid installation forms audit only the selected computer before the 403', () => {
  const page = read('portal/public/bitdefender.php');
  const tab = page.indexOf("$query['tab'] !== ($installationPost ? 'computers' : 'setup')");
  const form = page.indexOf('!mp_bd_customer_form_valid(');
  assert.ok(tab >= 0 && tab < form, 'check the installation destination before form validation');
  assert.match(page.slice(tab, form), /http_response_code\(403\);\s*exit\('Unavailable'\)/, 'a wrong tab exits before validating the form');
  assert.doesNotMatch(page.slice(tab, form), /bd_deploy_refuse\(/, 'a wrong tab does not record an invalid form');
  const validation = page.slice(page.indexOf('!mp_bd_customer_form_valid('), page.indexOf('csrf_check();'));
  assert.ok(validation.includes('bd_customer_install_form_valid('), 'the install form is validated before provider reads');
  assert.ok(/if\s*\(\$installationPost && \$computer !== null\)\s*\{\s*bd_deploy_refuse\(\$user, \$computer, 'form_invalid', 'Unavailable'\);\s*\}\s*http_response_code\(403\)/.test(validation),
    'only an owned computer on an installation POST gets a form_invalid refusal');
});

test('an unexpected install creation failure logs only the exception class', () => {
  const handler = STORE.slice(STORE.indexOf('function bd_deploy_handle_request'), STORE.indexOf('function bd_deploy_handle_match_confirmation'));
  const failure = handler.match(/catch \(Throwable \$e\) \{([^}]+)\}/);
  assert.ok(failure && /error_log\((?:\$e::class|get_class\(\$e\))\);/.test(failure[1]), 'log the exception class on creation failure');
  assert.doesNotMatch(failure[1], /\$e->/, 'exception messages and stack traces may contain package or connection data');
});

test('the client install confirmation form tells the operator how long the review lasts', () => {
  const view = read('portal/lib/bitdefender_customer_install_view.php');
  const form = view.match(/name="action" value="install_computer"([\s\S]*?)<\/form>/);
  assert.ok(form && form[1].includes('bd_install_button_text('), 'show the expiry in the reviewed install form');
  const text = view.match(/function bd_install_button_text\([\s\S]*?\n\}/);
  assert.ok(text && text[0].includes('Press within 15 minutes') && text[0].includes('This review is valid for 15 minutes.'), 'both sentences name the 15 minutes');
});

test('no installer link can reach the endpoint page', () => {
  for (const forbidden of ['installation_link', 'installLinkWindows', 'setupdownloader']) {
    assert.ok(!AGENT_PAGE.includes(forbidden), `agent.php must never reference ${forbidden}`);
    assert.ok(!PANEL.includes(forbidden), `the rendered panel must never reference ${forbidden}`);
  }
});

test('every provider-derived string rendered on the page is escaped', () => {
  const echoes = PANEL.match(/<\?=\s*[^?]*\?>/g) || [];
  assert.ok(echoes.length > 0, 'the section renders nothing — the guard would pass vacuously');
  for (const echo of echoes) {
    assert.match(echo, /<\?=\s*e\(/, `unescaped output in the deployment section: ${echo}`);
  }
});

test('the deployment request is audited with its package and removal behaviour', () => {
  const handler = STORE.slice(STORE.indexOf('function bd_deploy_handle_request'), STORE.indexOf('function bd_deploy_reason_text'));
  assert.match(handler, /audit\(/);
  assert.match(handler, /'bitdefender_deploy_request'/);
  assert.match(handler, /removes_competitors=/,
    'the audit must record whether the chosen package removes other security software');
});
