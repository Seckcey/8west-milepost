'use strict';
/** Source and executable guards for stale writers racing tenant reclaim. */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { REPO_ROOT } = require('./_helpers');

const readN = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');

test('heartbeat serializes every state write with reclaim and rechecks endpoint ownership', () => {
  const heartbeat = readN('portal/public/api/heartbeat.php');
  const gate = heartbeat.slice(
    heartbeat.indexOf('$heartbeatTenantId ='),
    heartbeat.indexOf('} catch (TenantLifecycleInvalid $e)', heartbeat.indexOf('$heartbeatTenantId ='))
  );
  const activeLock = gate.indexOf('mp_active_tenant_write(');
  const agentLock = gate.indexOf('AND tenant_id = ? AND is_archived = 0 AND auth_token_hash = ? FOR UPDATE');
  const tokenBind = gate.indexOf("(string)$agent['auth_token_hash']", agentLock);
  const primary = gate.indexOf('rustdesk_status_json');
  const fallback = gate.lastIndexOf('rustdesk_pass = CASE');
  assert.ok(activeLock >= 0 && agentLock > activeLock && tokenBind > agentLock
    && primary > tokenBind && fallback > primary,
  'heartbeat must lock active tenant, then current endpoint ownership and authenticated token, before either update shape');
  assert.equal((gate.match(/WHERE id = \? AND tenant_id = \? AND is_archived = 0/g) || []).length, 4,
    'the ownership lock, primary, fallback and hold release must all pin tenant and archive state');
  assert.equal((heartbeat.match(/UPDATE agents SET/g) || []).length, 3, 'all heartbeat agent writes are accounted for');
  const release = gate.indexOf("UPDATE agents SET capabilities_json = ?");
  assert.ok(release > fallback && release < gate.indexOf('isolation_record_event('),
    'the release follows both heartbeat writes inside the ownership transaction');
  assert.match(gate.slice(fallback), /\$transactionPdo->prepare\('UPDATE agents SET capabilities_json = \?\s+WHERE id = \? AND tenant_id = \? AND is_archived = 0 AND auth_token_hash = \?'\)\s*->execute\(\[\$released, \(int\)\$agent\['id'\], \$heartbeatTenantId, \(string\)\$agent\['auth_token_hash'\]\]\)/,
    'the separate release must bind the locked agent, tenant and current token on the same connection');
  assert.match(gate, /isolation_record_event\(\s*\$transactionPdo,/,
    'isolation event writes must stay inside the same lifecycle transaction');
  assert.match(heartbeat, /catch \(TenantLifecycleInvalid \$e\)[\s\S]{0,220}json_err\('Not accepted', 403\)/,
    'a transition that wins the race must return only the generic heartbeat refusal');
  assert.match(heartbeat, /agent_update_resolve_current\(db\(\), \$agent, true, \$in\['frontera_update'\] \?\? null, \$failureAck\)/,
    'heartbeat consumes the target through the shared locked policy resolver');
  const policy = readN('portal/lib/update_policy.php');
  assert.match(policy, /auth_token_hash=\? FOR UPDATE/);
  assert.match(policy, /UPDATE agents SET target_version=''[\s\S]{0,120}WHERE tenant_id=\? AND id=\? AND target_version=\?/,
    'target consumption remains scoped and compares the locked flag');
});

test('governed tool transitions preserve lifecycle expiry under stale completion paths', () => {
  const tools = readN('portal/lib/tools.php');
  const fail = tools.slice(
    tools.indexOf('function tool_invocation_mark_dispatch_failed'),
    tools.indexOf('function tool_invocation_link_dispatched')
  );
  assert.match(fail, /WHERE id=\? AND status='approved'/,
    'dispatch failure may only advance the still-approved row');

  const link = tools.slice(
    tools.indexOf('function tool_invocation_link_dispatched'),
    tools.indexOf('function tool_invoke')
  );
  const invocationLock = link.indexOf("SELECT status, job_id, reason FROM tool_invocations");
  const jobLock = link.indexOf("SELECT status FROM jobs WHERE id=?");
  assert.ok(invocationLock >= 0 && jobLock > invocationLock,
    'the late-link transaction must lock invocation before job to match lifecycle ordering');
  assert.match(link, /status IN \('approved','expired'\)/,
    'only the two expected post-dispatch states may receive the immutable job link');
  assert.match(link, /'done' => 'done',[\s\S]*'error' => 'error',[\s\S]*'expired' => 'expired'/,
    'a job that terminalized before linking must immediately terminalize its invocation');
  assert.match(link, /\$invStatus === 'expired'[\s\S]*\? 'expired'/,
    'linking must preserve an earlier tenant-lifecycle expiry');
  assert.match(tools, /tool_invocation_mark_dispatch_failed\(db\(\), \$invId\)/);
  assert.match(tools, /tool_invocation_link_dispatched\(db\(\), \$invId, \$jobId\)/);
});

test('tool lifecycle transition behavior passes its hermetic database fixture', (t) => {
  let out;
  try {
    out = execFileSync('php', ['portal/tests/tool_lifecycle_guard_test.php'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
  } catch (error) {
    if (error && error.code === 'ENOENT') { t.skip('php not available'); return; }
    assert.fail(`tool lifecycle fixture failed:\n${(error.stdout || '') + (error.stderr || '')}`);
  }
  assert.match(out, /TOOL LIFECYCLE GUARD TESTS: PASS/, out);
});
