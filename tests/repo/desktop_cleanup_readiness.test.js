'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {execFileSync} = require('node:child_process');
const {REPO_ROOT} = require('./_helpers');
const read = p => fs.readFileSync(`${REPO_ROOT}/${p}`, 'utf8');
test('real PHP receipt validator rejects stale, malformed and failed local evidence', () => {
  assert.match(execFileSync('php', ['portal/tests/desktop_cleanup_readiness_test.php'], {cwd:REPO_ROOT,encoding:'utf8'}), /PASS \d+ desktop cleanup/);
});
test('fixed runner exercises failure, recovery, overlap and safe local rotation', {skip:process.platform==='win32'?'Linux flock/filesystem runner; runs in required repository CI':false}, () => {
  execFileSync('python3',['-B','tools/deploy/desktop-cleanup/test_cleanup.py'],{cwd:REPO_ROOT,stdio:'pipe'});
});
test('all desktop HTTP admission paths gate cleanup while Stop bypasses volatile pruning', () => {
  for (const name of ['desktop_pair','desktop_native']) {
    const source=read(`portal/public/api/${name}.php`);
    assert.ok(source.indexOf('desktop_http_cleanup_gate(')<source.indexOf(`${name==='desktop_pair'?'desktop_pair':'desktop_native_dispatch'}(db()`));
  }
  const source=read('portal/public/api/svc/desktop_sessions.php');
  assert.match(read('portal/lib/desktop_http.php'),/function desktop_http_service_prune\(string \$action\):void\s*\{\s*if\(!in_array\(\$action,\['preview','stop','sign_out','state','result','shell_result','shell_cancel','shell_preferences','terminal_result','terminal_cancel','terminal_preferences','control_result','control_cancel','cua_result'\],true\)\)desktop_transient_prune\(\);\s*\}/);
  assert.match(source,/desktop_http_cleanup_gate\(\$action\);\s*desktop_http_service_prune\(\$action\);\s*\$result=desktop_service_dispatch\(/);
  assert.doesNotMatch(source,/desktop_transient_prune\(/);
  assert.match(read('portal/public/api/desktop_native.php'),/\$request\['data'\]\['observation'\]=null/);
});
test('service setup has fixed user, bounded execution, independent timers and no external notification', () => {
  const dir='tools/deploy/desktop-cleanup/';
  const unit=read(dir+'8west-desktop-cleanup@.service');
  assert.match(unit,/User=www-data/);assert.match(unit,/TimeoutStartSec=45s/);
  assert.doesNotMatch(unit,/Requires=.*mount|RequiresMountsFor|OnFailure=|Restart=/);
  for(const job of ['milepost','safeharbor'])assert.match(read(dir+`8west-desktop-cleanup-${job}.timer`),new RegExp(`Unit=8west-desktop-cleanup@${job}.service`));
  assert.match(read(dir+'westy-transient.mount.in'),/noswap,size=16M,mode=0700,uid=eightwest-milepost,gid=eightwest-milepost/);
  assert.doesNotMatch(read(dir+'cleanup.py'),/import (requests|boto3)|smtp|https:\/\//);
});
test('isolated cutover binds each instance to its own fixed account and grants the peer only the known receipt', () => {
  const dir='tools/deploy/desktop-cleanup/';
  const peer={milepost:'safeharbor',safeharbor:'milepost'};
  for(const job of ['milepost','safeharbor']){
    const body=read(dir+`8west-desktop-cleanup@${job}.service.d/identity.conf`).split('\n').filter(line=>line&&!line.startsWith('#'));
    assert.deepEqual(body,['[Service]',`User=eightwest-${job}`,`Group=eightwest-${job}`]);
    const tmpfiles=read(dir+'8west-desktop-cleanup.conf');
    assert.ok(tmpfiles.includes(`d /run/8west-desktop-cleanup/${job} 0710 eightwest-${job} eightwest-${job} -\n`));
    assert.ok(tmpfiles.includes(`a /run/8west-desktop-cleanup/${job} - - - - u::rwx,u:eightwest-${peer[job]}:--x,g::---,m::--x,o::---\n`));
  }
  assert.doesNotMatch(read(dir+'8west-desktop-cleanup.conf'),/www-data|default:|\bd:/);
  const runner=read(dir+'cleanup.py');
  assert.match(runner,/SELECTOR = Path\('\/etc\/8west\/php\/runtime-identities\.json'\)/);
  assert.match(runner,/peer_acl\(6, peer, 4\)/);assert.match(runner,/peer_acl\(7, peer, 1\)/);
  const reader=read('portal/lib/desktop_cleanup_readiness.php');
  assert.match(reader,/'user:'\.\$peer\.':--x'/);assert.match(reader,/'user:'\.\$peer\.':r--'/);
  assert.doesNotMatch(reader,/posix_geteuid\(\)\)/);
});
