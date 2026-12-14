<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);

$action = file_get_contents(__DIR__ . '/../public/tools_action.php');
$tools = file_get_contents(__DIR__ . '/../lib/tools.php');
foreach ([
    [$action, "'notice' => \$r['notice']"],
    [$tools, "mp_isolation_wait_notice(\$actionId, \$d['path'])"],
    [$tools, ' note=queued_behind'],
] as [$source, $needle]) {
    if (!str_contains($source, $needle)) throw new RuntimeException("Missing $needle");
}

// Exercise the page's real watcher with synthetic fetch responses and a manual timer.
$script = <<<'JS'
const assert = require('node:assert/strict');
const page = require('node:fs').readFileSync(process.argv[1], 'utf8');
const start = page.indexOf('async function runAction(a, inputs, btn)');
const end = page.indexOf('loadCatalog();', start);
assert(start >= 0 && end > start);
const AGENT = 1, CSRF = 'test', notice = '<waiting>';
let activeJob, timer, output, next, releaseOld, status = 'queued';
const showOutput = (_, text) => output = text;
const setTimeout = fn => next = fn;
const clearTimeout = () => {};
const fetch = async url => url.endsWith('&job=2')
    ? new Promise(resolve => releaseOld = () => resolve({json: async () => ({ok:true, job:{status:'done', output:'old'}})}))
    : ({json: async () => url === 'tools_action.php'
    ? {ok:true, job_id:1, notice}
    : url === 'agent_jobs.php?id=1' ? {ok:true, jobs:[{id:4, status, running:true, job_type:'test'}]}
    : {ok:true, job:{status, running:status !== 'done', output:status === 'done' ? 'finished' : ''}}});
eval(page.slice(start, end) + `
(async () => {
    await watchLatest();
    assert.equal(output, "Waiting for this computer's next check-in.");
    await new Promise(setImmediate);
    assert.equal(output, "Waiting for this computer's next check-in.");
    await runAction({id:'test', display_name:'Test'}, {}, {});
    assert.equal(output, notice);
    await new Promise(setImmediate);
    assert.equal(output, notice);
    status = 'running';
    await next();
    assert.equal(output, 'Running…');
    status = 'done';
    await next();
    assert.equal(output, 'finished');
    status = 'queued';
    watch(2, 'Old', 'Old notice');
    watch(3, 'New', 'New notice');
    await new Promise(setImmediate);
    releaseOld();
    await new Promise(setImmediate);
    assert.equal(output, 'New notice');
})();`);
JS;
$proc = proc_open(['node', '-e', $script, __DIR__ . '/../public/agent.php'], [1 => STDOUT, 2 => STDERR], $pipes);
if (!is_resource($proc) || proc_close($proc) !== 0) exit(1);
echo "Isolation wait notice page checks passed.\n";
