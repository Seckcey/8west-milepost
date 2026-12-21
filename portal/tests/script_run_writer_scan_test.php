<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__ . '/script_run_writer_scan.php';
$manifest = json_decode(file_get_contents(__DIR__ . '/script_run_writers.json'), true, 512, JSON_THROW_ON_ERROR);
$root = dirname(__DIR__, 2);
$writers = sr_scan_repository($root);
sr_scan_verify($writers, $manifest);
$checks = 1;
$check = static function (bool $ok, string $why) use (&$checks): void {
    if (!$ok) throw new RuntimeException($why); $checks++;
};
$reject = static function (callable $call, string $why) use ($check): void {
    try { $call(); } catch (RuntimeException) { $check(true, $why); return; }
    throw new RuntimeException('Scanner accepted ' . $why);
};
$check(count($writers) === 42, 'thirty-eight legacy writers plus four canonical settlement/admission writers');
$writerFiles = count(array_unique(array_column($writers, 'file')));
$check($writerFiles === 21, 'twenty-one writer files');
$canonical = array_values(array_filter($manifest, static fn(array $w): bool => $w['handling'] === 'canonical_linked'));
$check(count($canonical) === 4, 'canonical statements are individually enumerated');
$canonicalExtra = '<?php function script_run_extra($pdo) { $pdo->exec("UPDATE jobs SET status=1 WHERE id=? AND agent_id=? AND script_run_id=?"); }';
$reject(static fn() => sr_scan_verify(array_merge($writers, sr_scan_source($canonicalExtra, 'portal/lib/script_run_lifecycle.php')), $manifest), 'unreviewed writer inside canonical library');
$reject(static fn() => sr_scan_verify(array_merge($writers, sr_scan_source($canonicalExtra, 'portal/lib/script_run_admission.php')), $manifest), 'admission has no whole-file writer exemption');
$reject(static fn() => sr_scan_verify(array_merge($writers, sr_scan_source($canonicalExtra, 'portal/lib/script_run_controls.php')), $manifest), 'controls reuse reviewed writers and have no file exemption');
$forged = $manifest; $forged[0]['handling'] = 'canonical_linked';
$reject(static fn() => sr_scan_verify($writers, $forged), 'reclassifying a legacy writer does not grant linked authority');
foreach ([
    'heredoc' => "<?php \$pdo->exec(<<<SQL\nUPDATE jobs SET status=1 WHERE id=1\nSQL);",
    'nowdoc' => "<?php \$pdo->exec(<<<'SQL'\nUPDATE jobs SET status=1 WHERE id=1\nSQL);",
    'heredoc followed by code' => "<?php \$html = <<<HTML\n<p>Windows Update jobs</p>\nHTML;\n\$pdo->exec('UPDATE jobs SET status=1 WHERE id=1');",
    'nowdoc followed by code' => "<?php \$html = <<<'HTML'\n<p>Windows Update jobs</p>\nHTML;\n\$pdo->exec('UPDATE jobs SET status=1 WHERE id=1');",
    'unqualified joined column' => '<?php $pdo->exec("UPDATE repair_executions r JOIN jobs j ON j.id=r.job_id SET r.refused_at=1, status=2 WHERE r.id=1");',
    'multiline joined column' => "<?php \$pdo->exec('UPDATE jobs j\n JOIN agents a ON a.id=j.agent_id\n SET j.status=1 WHERE a.id=1');",
    'comma joined column' => '<?php $pdo->exec("UPDATE agents a, jobs j SET j.status=1 WHERE a.id=j.agent_id");',
    'CTE before update' => '<?php $pdo->exec("WITH x AS (SELECT 1 AS id) UPDATE jobs j JOIN x ON x.id=j.id SET j.status=1");',
    'statement before update' => '<?php $pdo->exec("SET @a=1; UPDATE jobs SET status=1 WHERE id=@a");',
] as $label => $source) {
    $found = sr_scan_source($source, 'portal/extra.php');
    $check(count($found) === 1 && !$found[0]['guarded'], $label . ' is discovered');
    $reject(static fn() => sr_scan_verify($found, []), $label . ' is unreviewed');
}
// Table names must be literal: formatted identifiers fail even when the argument
// is a literal 'jobs'. This documented restriction avoids evaluating PHP in CI.
foreach ([
    "<?php \$pdo->exec(sprintf('UPDATE %s SET status=1', 'jobs'));",
    "<?php \$pdo->exec(sprintf('UPDATE `%s` SET status=1', 'jobs'));",
    "<?php \$pdo->exec(sprintf('UPDATE things t JOIN %s j ON j.id=t.id SET j.status=1', 'jobs'));",
] as $source) $reject(static fn() => sr_scan_source($source, 'portal/extra.php'), 'formatted table identifier');
foreach ([
    'update label' => '<?php $label = "Update"; $help = "Update jobs";',
    'update prose' => '<?php $s = "Windows Update scan; update jobs after setup";',
    'multiple updates in a prompt' => '<?php $s = "Apply Windows Update. Update each computer. " . $context . "Keep jobs and results visible; set the status display.";',
    'long HTML concatenation' => '<?php $html = "<p>Update devices</p>" . $count . "<p>Update jobs</p>" . $buttons . "<p>Set a display filter</p>";',
    'update-prefixed prose without an assignment' => '<?php $s = "Update jobs for " . $computer . "; set the display filter";',
    'SQL value mentions update' => '<?php $pdo->exec("UPDATE things SET note=\'Windows Update jobs; update jobs\' WHERE id=1");',
    'nowdoc script mentions update' => "<?php \$script = <<<'PS'\nWrite-Output 'Windows Update'\n\$jobs = 'update results';\nSet-Content -Path log.txt -Value \$jobs\nPS;",
    'partial label in another function' => '<?php function first() { $sql="UPDATE"; } function second() { $sql.="jobs SET status=1"; }',
    'partial file label and function local' => '<?php $sql="UPDATE"; $f=function () { $sql.="jobs SET status=1"; };',
    'replaced partial label' => '<?php $sql="UPDATE"; $n=1; $sql="Label"; $sql.=" suffix";',
] as $label => $source) $check(sr_scan_source($source, 'text.php') === [], $label . ' is not a jobs writer');
$unsafe = '<?php function extra($pdo) { $pdo->exec("UPDATE jobs SET status=1 WHERE id=1"); }';
$reject(static fn() => sr_scan_verify(array_merge($writers, sr_scan_source($unsafe, 'portal/lib/new.php')), $manifest), 'new file');
$file = $manifest[0]['file'];
$reject(static fn() => sr_scan_verify(sr_scan_source(file_get_contents($root . '/' . $file) . substr($unsafe, 5), $file),
    array_values(array_filter($manifest, static fn($r) => $r['file'] === $file))), 'extra statement in an existing file');
foreach ([
    '<?php $pdo->exec("UP" . "DATE LOW_PRIORITY IGNORE `jobs` AS j SET j.status=1 WHERE j.id=1");',
    '<?php $pdo->exec("UP" . ("DATE jobs SET status=1 WHERE id=1"));',
    '<?php $pdo->exec("UPDATE (jobs j JOIN things x ON x.id=j.id) SET j.status=1 WHERE j.id=1");',
    '<?php $pdo->exec("UPDATE things x JOIN `jobs` AS j ON j.id=x.id SET j.status=1 WHERE x.id=1");',
    '<?php /* script_run_id IS NULL */ $pdo->exec("UPDATE jobs SET status=1 WHERE id=1");',
    '<?php $pdo->exec("UPDATE jobs SET output=\'script_run_id IS NULL\' WHERE id=1");',
    '<?php $pdo->exec("UPDATE " . $table . " SET status=1 WHERE id=1");',
    '<?php $pdo->exec("UPDATE $table SET status=1 WHERE id=1");',
    '<?php $sql="UPDATE "; $sql.="jobs SET status=1 WHERE id=1"; $pdo->exec($sql);',
    '<?php $sql="UPDATE"; $n=1; $sql.=" jobs SET status=1"; $pdo->exec($sql);',
    '<?php function f($pdo) { $sql="UPDATE"; $n=1; if ($n) { $sql.=" jobs SET status=1"; } $pdo->exec($sql); }',
    '<?php $sql="UPDATE"; $n=1; $sql=$sql . " jobs SET status=1"; $pdo->exec($sql);',
    '<?php function f($pdo) { $sql="UPDATE"; $n=1; $sql=$sql . " jobs SET status=1"; $pdo->exec($sql); }',
    '<?php $pdo->exec("UPDATE things SET x=1; UPDATE jobs SET status=1");',
] as $source) $reject(static fn() => sr_scan_verify(sr_scan_source($source, 'portal/extra.php'), []), 'unsafe SQL variant');
$check(count(sr_scan_source('<?php // UPDATE jobs SET x=1
/* UPDATE jobs SET x=2 */ $note="Skip paused update jobs";', 'comment.php')) === 0, 'comments and non-SQL text are ignored');
$check(count(sr_scan_source('<?php $pdo->exec("UPDATE things x JOIN jobs j ON j.id=x.id SET x.value=1 WHERE x.id=1");', 'read.php')) === 0, 'a read-only join is not a jobs writer');
$check(count(sr_scan_source('<?php $pdo->exec("UPDATE jobs j JOIN things x ON j.id=x.id SET x.value=1 WHERE x.id=1");', 'read.php')) === 0, 'jobs first in a read-only join is not a writer');
$check(count(sr_scan_source('<?php $pdo->exec("UPDATE things x JOIN jobs j ON j.id=x.id SET x.value=IF(x.value=1,j.status=1,0) WHERE x.id=1");', 'read.php')) === 0, 'jobs comparison inside an assignment value is read-only');
$aliased = sr_scan_source('<?php function f($p) { $p->exec(script_runs_legacy_sql($p, "UPDATE `jobs` AS j SET j.status=1 WHERE j.id=1/*script_run_legacy*/", "j")); }', 'guard.php');
$check(count($aliased) === 1 && $aliased[0]['guarded'] && $aliased[0]['alias'] === 'j', 'correct builder and backtick alias recognized');
$wrong = str_replace('"j"));', '"jobs"));', '<?php $p->exec(script_runs_legacy_sql($p, "UPDATE jobs j SET j.status=1 WHERE j.id=1/*script_run_legacy*/", "j"));');
$check(!sr_scan_source($wrong, 'wrong.php')[0]['guarded'], 'wrong jobs alias is not a guard');
$heredocGuard = sr_scan_source("<?php \$pdo->exec(script_runs_legacy_sql(\$pdo, <<<SQL\nUPDATE jobs SET status=1 WHERE id=1/*script_run_legacy*/\nSQL));", 'guard.php');
$check(count($heredocGuard) === 1 && $heredocGuard[0]['guarded'], 'heredoc builder argument stays bounded');
echo "script-run writer scanner: $checks passed; " . count($writers) . " writers in $writerFiles files\n";
