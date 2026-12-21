<?php
/** Module reports, device wording and immutable download addressing, with synthetic local files. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/agent_modules.php';

function module_check(bool $ok, string $why): void
{
    if (!$ok) throw new RuntimeException($why);
}

$ready = ['name' => 'execution', 'version' => '0.160.1', 'state' => 'ready', 'error' => '', 'pct' => 100];
$other = array_replace($ready, ['name' => 'computer_use', 'version' => '0.34.0']);
$bad = [
    ['name' => 'extra'], ['version' => '1.2'], ['version' => "1.2.3\n"], ['version' => str_repeat('9', 65536) . '.0.1'],
    ['state' => 'complete'], ['error' => 'free text'], ['pct' => '40'], ['pct' => 1.5], ['pct' => -1],
    ['pct' => 101], ['pct' => true], ['name' => []], ['version' => null], ['unrequested' => 'discard'],
];
foreach ($bad as $change) {
    module_check(mp_agent_modules_sanitize([array_replace($ready, $change), $other]) === [$other], 'invalid entry leaked or hid its neighbor');
}
$atLimit = array_replace($ready, ['version' => str_repeat('9', 28) . '.0.1']);
module_check(mp_agent_modules_sanitize([$atLimit, $other]) === [$atLimit, $other], 'a 32-character version is accepted');
$tooLong = array_replace($atLimit, ['version' => $atLimit['version'] . '0']);
module_check(mp_agent_modules_sanitize([$tooLong, $other]) === [$other], 'a 33-character version drops only its own entry');
module_check(mp_agent_modules_sanitize([['name' => 'execution'], $ready, $ready, $other]) === [$ready, $other], 'unique complete reports');
module_check(mp_agent_modules_sanitize([$ready, $ready, $ready, $ready, $other]) === [$ready], 'only the first four entries are considered');
foreach ([null, 'ready', $ready, ['x' => $ready], [false, 1, null]] as $badRoot) {
    module_check(mp_agent_modules_sanitize($badRoot) === [], 'invalid list');
}
$view = static fn(array $rows): array => mp_agent_modules_view(true, json_encode($rows, JSON_THROW_ON_ERROR));
module_check(mp_agent_modules_view(false, '[]') === null && mp_agent_modules_view(true, null) === null, 'only reported Windows devices');
module_check($view([$ready, $other]) === ['text' => 'Ready', 'blocked' => false], 'both tools ready');
module_check($view([$ready])['text'] === 'Not reported yet' && $view([])['text'] === 'Not reported yet', 'missing reports are not ready');
$absent = array_replace($other, ['state' => 'absent', 'pct' => 0]);
module_check($view([$ready, $absent])['text'] === 'Not downloaded yet', 'absent tool');
foreach (['adopting' => 'copying', 'downloading' => 'downloading', 'verifying' => 'checking'] as $state => $word) {
    $active = array_replace($ready, ['state' => $state, 'pct' => 40]);
    module_check($view([$absent, $active])['text'] === "Getting ready ($word, 40%)", 'active before absent');
}
$reasons = ['not_published' => 'not published yet', 'network' => 'no connection', 'http' => 'the server could not send the download',
    'range' => 'the download could not resume', 'disk_space' => 'not enough disk space', 'hash_mismatch' => 'the download did not match',
    'size_mismatch' => 'the download did not match', 'busy' => 'the server is busy', 'io' => 'the file could not be read or saved',
    'store_acl' => 'the Milepost folder is not protected', 'store_content' => 'the Milepost folder contains an unexpected file', '' => ''];
foreach ($reasons as $error => $words) {
    $failed = array_replace($other, ['state' => 'failed', 'error' => $error]);
    module_check($view([$active, $failed])['text'] === 'Waiting to try again' . ($words === '' ? '' : ' (' . $words . ')'), 'failed tool wording: ' . $error);
}
$blocked = array_replace($ready, ['state' => 'blocked', 'error' => 'store_acl']);
module_check($view([$failed, $blocked]) === [
    'text' => 'Blocked: the Milepost folder on this computer is not protected.',
    'blocked' => true,
    'banner' => 'The Milepost folder on this computer is not protected, so Westy tools cannot be kept up to date there. They may stop working after a future update until that is fixed.',
], 'blocked wins, with a short row and the full warning banner');

$bytes = "\0synthetic\r\nmodule\xff";
$hash = hash('sha256', $bytes);
$query = 'name=execution&sha256=' . $hash;
module_check(mp_agent_module_query($query) === ['name' => 'execution', 'sha256' => $hash], 'exact module query');
module_check(mp_agent_module_query('sha256=' . $hash . '&name=computer_use')['name'] === 'computer_use', 'either key order');
foreach (['', 'name=execution', $query . '&more=1', $query . '&name=execution', 'name[]=execution&sha256=' . $hash,
    'name=execution&sha256=' . strtoupper($hash), $query . '%0a', 'name=execution&sha256=../bad',
    'name=..%2fexecution&sha256=' . $hash, 'name=C%3a%5ctools&sha256=' . $hash, 'name=' . str_repeat('x', 1024) . '&sha256=' . $hash] as $badQuery) {
    module_check(mp_agent_module_query($badQuery) === null, 'invalid download query');
}
module_check(mp_agent_module_offset(null, 10) === 0 && mp_agent_module_offset(null, 0) === 0, 'full download');
foreach (['bytes=0-' => 0, 'bytes=3-' => 3, 'bytes=0009-' => 9] as $range => $start) {
    module_check(mp_agent_module_offset($range, 10) === $start, 'start is inside the file');
}
foreach (['', 'bytes=-2', 'bytes=-', 'bytes=10-', 'bytes=0-4', 'bytes=1-,2-', 'items=0-', "bytes=0-\n", 'bytes=9999999999999999999999999-'] as $range) {
    module_check(mp_agent_module_offset($range, 10) === null, 'invalid range');
}
module_check(mp_agent_module_offset('bytes=0-', 0) === null, 'empty files have no satisfiable range');

$moduleRoute = file_get_contents(__DIR__ . '/../public/api/agent_module.php');
$updateRoute = file_get_contents(__DIR__ . '/../public/api/agent_update.php');
$cacheHeader = "header('Cache-Control: no-store, no-transform');";
module_check(str_contains($moduleRoute, $cacheHeader) && substr_count($updateRoute, $cacheHeader) === 3,
    'module and all three MSI streams ask intermediaries to preserve the bytes');
module_check((bool)preg_match('~if \(\$range !== null\) \{\s*http_response_code\(206\);[^}]*\}\s*'
    . '\$remaining = \$size - \$start;\s*header\(\'Content-Length: \' \. \$remaining\);~', $moduleRoute),
    '200 and 206 both send the number of bytes remaining from the requested offset');

$tmp = sys_get_temp_dir() . '/mp-modules-' . bin2hex(random_bytes(8));
$root = $tmp . '/installers/modules';
$folder = $root . '/execution/' . $hash;
$file = $folder . '/codex.exe';
mkdir($folder, 0700, true);
try {
    module_check(mp_agent_module_drift($tmp . '/unpublished') === [], 'missing modules tree is healthy');
    // Run the actual drift command in legacy MSI mode, where module checks still apply.
    foreach (['cron', 'lib', 'config'] as $dir) mkdir($tmp . '/' . $dir, 0700);
    foreach (['bootstrap', 'installer_delivery', 'agent_modules'] as $lib) copy(__DIR__ . '/../lib/' . $lib . '.php', $tmp . '/lib/' . $lib . '.php');
    copy(__DIR__ . '/../cron/installer_drift_check.php', $tmp . '/cron/installer_drift_check.php');
    file_put_contents($tmp . '/config/config.php', '<?php return [];');
    $cron = static function () use ($tmp): array {
        $process = proc_open([PHP_BINARY, '-d', 'log_errors=1', '-d', 'error_log=' . $tmp . '/cron.log', $tmp . '/cron/installer_drift_check.php'],
            [0 => ['pipe', 'r'], 1 => ['file', $tmp . '/output', 'w'], 2 => ['file', $tmp . '/errors', 'w']], $pipes);
        if (!is_resource($process)) throw new RuntimeException('could not start drift command');
        fclose($pipes[0]);
        return [proc_close($process), file_get_contents($tmp . '/output')];
    };
    file_put_contents($file, $bytes);
    module_check(mp_agent_module_query("name=rustdesk&sha256=$hash") === ['name' => 'rustdesk', 'sha256' => $hash]
        && count(MP_AGENT_MODULE_FILES) === 2 && mp_agent_module_query("name=rustdesk&sha256=$hash&extra=1") === null,
        'RustDesk is a distinct download outside the two runtime modules');
    foreach ([[$hash, strlen($bytes) + 1], [str_repeat('f', 64), strlen($bytes)]] as [$wrong, $length]) {
        $refused = false;
        try { mp_publish_rustdesk($root, $file, $wrong, $length); } catch (RuntimeException) { $refused = true; }
        module_check($refused && mp_agent_module_open($root, 'rustdesk', $wrong) === null, 'wrong pin cannot publish');
    }
    mp_publish_rustdesk($root, $file, $hash, strlen($bytes));
    mp_publish_rustdesk($root, $file, $hash, strlen($bytes));
    $pkg = mp_agent_module_open($root, 'rustdesk', $hash);
    module_check(is_resource($pkg) && stream_get_contents($pkg) === $bytes, 'idempotent publication preserves bytes');
    fclose($pkg);
    $handle = mp_agent_module_open($root, 'execution', $hash);
    module_check(is_resource($handle) && stream_get_contents($handle) === $bytes, 'fixed filename and verified regular descriptor');
    fclose($handle);
    foreach ([['..', $hash], ['execution', '../' . $hash], ['computer_use', $hash]] as [$name, $pin]) {
        module_check(mp_agent_module_open($root, $name, $pin) === null, 'file not published at this address');
    }
    module_check(mp_agent_module_drift($root) === [] && $cron()[0] === 0, 'published bytes match');
    file_put_contents($file, $bytes . '!');
    file_put_contents($folder . '/another.bin', 'different');
    module_check(count(mp_agent_module_drift($root)) === 2, 'each changed file is reported');
    [$exit, $output] = $cron();
    module_check($exit === 1 && str_contains($output, 'installer drift DETECTED (2)') && str_contains($output, 'codex.exe')
        && str_contains($output, 'another.bin'), 'real command reports both mismatches on stdout');
    $log = @file_get_contents($tmp . '/cron.log');
    if ($log === false && PHP_OS_FAMILY === 'Windows') {
        echo "SKIP drift error-log assertion (cron.log unavailable on Windows)\n";
    } else {
        module_check($log !== false && str_contains($log, 'another.bin'), 'real command reports the mismatch in the error log');
    }
    unlink($folder . '/another.bin');
    unlink($file);
    file_put_contents($tmp . '/outside', 'outside');
    // CI is Linux, where creating a symbolic link requires no special user privileges.
    if (PHP_OS_FAMILY !== 'Windows' || @symlink($tmp . '/outside', $file)) {
        if (!is_link($file)) module_check(symlink($tmp . '/outside', $file), 'create symlink fixture');
        module_check(mp_agent_module_open($root, 'execution', $hash) === null && count(mp_agent_module_drift($root)) === 1, 'linked leaf refused');
        unlink($file);
        foreach ([$folder, dirname($folder), $root] as $level) {
            $target = $tmp . '/renamed';
            rename($level, $target);
            try {
                module_check(symlink($target, $level), 'create directory link');
                file_put_contents($file, $bytes);
                module_check(mp_agent_module_open($root, 'execution', $hash) === null, 'linked ancestor refused');
                unlink($file);
            } finally {
                if (is_link($level)) {
                    if (PHP_OS_FAMILY === 'Windows') rmdir($level);
                    else unlink($level);
                }
                rename($target, $level);
            }
        }
    }
} finally {
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
        if ($entry->isLink() || !$entry->isDir()) unlink($entry->getPathname());
        else rmdir($entry->getPathname());
    }
    rmdir($tmp);
}
echo "PASS agent module reports, wording, queries, ranges, paths and drift\n";
