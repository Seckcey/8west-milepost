<?php
/** The portal supplies bytes by address. The signed Windows build owns the runtime pins. */
declare(strict_types=1);

const MP_AGENT_MODULE_FILES = ['execution' => 'codex.exe', 'computer_use' => 'cua-driver.exe'];
// Downloadable packages are independent of the two signed runtime modules.
const MP_AGENT_DOWNLOAD_FILES = MP_AGENT_MODULE_FILES + ['rustdesk' => 'rustdesk-setup.exe'];
const MP_AGENT_MODULE_GLOBAL_LIMIT = 4;
const MP_AGENT_MODULE_PER_AGENT_LIMIT = 1;
const MP_AGENT_MODULE_ERRORS = [
    '' => '', 'not_published' => 'not published yet', 'http' => 'the server could not send the download',
    'network' => 'no connection', 'range' => 'the download could not resume', 'disk_space' => 'not enough disk space',
    'hash_mismatch' => 'the download did not match', 'size_mismatch' => 'the download did not match',
    'store_acl' => 'the Milepost folder is not protected', 'store_content' => 'the Milepost folder contains an unexpected file',
    'busy' => 'the server is busy', 'io' => 'the file could not be read or saved',
];

function mp_agent_modules_sanitize(mixed $input): array
{
    if (!is_array($input) || !array_is_list($input)) return [];
    $rows = [];
    foreach (array_slice($input, 0, 4) as $entry) {
        if (!is_array($entry) || count($entry) !== 5) continue;
        $name = $entry['name'] ?? null;
        $version = $entry['version'] ?? null;
        $state = $entry['state'] ?? null;
        $error = $entry['error'] ?? null;
        $pct = $entry['pct'] ?? null;
        if (!is_string($name) || !isset(MP_AGENT_MODULE_FILES[$name]) || isset($rows[$name])
            || !is_string($version) || strlen($version) > 32 || !preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\z/', $version)
            || !in_array($state, ['absent', 'adopting', 'downloading', 'verifying', 'ready', 'failed', 'blocked'], true)
            || !is_string($error) || !isset(MP_AGENT_MODULE_ERRORS[$error])
            || !is_int($pct) || $pct < 0 || $pct > 100) continue;
        $rows[$name] = compact('name', 'version', 'state', 'error', 'pct');
    }
    return array_values($rows);
}

/** Null hides the row for a device that has never reported or does not run Windows. */
function mp_agent_modules_view(bool $windows, ?string $stored): ?array
{
    if (!$windows || $stored === null) return null;
    $rows = mp_agent_modules_sanitize(json_decode($stored, true));
    $states = array_column($rows, 'state');
    if (in_array('blocked', $states, true)) {
        $text = 'Blocked: the Milepost folder on this computer is not protected.';
        return ['text' => $text, 'blocked' => true,
            'banner' => 'The Milepost folder on this computer is not protected, so Westy tools cannot be kept up to date there. They may stop working after a future update until that is fixed.'];
    }
    $failed = array_search('failed', $states, true);
    if ($failed !== false) {
        $reason = MP_AGENT_MODULE_ERRORS[$rows[$failed]['error']];
        return ['text' => 'Waiting to try again' . ($reason === '' ? '' : ' (' . $reason . ')'), 'blocked' => false];
    }
    $steps = ['adopting' => 'copying', 'downloading' => 'downloading', 'verifying' => 'checking'];
    foreach ($rows as $row) {
        if (isset($steps[$row['state']])) {
            return ['text' => sprintf('Getting ready (%s, %d%%)', $steps[$row['state']], $row['pct']), 'blocked' => false];
        }
    }
    $text = 'Not reported yet';
    if (in_array('absent', $states, true)) $text = 'Not downloaded yet';
    elseif (count($rows) === count(MP_AGENT_MODULE_FILES)) $text = 'Ready';
    return ['text' => $text, 'blocked' => false];
}

/** Read the wire keys: PHP's parsed query would collapse a repeated name or hash. */
function mp_agent_module_query(string $query): ?array
{
    $parts = explode('&', $query, 3);
    if (count($parts) !== 2) return null;
    $values = [];
    foreach ($parts as $part) {
        $pair = explode('=', $part, 2);
        if (count($pair) !== 2) return null;
        [$key, $value] = array_map('urldecode', $pair);
        if (!in_array($key, ['name', 'sha256'], true) || isset($values[$key])) return null;
        $values[$key] = $value;
    }
    if (!isset(MP_AGENT_DOWNLOAD_FILES[$values['name']]) || !preg_match('/\A[0-9a-f]{64}\z/', $values['sha256'])) return null;
    return ['name' => $values['name'], 'sha256' => $values['sha256']];
}

/** Only open-ended, single byte ranges are supported. Null means unsatisfiable. */
function mp_agent_module_offset(?string $range, int $size): ?int
{
    if ($range === null) return 0;
    if (!preg_match('/\Abytes=([0-9]+)-\z/', $range, $m)) return null;
    $digits = ltrim($m[1], '0');
    if (strlen($digits) > strlen((string)$size)) return null;
    $start = (int)$digits;
    return $start < $size ? $start : null;
}

/** Return one locked marker in this namespace, without waiting. */
function mp_agent_module_slot(string $prefix, int $limit): ?array
{
    for ($slot = 0; $slot < $limit; $slot++) {
        $path = $prefix . '-' . $slot;
        $handle = desktop_hold_lock($path);
        if ($handle !== null) return [$path, $handle];
    }
    return null;
}

/** The returned hold uses desktop_hold_release's unlink-while-locked protocol. */
function mp_agent_module_acquire(int $agentId): ?array
{
    require_once __DIR__ . '/desktop_hold.php';
    if ($agentId <= 0) return null;
    try { $dir = desktop_transient_directory(); }
    catch (DesktopRefused) { return null; }
    $agent = mp_agent_module_slot($dir . '/module-agent-' . $agentId, MP_AGENT_MODULE_PER_AGENT_LIMIT);
    if ($agent === null) return null;
    $global = mp_agent_module_slot($dir . '/module-slot', MP_AGENT_MODULE_GLOBAL_LIMIT);
    if ($global !== null) return ['own' => $agent[0], 'session' => $agent[1], 'place' => $global[1]];
    @unlink($agent[0]);
    fclose($agent[1]);
    return null;
}

/** @return resource|null A regular file from the publication directory, already opened for streaming. */
function mp_agent_module_open(string $root, string $name, string $hash)
{
    if (!isset(MP_AGENT_DOWNLOAD_FILES[$name]) || !preg_match('/\A[0-9a-f]{64}\z/', $hash)) return null;
    clearstatcache(true);
    $path = realpath($root);
    if ($path === false || is_link($root) || !is_dir($path)) return null;
    foreach ([$name, $hash, MP_AGENT_DOWNLOAD_FILES[$name]] as $part) {
        $path .= DIRECTORY_SEPARATOR . $part;
        if (is_link($path)) return null;
    }
    if (realpath($path) !== $path || !is_file($path)) return null;
    $handle = @fopen($path, 'rb');
    if ($handle === false) return null;
    $opened = fstat($handle);
    clearstatcache(true);
    $named = @lstat($path);
    if ($opened === false || $named === false || ($named['mode'] & 0170000) !== 0100000
        || ($opened['mode'] & 0170000) !== 0100000 || $named['dev'] !== $opened['dev']
        || $named['ino'] !== $opened['ino'] || realpath($path) !== $path) {
        fclose($handle);
        return null;
    }
    return $handle;
}

/** Byte hashing belongs to the drift check, never the request that serves a range. */
function mp_agent_module_drift(string $root): array
{
    if (!is_link($root) && !file_exists($root)) return [];
    if (is_link($root) || !is_dir($root)) {
        return [['kind' => 'module_path', 'variant' => 'modules', 'detail' => 'Publication directory is not a regular directory.']];
    }
    $findings = [];
    try {
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::SELF_FIRST);
        foreach ($files as $entry) {
            if (!$entry->isLink() && $entry->isDir()) continue;
            $relative = $files->getSubIterator()->getSubPathname();
            $parts = explode(DIRECTORY_SEPARATOR, $relative);
            $digest = !$entry->isLink() && $entry->isFile() ? @hash_file('sha256', $entry->getPathname()) : false;
            if (count($parts) < 3 || $digest === false || $digest !== $parts[1]
                || ($parts[0] === 'rustdesk' && (count($parts) !== 3 || $parts[2] !== MP_AGENT_DOWNLOAD_FILES['rustdesk']))) {
                $findings[] = ['kind' => 'module_drift', 'variant' => 'modules/' . $relative,
                    'detail' => 'Published file is unreadable, linked or does not match its SHA-256 folder.'];
            }
        }
    } catch (UnexpectedValueException) {
        $findings[] = ['kind' => 'module_path', 'variant' => 'modules', 'detail' => 'A publication directory could not be read.'];
    }
    return $findings;
}

/** The recursive drift scan cannot see a catalog module that was never published. */
function mp_agent_module_catalog_drift(string $appRoot, array $modules): array
{
    $findings = [];
    foreach ($modules as $module) {
        try { mp_wp_core_module_check($appRoot, $module, true); }
        catch (Throwable $e) {
            $findings[] = ['kind' => 'core_module', 'variant' => $module['name'],
                'detail' => 'Catalog module is missing or differs from its pinned size or SHA-256.'];
        }
    }
    return $findings;
}

/** Publish by hard link from a verified temporary file, never replace a release. */
function mp_publish_rustdesk(string $root, string $source, string $pin, int $bytes): void
{
    if (PHP_SAPI !== 'cli' || $bytes <= 0 || !preg_match('/\A[0-9a-f]{64}\z/', $pin)
        || !is_file($source) || is_link($source) || is_link($root) || !is_dir($root)) {
        throw new InvalidArgumentException('Invalid publication.');
    }
    $dir = realpath($root);
    foreach (['rustdesk', $pin] as $part) {
        $dir .= DIRECTORY_SEPARATOR . $part;
        if (is_link($dir) || (!is_dir($dir) && !mkdir($dir, 0750)) || realpath($dir) !== $dir) {
            throw new RuntimeException('Unsafe directory.');
        }
    }
    $target = $dir . DIRECTORY_SEPARATOR . MP_AGENT_DOWNLOAD_FILES['rustdesk'];
    if (!file_exists($target)) {
        $stage = tempnam($dir, '.receiving-');
        if ($stage === false) throw new RuntimeException('Cannot stage.');
        try {
            if (dirname($stage) !== $dir || !copy($source, $stage) || filesize($stage) !== $bytes
                || hash_file('sha256', $stage) !== $pin || !chmod($stage, 0640) || !link($stage, $target)) {
                throw new RuntimeException('Publication refused.');
            }
        } finally {
            unlink($stage);
        }
    }
    $file = mp_agent_module_open($root, 'rustdesk', $pin);
    if ($file === null) throw new RuntimeException('Unsafe package.');
    try {
        $check = hash_init('sha256');
        if (hash_update_stream($check, $file) !== $bytes || hash_final($check) !== $pin) {
            throw new RuntimeException('Published package mismatch.');
        }
    } finally {
        fclose($file);
    }
}
