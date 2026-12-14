<?php
/**
 * Change a few values inside one literal array block of a PHP config file and keep every other byte.
 *
 * The release tools used to load the live config and write it back with var_export(), which froze
 * whatever the file pulled in with require/include (for example the Westy activation file) into
 * static values. These helpers edit the file's own text instead: existing values are replaced in
 * place, missing keys are appended to the end of the block, and a missing block is appended to the
 * end of the returned array, which is the same order PHP gives when the tools set those keys.
 * The callers then load the result and compare it with what they expect.
 */
declare(strict_types=1);

function mp_config_text(array|string $token): string
{
    return is_array($token) ? $token[1] : $token;
}

function mp_config_next(array $tokens, int $i): int
{
    for ($i++, $n = count($tokens); $i < $n; $i++) {
        $t = $tokens[$i];
        if (!is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) return $i;
    }
    return count($tokens);
}

function mp_config_previous(array $tokens, int $i): int
{
    for ($i--; $i >= 0; $i--) {
        $t = $tokens[$i];
        if (!is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) return $i;
    }
    return -1;
}

function mp_config_is_key(array $tokens, int $i, string $key): bool
{
    $t = $tokens[$i];
    if (!is_array($t) || $t[0] !== T_CONSTANT_ENCAPSED_STRING || !in_array($t[1], ["'$key'", "\"$key\""], true)) return false;
    $arrow = mp_config_next($tokens, $i);
    return $arrow < count($tokens) && is_array($tokens[$arrow]) && $tokens[$arrow][0] === T_DOUBLE_ARROW;
}

function mp_config_literal(string|bool|int $value): string
{
    return is_bool($value) ? ($value ? 'true' : 'false') : var_export($value, true);
}

/** Index of the bracket that closes the one opened at $open. */
function mp_config_close(array $tokens, int $open): int
{
    $depth = 0;
    for ($i = $open, $n = count($tokens); $i < $n; $i++) {
        $text = mp_config_text($tokens[$i]);
        if ($text === '[' || $text === '(') $depth++;
        elseif ($text === ']' || $text === ')') {
            $depth--;
            if ($depth === 0) return $i;
        }
    }
    throw new RuntimeException('the config has an unclosed array');
}

/** Appends "key => value," entries after the last element of the array that opens at $open. */
function mp_config_append(array &$tokens, int $open, array $entries): void
{
    $close = mp_config_close($tokens, $open);
    $last = mp_config_previous($tokens, $close);
    $indent = isset($tokens[$open + 1]) && is_array($tokens[$open + 1]) && $tokens[$open + 1][0] === T_WHITESPACE
        ? $tokens[$open + 1][1] : ' ';
    $add = '';
    foreach ($entries as $entry) $add .= $indent . $entry . ',';
    $lastText = mp_config_text($tokens[$last]);
    $tokens[$last] = $lastText . ($last === $open || $lastText === ',' ? '' : ',') . $add;
}

/**
 * Sets $values (string or bool) inside the literal array $block of the config source.
 * Throws RuntimeException when the file is not in a shape it can edit safely.
 */
function mp_config_set_values(string $source, string $block, array $values): string
{
    $tokens = token_get_all($source);
    $n = count($tokens);
    $open = null;
    for ($i = 0; $i < $n; $i++) {
        if (!mp_config_is_key($tokens, $i, $block)) continue;
        $candidate = mp_config_next($tokens, mp_config_next($tokens, $i));
        $value = $tokens[$candidate] ?? null;
        if (is_array($value) && $value[0] === T_ARRAY) {
            $candidate = mp_config_next($tokens, $candidate);
            $literal = ($tokens[$candidate] ?? null) === '(';
        } else {
            $literal = $value === '[';
        }
        if (!$literal) {
            throw new RuntimeException("'$block' must be a literal array in the config; edit it by hand");
        }
        if ($open !== null) throw new RuntimeException("the config has more than one '$block' array");
        $open = $candidate;
    }

    if ($open === null) {
        // No block yet: append one to the end of the single returned array literal.
        $returns = [];
        foreach ($tokens as $i => $t) if (is_array($t) && $t[0] === T_RETURN) $returns[] = $i;
        $arr = count($returns) === 1 ? mp_config_next($tokens, $returns[0]) : $n;
        if ($arr >= $n || $tokens[$arr] !== '[') {
            throw new RuntimeException("the config has no '$block' block and no single `return [ ... ]` to add it to; add it by hand");
        }
        $lines = [];
        foreach ($values as $key => $value) $lines[] = var_export($key, true) . ' => ' . mp_config_literal($value) . ',';
        mp_config_append($tokens, $arr, [var_export($block, true) . " => [\n    " . implode("\n    ", $lines) . "\n  ]"]);
        return implode('', array_map('mp_config_text', $tokens));
    }

    $close = mp_config_close($tokens, $open);
    $found = [];
    $depth = 0;
    for ($i = $open; $i <= $close; $i++) {
        $text = mp_config_text($tokens[$i]);
        if ($text === '[' || $text === '(') { $depth++; continue; }
        if ($text === ']' || $text === ')') { $depth--; continue; }
        if ($depth !== 1) continue;
        foreach ($values as $key => $value) {
            if (!mp_config_is_key($tokens, $i, $key)) continue;
            $v = mp_config_next($tokens, mp_config_next($tokens, $i));
            $t = $tokens[$v] ?? null;
            $plain = is_array($t) && (
                (is_string($value) && $t[0] === T_CONSTANT_ENCAPSED_STRING)
                || (is_bool($value) && $t[0] === T_STRING && in_array(strtolower($t[1]), ['true', 'false'], true)));
            if (!$plain) throw new RuntimeException("$block.$key must be a plain literal in the config; edit it by hand");
            if (isset($found[$key])) throw new RuntimeException("$block.$key appears twice in the config");
            $tokens[$v] = [$t[0], mp_config_literal($value), $t[2]];
            $found[$key] = true;
        }
    }
    $missing = [];
    foreach ($values as $key => $value) {
        if (!isset($found[$key])) $missing[] = var_export($key, true) . ' => ' . mp_config_literal($value);
    }
    if ($missing) mp_config_append($tokens, $open, $missing);
    return implode('', array_map('mp_config_text', $tokens));
}

/** Find value tokens globally, or only among one array's direct children. */
function mp_config_matching_values(array $tokens, string $key, ?array $parent): array
{
    $found = [];
    $depth = 0;
    $start = $parent === null ? 0 : $parent[0] + 1;
    $end = $parent === null ? count($tokens) : $parent[1];
    for ($i = $start; $i < $end; $i++) {
        if (($parent === null || $depth === 0) && mp_config_is_key($tokens, $i, $key)) {
            $found[] = mp_config_next($tokens, mp_config_next($tokens, $i));
        }
        if (!is_string($tokens[$i])) continue;
        if (in_array($tokens[$i], ['[', '(', '{'], true)) $depth++;
        elseif (in_array($tokens[$i], [']', ')', '}'], true)) $depth--;
    }
    return $found;
}

/** Replace existing literal leaves at one unique array path; never create a path or field. */
function mp_config_set_path_values(string $source, array $path, array $values): string
{
    if (!$path) throw new RuntimeException('config pin path is empty');
    $tokens = token_get_all($source);
    $parent = null;
    $label = implode('.', $path);
    foreach ($path as $key) {
        $matches = mp_config_matching_values($tokens, $key, $parent);
        if (count($matches) !== 1) throw new RuntimeException("$label must have one existing literal array path");
        $open = $matches[0];
        $token = $tokens[$open] ?? null;
        if (is_array($token) && $token[0] === T_ARRAY) {
            $open = mp_config_next($tokens, $open);
            if (($tokens[$open] ?? null) !== '(') throw new RuntimeException("$label is not a literal array");
        } elseif ($token !== '[') {
            throw new RuntimeException("$label is not a literal array");
        }
        $close = mp_config_close($tokens, $open);
        $after = $tokens[mp_config_next($tokens, $close)] ?? null;
        if (!in_array($after, [',', ']', ')'], true)) throw new RuntimeException("$label is not a complete literal array");
        $parent = [$open, $close];
    }
    foreach ($values as $key => $value) {
        $matches = mp_config_matching_values($tokens, $key, $parent);
        if (count($matches) !== 1) throw new RuntimeException("$label.$key must be one existing literal leaf");
        $index = $matches[0];
        $token = $tokens[$index] ?? null;
        $next = mp_config_next($tokens, $index);
        $plain = is_array($token) && (
            (is_string($value) && $token[0] === T_CONSTANT_ENCAPSED_STRING)
            || (is_int($value) && $token[0] === T_LNUMBER));
        if (!$plain || (($tokens[$next] ?? null) !== ',' && $next !== $parent[1])) {
            throw new RuntimeException("$label.$key must be a complete string or integer literal");
        }
        $tokens[$index] = [$token[0], mp_config_literal($value), $token[2]];
    }
    return implode('', array_map('mp_config_text', $tokens));
}

/**
 * Rebuilds refresh metadata only. A newer Linux release also moves both version pins together
 * after checking the existing installer and update channels agree. No key or file access.
 */
function mp_config_native_release_updates(array $base, array $manifest, string $platform): array
{
    if (!array_key_exists('native_agent_management', $base)) return [];
    $native = $base['native_agent_management'];
    if (!is_array($native)) throw new RuntimeException('existing native management config must be an array');
    if (!array_key_exists('releases', $native)) return [];
    if (!is_array($native['releases'])) throw new RuntimeException('existing native releases must be an array');
    if (!array_key_exists($platform, $native['releases'])) return [];
    $prior = $native['releases'][$platform];
    if (!is_array($prior)) throw new RuntimeException('existing native platform pins must be an array');
    $versionPins = [];
    $versionChange = $platform === 'linux' && (
        ($prior['amd64']['version'] ?? null) !== $manifest['agentVersion']
        || ($prior['arm64']['version'] ?? null) !== $manifest['agentVersion']
    );
    if ($versionChange) {
        $pinned = $prior['amd64']['version'] ?? null;
        $package = $prior['amd64']['package_version'] ?? null;
        $arches = array_column($manifest['artifacts'], 'architecture');
        sort($arches);
        if ($arches !== ['amd64', 'arm64'] || !is_array($prior['amd64'] ?? null) || !is_array($prior['arm64'] ?? null)
            || $pinned !== ($prior['arm64']['version'] ?? null) || $package !== ($prior['arm64']['package_version'] ?? null)) {
            throw new RuntimeException('Linux architectures must both be present and agree on existing version and package_version');
        }
        $next = $manifest['agentVersion'];
        $pattern = '/^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}$/D';
        if (!is_string($pinned) || !is_string($next) || !preg_match($pattern, $pinned) || !preg_match($pattern, $next)) {
            throw new RuntimeException('malformed Linux agent version; expected x.y.z without leading zeros');
        }
        // Compare decimal components without overflowing PHP integers.
        $oldParts = explode('.', $pinned);
        foreach (explode('.', $next) as $i => $part) {
            if ($part === $oldParts[$i]) continue;
            $order = (strlen($part) <=> strlen($oldParts[$i])) ?: strcmp($part, $oldParts[$i]);
            if ($order < 0) throw new RuntimeException('Linux manifest version is older than the pinned release');
            break;
        }
        if (!is_string($package)) throw new RuntimeException('malformed pinned Linux package_version');
        if (!is_string($manifest['packageVersion'] ?? null)
            || !preg_match('/^' . preg_quote($next, '/') . '-[1-9][0-9]*$/D', $manifest['packageVersion'])) {
            throw new RuntimeException('malformed Linux package version; expected agentVersion-N with a positive revision');
        }
        $installer = $base['linux_agent'] ?? [];
        $expected = ['package_version' => $package, 'sha256_amd64' => $prior['amd64']['sha256'] ?? null,
            'sha256_arm64' => $prior['arm64']['sha256'] ?? null];
        foreach ($expected as $key => $value) {
            if (array_key_exists($key, $installer) && $installer[$key] !== $value) {
                throw new RuntimeException("linux_agent.$key disagrees with existing Linux release pins; edit by hand");
            }
        }
        $versionPins = ['version' => $next, 'package_version' => $manifest['packageVersion']];
    }
    $updates = [];
    foreach ($manifest['artifacts'] as $artifact) {
        $arch = $artifact['architecture'];
        $release = $prior[$arch] ?? null;
        if (!$versionChange && (!is_array($release) || ($release['version'] ?? null) !== $manifest['agentVersion']
            || ($platform === 'linux' && ($release['package_version'] ?? null) !== $manifest['packageVersion']))) {
            throw new RuntimeException('existing native release version must match the rebuild');
        }
        if (!is_string($release['sha256'] ?? null) || !is_int($release['size_bytes'] ?? null)
            || !is_string($release['source_commit'] ?? null)) {
            throw new RuntimeException('existing native release pin types are invalid');
        }
        $updates[$arch] = $versionPins + ['sha256' => $artifact['sha256'], 'size_bytes' => $artifact['bytes'],
            'source_commit' => $manifest['sourceCommit']];
    }
    return $updates;
}

/** Writes a new private file; refuses to replace anything. */
function mp_config_write_new(string $path, string $content): void
{
    if (file_exists($path) || is_link($path)) throw new RuntimeException('staged config output already exists');
    $parent = dirname($path);
    if (!is_dir($parent) || is_link($parent)) throw new RuntimeException('staged config parent is unsafe');
    $written = @file_put_contents($path, $content, LOCK_EX);
    if ($written !== strlen($content)) {
        @unlink($path);
        throw new RuntimeException('could not write the complete staged config');
    }
    if (!@chmod($path, 0600)) {
        @unlink($path);
        throw new RuntimeException('could not make the staged config private');
    }
}
