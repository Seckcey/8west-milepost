<?php
declare(strict_types=1);

/** The bridge origin and its dedicated credential are installation configuration only. */
function mp_frontera_bridge_config(): ?array
{
    $config = cfg('frontera', []);
    $origin = is_array($config) ? ($config['origin'] ?? null) : null;
    $secret = is_array($config) ? ($config['secret'] ?? null) : null;
    if (!is_string($origin) || !mp_frontera_hex($secret, 64) || $secret === str_repeat('0', 64)) {
        return null;
    }

    $https = preg_match('~\Ahttps://([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?\z~', $origin, $parts) === 1;
    if (!$https && preg_match('~\Ahttp://(127\.0\.0\.1):([1-9][0-9]{0,4})\z~', $origin, $parts) !== 1) {
        return null;
    }
    if (str_ends_with($parts[1], '.') || !filter_var($parts[1], FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
        || (int)($parts[2] ?? 0) > 65535) {
        return null;
    }
    return [
        'origin' => $origin,
        'secret' => $secret,
        // Heartbeat reads the raw pilot setting. A configured pilot only reports device verification.
        'managed_preview' => ($config['managed_preview'] ?? null) === true
            && !array_key_exists('managed_pilot', $config),
    ];
}

/** The employee preview is explicitly enabled and stays disjoint from the nominated Windows pilot. */
function mp_frontera_wfh_bridge_config(): ?array
{
    $raw = cfg('frontera', []);
    $config = is_array($raw) && ($raw['wfh_sessions'] ?? null) === true ? mp_frontera_bridge_config() : null;
    return ($config['managed_preview'] ?? false) === true ? $config + ['wfh_sessions' => true] : null;
}

/** A WFH reply must not cross an on-disk config replacement within this request. */
function mp_frontera_wfh_config_revision(): ?string
{
    $path = APP_ROOT . '/config/config.php';
    clearstatcache(true, $path);
    $digest = is_file($path) ? @hash_file('sha256', $path) : false;
    return is_string($digest) ? $digest : null;
}

function mp_frontera_wfh_authority(mixed $authority): bool
{
    return mp_frontera_hex($authority, 64) && $authority !== str_repeat('0', 64);
}

/** A decoded duplicate (including an escaped alias) cannot satisfy an exact WFH object schema. */
function mp_frontera_wfh_unique_members(string $wire, array $decoded): bool
{
    $members = 0;
    $levels = [$decoded];
    while (($level = array_pop($levels)) !== null) {
        $members += array_is_list($level) ? 0 : count($level);
        foreach ($level as $field) {
            if (is_array($field)) $levels[] = $field;
        }
    }
    $structure = preg_replace('~"(?:[^"\\\\]++|\\\\.)*"~s', '""', $wire);
    return is_string($structure) && substr_count($structure, ':') === $members;
}

function mp_frontera_hex(mixed $value, int $length): bool
{
    return is_string($value) && strlen($value) === $length && strspn($value, '0123456789abcdef') === $length;
}

function mp_frontera_attempt(mixed $value): bool
{
    return mp_frontera_hex($value, 32) && $value !== str_repeat('0', 32);
}

/** Media identifiers are fixed-width, nonzero, canonical raw base64url. */
function mp_frontera_media_value(mixed $value, int $bytes): bool
{
    if (!is_string($value) || strlen($value) !== intdiv($bytes * 8 + 5, 6)
        || preg_match('/\A[A-Za-z0-9_-]+\z/', $value) !== 1) {
        return false;
    }
    $raw = base64_decode(strtr($value, '-_', '+/'), true);
    return is_string($raw) && strlen($raw) === $bytes && $raw !== str_repeat("\0", $bytes)
        && hash_equals(rtrim(strtr(base64_encode($raw), '+/', '-_'), '='), $value);
}

/** Only fixed-schema states cross back from the private bridge to the page or enrolled agent. */
function mp_frontera_bridge_call(array $config, string $operation, array $fields): array
{
    $unavailable = ['state' => 'unavailable'];
    $mediaKey = match ($operation) {
        'prove_media', 'wfh_prove_media' => 'host_key',
        'viewer', 'wfh_viewer' => 'viewer_key',
        default => null,
    };
    $wfh = str_starts_with($operation, 'wfh_');
    $managedMedia = $wfh || $mediaKey !== null || in_array($operation, ['challenge_media', 'renew_media'], true);
    if (($wfh && ($config['wfh_sessions'] ?? false) !== true)
        || ($managedMedia && ($config['managed_preview'] ?? false) !== true) || !function_exists('curl_init')) {
        return $unavailable;
    }
    $body = json_encode(['op' => $operation] + $fields);
    $curl = curl_init($config['origin'] . '/v1/milepost');
    if ($body === false || $curl === false) {
        return $unavailable;
    }

    $response = '';
    $stop = $operation === 'stop' || $operation === 'wfh_stop';
    try {
        if (!curl_setopt_array($curl, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_HTTPHEADER => [
                'Authorization: Bearer ' . $config['secret'],
                'Content-Type: application/json',
                'Accept: application/json',
            ],
            CURLOPT_CONNECTTIMEOUT_MS => 500,
            CURLOPT_TIMEOUT_MS => $stop ? 5000 : 1500,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            CURLOPT_PROTOCOLS => str_starts_with($config['origin'], 'https://') ? CURLPROTO_HTTPS : CURLPROTO_HTTP,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$response): int {
                $size = strlen($chunk);
                if (strlen($response) + $size > 2048) {
                    return 0;
                }
                $response .= $chunk;
                return $size;
            },
        ]) || curl_exec($curl) !== true || curl_getinfo($curl, CURLINFO_RESPONSE_CODE) !== 200) {
            return $unavailable;
        }
    } finally {
        curl_close($curl);
    }

    if ($stop) {
        // Only the broker's exact receipt can confirm endpoint teardown. Reject duplicate or extra members.
        return preg_match('/\A[ \t\r\n]*\{[ \t\r\n]*"state"[ \t\r\n]*:[ \t\r\n]*"(stopped|stop_confirmed|stop_unconfirmed)"[ \t\r\n]*\}[ \t\r\n]*\z/',
            $response, $receipt) === 1 ? ['state' => $receipt[1]] : $unavailable;
    }

    $reply = json_decode($response, true, 8);
    if ($wfh && (!is_array($reply) || !mp_frontera_wfh_unique_members($response, $reply))) {
        return $unavailable;
    }
    $state = is_array($reply) ? ($reply['state'] ?? null) : null;
    if ($operation === 'status' && $state === 'ready' && count($reply) === 2
        && mp_frontera_hex($reply['binding'] ?? null, 64)) {
        return ['state' => 'ready', 'binding' => $reply['binding']];
    }
    if (($operation === 'connect' || $operation === 'wfh_connect') && $state === 'pending' && count($reply) === 2
        && mp_frontera_attempt($reply['attempt'] ?? null)) {
        return ['state' => 'pending', 'attempt' => $reply['attempt']];
    }
    if ($operation === 'poll' && $state === 'challenge' && count($reply) === 3
        && is_int($reply['user_id'] ?? null) && $reply['user_id'] > 0
        && mp_frontera_device_challenge($reply['challenge'] ?? null, $reply['user_id'], $fields)) {
        return ['state' => 'challenge', 'user_id' => $reply['user_id'], 'challenge' => $reply['challenge']];
    }

    if ($operation === 'challenge_media' && $state === 'renewal' && count($reply) === 3
        && is_int($reply['user_id'] ?? null) && $reply['user_id'] > 0 && $reply['user_id'] === ($fields['user_id'] ?? null)
        && is_string($fields['session'] ?? null)
        && mp_frontera_device_challenge($reply['challenge'] ?? null, $reply['user_id'], $fields, $fields['session'])) {
        return ['state' => 'renewal', 'user_id' => $reply['user_id'], 'challenge' => $reply['challenge']];
    }

    if (($operation === 'wfh_poll' && $state === 'challenge')
        || ($operation === 'wfh_challenge_media' && $state === 'renewal')) {
        $authority = $reply['authority'] ?? null;
        $renewal = $operation === 'wfh_challenge_media';
        $session = $renewal ? ($fields['session'] ?? null) : null;
        if (count($reply) !== 3 || ($renewal && (!is_string($session) || $authority !== ($fields['authority'] ?? null)))
            || !mp_frontera_wfh_device_challenge($reply['challenge'] ?? null, $authority, $fields, $session)) {
            return $unavailable;
        }
        return ['state' => $state, 'authority' => $authority, 'challenge' => $reply['challenge']];
    }

    if ($mediaKey !== null && $state === 'authorized' && count($reply) === 3
        && mp_frontera_media_value($reply['session'] ?? null, 16)
        && mp_frontera_media_value($reply[$mediaKey] ?? null, 32)) {
        return ['state' => 'authorized', 'session' => $reply['session'], $mediaKey => $reply[$mediaKey]];
    }

    $allowed = match ($operation) {
        'status' => ['waiting'],
        'poll', 'wfh_poll' => ['registered'],
        'progress', 'wfh_progress' => ['pending', 'authorized'],
        'prove' => ['authorized'],
        'renew_media', 'wfh_renew_media' => ['renewed'],
        default => [],
    };
    return in_array($state, $allowed, true) && count($reply) === 1 ? ['state' => $state] : $unavailable;
}

function mp_frontera_device_challenge(mixed $challenge, int $userId, array $device, ?string $session = null): bool
{
    if (!mp_frontera_hex($challenge, 308) || ($session !== null && !mp_frontera_media_value($session, 16))) {
        return false;
    }
    // Operation 1 launches with a zero session. Operation 2 binds the current live session.
    $operation = $session === null ? "\x01" : "\x02";
    $sessionBytes = $session === null ? str_repeat("\0", 16) : base64_decode(strtr($session, '-_', '+/'), true);
    // The private broker owns nonce generation and consumption. The portal verifies the signed binding.
    $prefix = "frontera-managed-device-proof-v1\0" . $operation
        . pack('J5', $userId, $device['tenant_id'], $device['client_id'], $device['agent_id'], $device['generation'])
        . hash('sha256', hex2bin($device['public_key']), true)
        . $sessionBytes;
    return str_starts_with($challenge, bin2hex($prefix)) && substr($challenge, -64) !== str_repeat('0', 64);
}

function mp_frontera_wfh_device_challenge(mixed $challenge, mixed $authority, array $device, ?string $session = null): bool
{
    if (!mp_frontera_hex($challenge, 358) || !mp_frontera_wfh_authority($authority)
        || ($session !== null && !mp_frontera_media_value($session, 16))) {
        return false;
    }
    $operation = $session === null ? "\x01" : "\x02";
    $sessionBytes = $session === null ? str_repeat("\0", 16) : base64_decode(strtr($session, '-_', '+/'), true);
    $prefix = "frontera-employee-device-proof-v1\0" . $operation . hex2bin($authority)
        . pack('J4', $device['tenant_id'], $device['client_id'], $device['agent_id'], $device['generation'])
        . hash('sha256', hex2bin($device['public_key']), true)
        . $sessionBytes;
    return str_starts_with($challenge, bin2hex($prefix)) && substr($challenge, -64) !== str_repeat('0', 64);
}
