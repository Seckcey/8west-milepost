<?php
declare(strict_types=1);

require_once __DIR__ . '/frontera_bridge.php';
require_once __DIR__ . '/capabilities.php'; // The payloads of sessions on the Windows screen.

const MP_FRONTERA_TUNNEL_PROTOCOL = 'frontera-staff-tunnel-v2';
const MP_FRONTERA_TUNNEL_PATH = '/v2/milepost';
const MP_FRONTERA_TUNNEL_HOST_ORIGIN = 'https://frontera-host.invalid';
const MP_FRONTERA_TUNNEL_PURPOSE = 'staff';
const MP_FRONTERA_TUNNEL_BODY_LIMIT = 4096;
const MP_FRONTERA_TUNNEL_MAX_FIELDS = 15; // register_host with its payload.
const MP_FRONTERA_TUNNEL_REGISTER_WINDOW_MS = 12_000;
const MP_FRONTERA_TUNNEL_MAX_LIFETIME_MS = 1_800_000;
// Exact signed v2 marker for a grant-renewed fleet console, never a grant itself.
const MP_FRONTERA_TUNNEL_RENEWABLE_MS = 253_402_300_799_000;
const MP_FRONTERA_TUNNEL_CONNECT_TIMEOUT_MS = 500;
const MP_FRONTERA_TUNNEL_CALL_TIMEOUT_MS = 1500;
const MP_FRONTERA_TUNNEL_STOP_TIMEOUT_MS = 5000;
// Sessions that follow the Windows screen, also while it is locked and before anybody has signed in, name their payload in
// requests and replies. The older kind names none, and no kind is ever taken for another.
// An open desktop that may be shown is 'desktop'. One that may not, because of how Windows asks for approvals there, is 'ordinary'.
const MP_FRONTERA_CONSOLE_READY = ['prelogon', 'locked', 'desktop'];
const MP_FRONTERA_CONSOLE_STATES = ['checking', 'paused', 'prelogon', 'locked', 'desktop', 'ordinary', 'unverified', 'remote',
    'multiple', 'unsupported', 'starting', 'active', 'cleanup', 'unavailable'];
// Only these two speak about one session, so only they name it.
const MP_FRONTERA_CONSOLE_OCCUPIED = ['starting', 'active'];

/** Exact integer Unix epoch milliseconds without floating-point conversion. */
function mp_frontera_tunnel_now_ms(): int
{
    $tod = gettimeofday();
    return ((int)$tod['sec'] * 1000) + intdiv((int)$tod['usec'], 1000);
}

/** @return array{protocol:'frontera-staff-tunnel-v2',state:'unavailable'} */
function mp_frontera_tunnel_unavailable(): array
{
    return [
        'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
        'state' => 'unavailable',
    ];
}

// Keep the failure site out of both wire protocols.
final class FronteraTunnelDiagnostic
{
    public string $code = 'agent';
    public ?int $relayMs = null;
    private bool $sawTime = false;

    // Only the authenticated private response can supply this sample. Never use
    // the caller's headers, the forwarder's Date, or a second copy.
    public function readHeader(string $line): int
    {
        if (str_starts_with($line, 'HTTP/')) {
            $this->sawTime = false;
            $this->relayMs = null;
        } elseif (strncasecmp($line, 'X-Frontera-Time-Ms:', 19) === 0) {
            $this->relayMs = !$this->sawTime && preg_match('/\AX-Frontera-Time-Ms: *([1-9][0-9]{12})\r\n\z/i', $line, $match)
                ? (int)$match[1] : null;
            $this->sawTime = true;
        }
        return strlen($line);
    }

    public function sendTime(): void
    {
        if ($this->relayMs !== null) header('X-Frontera-Time-Ms: ' . $this->relayMs);
    }

    public function refuse(string $code): array
    {
        $this->code = $code;
        return mp_frontera_tunnel_unavailable();
    }
}

function mp_frontera_tunnel_positive_id(mixed $value): bool
{
    return PHP_INT_SIZE >= 8 && is_int($value) && $value >= 1;
}

function mp_frontera_tunnel_hex_nonzero(mixed $value, int $length): bool
{
    return $length >= 2 && mp_frontera_hex($value, $length) && $value !== str_repeat('0', $length);
}

function mp_frontera_tunnel_sha256_hex(mixed $value): bool
{
    return mp_frontera_tunnel_hex_nonzero($value, 64);
}

function mp_frontera_tunnel_base64url_nonzero(mixed $value, int $bytes): bool
{
    return $bytes >= 1 && mp_frontera_media_value($value, $bytes);
}

function mp_frontera_tunnel_p1363_signature(mixed $value): bool
{
    return mp_frontera_tunnel_hex_nonzero($value, 128);
}

/** Validate a 65-byte uncompressed SEC1 NIST P-256 public key in lowercase hex. */
function mp_frontera_tunnel_sec1_p256_public_key(mixed $value): bool
{
    if (!mp_frontera_hex($value, 130) || !str_starts_with($value, '04')
        || !function_exists('openssl_pkey_get_public')) {
        return false;
    }
    // Wrap the point in SubjectPublicKeyInfo with id-ecPublicKey and prime256v1.
    $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200' . $value);
    $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n")
        . "-----END PUBLIC KEY-----\n";
    return openssl_pkey_get_public($pem) !== false;
}

/** Hash the decoded SEC1 point to match the gateway's enrollment fingerprint. */
function mp_frontera_tunnel_public_key_binding(mixed $publicKeyHex): ?string
{
    return mp_frontera_tunnel_sec1_p256_public_key($publicKeyHex)
        ? hash('sha256', hex2bin($publicKeyHex)) : null;
}

/**
 * Reusable strict JSON object decoder: bounded UTF-8, no duplicate/escaped-alias keys at any
 * depth, no floats or int64 overflows, and no JSON lists masquerading as objects.
 */
function mp_frontera_tunnel_decode_json_object(
    string $wire,
    int $maxBytes = MP_FRONTERA_TUNNEL_BODY_LIMIT,
    int $maxDepth = 8,
    bool $allowLists = false
): ?array {
    if ($maxBytes < 2 || $maxDepth < 2 || $wire === '' || strlen($wire) > $maxBytes
        || preg_match('//u', $wire) !== 1) {
        return null;
    }
    $structure = preg_replace('~"(?:[^"\\\\]++|\\\\.)*"~s', '""', $wire);
    if (!is_string($structure) || preg_match('/\.|[0-9][eE]/', $structure) === 1) {
        return null;
    }
    $obj = json_decode($wire, false, $maxDepth);
    $assoc = json_decode($wire, true, $maxDepth);
    if (!$obj instanceof stdClass || !is_array($assoc) || !mp_frontera_wfh_unique_members($wire, $assoc)) {
        return null;
    }

    $objectMembers = 0;
    $stack = [$obj];
    while (($node = array_pop($stack)) !== null) {
        if ($node instanceof stdClass) {
            $vars = get_object_vars($node);
            $objectMembers += count($vars);
            foreach ($vars as $key => $child) {
                if (str_contains((string)$key, "\0") || is_float($child)) {
                    return null;
                }
                if ($child instanceof stdClass || is_array($child)) {
                    $stack[] = $child;
                }
            }
        } elseif (is_array($node)) {
            if (!$allowLists) {
                return null;
            }
            foreach ($node as $child) {
                if (is_float($child)) {
                    return null;
                }
                if ($child instanceof stdClass || is_array($child)) {
                    $stack[] = $child;
                }
            }
        }
    }
    return substr_count($structure, ':') === $objectMembers ? $assoc : null;
}

/** @param list<string> $expectedKeys */
function mp_frontera_tunnel_require_exact_fields(array $object, array $expectedKeys): bool
{
    if (count($object) !== count($expectedKeys)) {
        return false;
    }
    foreach ($expectedKeys as $key) {
        if (!array_key_exists($key, $object)) {
            return false;
        }
    }
    return true;
}

/**
 * Validate a canonical DNS authority (with optional non-default port) or synthetic
 * 127.0.0.1:<unprivilegedPort>.
 */
function mp_frontera_tunnel_canonical_endpoint(mixed $endpoint, int $defaultPort): ?string
{
    if (!is_string($endpoint) || $endpoint === '') {
        return null;
    }
    if (preg_match('/\A127\.0\.0\.1:([1-9][0-9]{3,4})\z/', $endpoint, $loopback) === 1) {
        $port = (int)$loopback[1];
        return ($port >= 1024 && $port <= 65535 && $port !== $defaultPort) ? $endpoint : null;
    }
    if (preg_match('/\A([a-z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?\z/', $endpoint, $parts) !== 1) {
        return null;
    }
    $host = $parts[1];
    if (str_starts_with($host, '.') || str_ends_with($host, '.')) {
        return null;
    }
    if (isset($parts[2]) && $parts[2] !== '') {
        $port = (int)$parts[2];
        if ($port < 1 || $port > 65535 || $port === $defaultPort) {
            return null;
        }
    }
    $labels = explode('.', $host);
    if (count($labels) < 2) {
        return null;
    }
    foreach ($labels as $label) {
        if ($label === '' || strlen($label) > 63 || str_starts_with($label, 'xn--')
            || preg_match('/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/', $label) !== 1) {
            return null;
        }
    }
    $tld = $labels[count($labels) - 1];
    if (in_array($tld, ['invalid', 'localhost'], true) || preg_match('/\A[a-z]{2,63}\z/', $tld) !== 1) {
        return null;
    }
    return $endpoint;
}

function mp_frontera_tunnel_canonical_https_origin(mixed $origin): ?string
{
    if (!is_string($origin) || !str_starts_with($origin, 'https://')) {
        return null;
    }
    $authority = mp_frontera_tunnel_canonical_endpoint(substr($origin, 8), 443);
    return $authority === null ? null : 'https://' . $authority;
}

/** Normalize installation cfg('base_url'): root HTTPS deployment with optional single trailing slash. */
function mp_frontera_tunnel_normalize_base_url(mixed $baseUrl): ?string
{
    if (!is_string($baseUrl) || !str_starts_with($baseUrl, 'https://')) {
        return null;
    }
    $trimmed = strlen($baseUrl) > 8 && str_ends_with($baseUrl, '/')
        ? substr($baseUrl, 0, -1)
        : $baseUrl;
    return mp_frontera_tunnel_canonical_https_origin($trimmed);
}

/** Validate a pathless canonical wss:// socket target. */
function mp_frontera_tunnel_canonical_wss_target(mixed $target): ?string
{
    if (!is_string($target) || !str_starts_with($target, 'wss://')) {
        return null;
    }
    $authority = mp_frontera_tunnel_canonical_endpoint(substr($target, 6), 443);
    return $authority === null ? null : 'wss://' . $authority;
}

/** Only loopback http://127.0.0.1:<unprivilegedPort> via the local mTLS forwarder is permitted. */
function mp_frontera_tunnel_canonical_admin_origin(mixed $origin): ?string
{
    if (!is_string($origin) || preg_match('/\Ahttp:\/\/127\.0\.0\.1:([1-9][0-9]{3,4})\z/', $origin, $m) !== 1) {
        return null;
    }
    $port = (int)$m[1];
    return ($port >= 1024 && $port <= 65535) ? $origin : null;
}

/**
 * Validate and extract the pairwise-distinct canonical endpoints required for a v2 profile.
 *
 * @return array{
 *     viewer_origin:string,
 *     host_origin:string,
 *     host_socket_target:string,
 *     admin_origin:string,
 *     viewer_authority:string,
 *     host_authority:string,
 *     admin_authority:string
 * }|null
 */
function mp_frontera_tunnel_validate_endpoints(array $profileConfig): ?array
{
    $viewerOrigin = mp_frontera_tunnel_canonical_https_origin($profileConfig['viewer_origin'] ?? null);
    $hostOrigin = array_key_exists('host_origin', $profileConfig)
        ? ($profileConfig['host_origin'] === MP_FRONTERA_TUNNEL_HOST_ORIGIN ? MP_FRONTERA_TUNNEL_HOST_ORIGIN : null)
        : MP_FRONTERA_TUNNEL_HOST_ORIGIN;
    $hostSocketTarget = mp_frontera_tunnel_canonical_wss_target($profileConfig['host_socket_target'] ?? null);
    $adminOrigin = mp_frontera_tunnel_canonical_admin_origin($profileConfig['admin_origin'] ?? null);
    if ($viewerOrigin === null || $hostOrigin === null || $hostSocketTarget === null || $adminOrigin === null) {
        return null;
    }
    $viewerAuthority = substr($viewerOrigin, 8);
    $hostAuthority = substr($hostSocketTarget, 6);
    $adminAuthority = substr($adminOrigin, 7);
    [$viewerHost, $viewerPort] = array_pad(explode(':', $viewerAuthority, 2), 2, '443');
    [$targetHost, $targetPort] = array_pad(explode(':', $hostAuthority, 2), 2, '443');
    [, $adminPort] = explode(':', $adminAuthority, 2);
    // Keep each deployment listener distinct. The registration transcript still binds
    // the original canonical authorities, including their ports.
    $viewerLoopback = $viewerHost === '127.0.0.1';
    $targetLoopback = $targetHost === '127.0.0.1';
    if ($viewerAuthority === $hostAuthority
        || (($viewerLoopback || $targetLoopback) ? $viewerPort === $targetPort : $viewerHost === $targetHost)
        || $viewerPort === $adminPort || $targetPort === $adminPort) {
        return null;
    }
    return [
        'viewer_origin' => $viewerOrigin,
        'host_origin' => $hostOrigin,
        'host_socket_target' => $hostSocketTarget,
        'admin_origin' => $adminOrigin,
        'viewer_authority' => $viewerAuthority,
        'host_authority' => $hostAuthority,
        'admin_authority' => $adminAuthority,
    ];
}

/**
 * What one request carries in addition when it belongs to a session that follows the Windows screen. The operations that
 * clean up or ask in general are the same for both kinds, so they have none.
 *
 * @return list<string>|null
 */
function mp_frontera_tunnel_console_fields(string $operation, array $request = []): ?array
{
    return match ($operation) {
        'registration_open' => ['payload', 'candidate_sha256'],
        'poll' => ['payload', 'console_state', 'admission_revision', 'report_seq',
            ...(in_array($request['console_state'] ?? null, MP_FRONTERA_CONSOLE_OCCUPIED, true) ? ['attempt'] : [])],
        'connect' => ['payload', 'admission_revision'],
        'prove', 'register_host', 'challenge_media', 'renew_media', 'progress', 'viewer' => ['payload'],
        default => null,
    };
}

function mp_frontera_tunnel_validate_console_fields(array $input, array $fields): bool
{
    return in_array($input['payload'] ?? null, MP_FRONTERA_CONSOLE_PAYLOADS, true)
        && (!in_array('candidate_sha256', $fields, true) || mp_frontera_tunnel_sha256_hex($input['candidate_sha256'] ?? null))
        && (!in_array('console_state', $fields, true)
            || in_array($input['console_state'] ?? null, MP_FRONTERA_CONSOLE_STATES, true))
        && (!in_array('admission_revision', $fields, true) || mp_frontera_tunnel_positive_id($input['admission_revision'] ?? null))
        && (!in_array('report_seq', $fields, true) || mp_frontera_tunnel_positive_id($input['report_seq'] ?? null))
        && (!in_array('attempt', $fields, true) || mp_frontera_attempt($input['attempt'] ?? null));
}

/**
 * The fields of a device operation. A request that names a payload has those of that kind as well.
 *
 * @return list<string>|null
 */
function mp_frontera_tunnel_device_fields(string $operation, array $request = []): ?array
{
    if (array_key_exists('payload', $request)) {
        $fields = mp_frontera_tunnel_device_fields($operation);
        $more = mp_frontera_tunnel_console_fields($operation, $request);
        return $fields === null || $more === null ? null : [...$fields, ...$more];
    }
    return match ($operation) {
        'console_locked' => [],
        'poll' => ['public_key', 'lease'],
        'registration_open' => ['public_key', 'nonce'],
        'registration_status' => ['public_key', 'lease', 'nonce', 'retired_generation'],
        'prove' => ['public_key', 'attempt', 'signature'],
        'register_host' => ['public_key', 'attempt', 'session', 'kx', 'sign', 'signature'],
        'challenge_media' => ['public_key', 'attempt', 'session'],
        'renew_media' => ['public_key', 'attempt', 'session', 'signature'],
        default => null,
    };
}

function mp_frontera_tunnel_lease_device_op(string $operation): bool
{
    return in_array($operation, ['poll', 'registration_open', 'registration_status', 'console_locked'], true);
}

function mp_frontera_tunnel_validate_device_fields(array $input, array $fields): bool
{
    if (($input['op'] ?? null) === 'console_locked') {
        return $fields === [];
    }
    return mp_frontera_tunnel_sec1_p256_public_key($input['public_key'] ?? null)
        && (!in_array('lease', $fields, true) || mp_frontera_tunnel_sha256_hex($input['lease'] ?? null))
        && (!in_array('nonce', $fields, true) || mp_frontera_tunnel_sha256_hex($input['nonce'] ?? null))
        && (!in_array('retired_generation', $fields, true)
            || (mp_frontera_tunnel_positive_id($input['retired_generation'] ?? null)
                && $input['retired_generation'] <= (1 << 60)))
        && (!in_array('attempt', $fields, true) || mp_frontera_attempt($input['attempt'] ?? null))
        && (!in_array('session', $fields, true) || mp_frontera_tunnel_base64url_nonzero($input['session'] ?? null, 16))
        && (!in_array('kx', $fields, true) || mp_frontera_tunnel_distinct_keypair($input['kx'] ?? null, $input['sign'] ?? null))
        && (!in_array('signature', $fields, true) || mp_frontera_tunnel_p1363_signature($input['signature'] ?? null));
}

/** Parse the agent-facing request. Only the device proof and an echoed generation are accepted. */
function mp_frontera_tunnel_parse_device_request(string $body): ?array
{
    $input = mp_frontera_tunnel_decode_json_object($body);
    if ($input === null || ($input['protocol'] ?? null) !== MP_FRONTERA_TUNNEL_PROTOCOL
        || !is_string($input['op'] ?? null)
        || !mp_frontera_tunnel_positive_id($input['generation'] ?? null)
        || $input['generation'] > (1 << 60)) {
        return null;
    }
    $fields = mp_frontera_tunnel_device_fields($input['op'], $input);
    return $fields !== null
        && mp_frontera_tunnel_require_exact_fields($input, array_merge(['protocol', 'op', 'generation'], $fields))
        && mp_frontera_tunnel_validate_device_fields($input, $fields)
        && (!array_key_exists('payload', $input) || mp_frontera_tunnel_validate_console_fields($input, $fields))
            ? $input : null;
}

function mp_frontera_tunnel_build_request(string $operation, array $fields): ?array
{
    if (array_key_exists('protocol', $fields) || array_key_exists('op', $fields)) {
        return null;
    }
    return mp_frontera_tunnel_validate_request([
        'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
        'op' => $operation,
    ] + $fields);
}

/** Validate an outbound /v2/milepost request against tunnel_http.go's exact operation schema. */
function mp_frontera_tunnel_validate_request(array $request): ?array
{
    if (PHP_INT_SIZE < 8 || count($request) > MP_FRONTERA_TUNNEL_MAX_FIELDS
        || ($request['protocol'] ?? null) !== MP_FRONTERA_TUNNEL_PROTOCOL
        || !is_string($request['op'] ?? null)) {
        return null;
    }
    $op = $request['op'];
    if ($op === 'revoke') {
        $keys = ['protocol', 'op', 'tenant_id'];
        if (isset($request['client_id'])) $keys[] = 'client_id';
        if (isset($request['agent_id'], $request['client_id'])) $keys[] = 'agent_id';
        foreach (array_slice($keys, 2) as $key) {
            if (!mp_frontera_tunnel_positive_id($request[$key] ?? null)) return null;
        }
        return mp_frontera_tunnel_require_exact_fields($request, $keys) ? $request : null;
    }
    foreach (['tenant_id', 'client_id', 'agent_id', 'generation'] as $idField) {
        if (!mp_frontera_tunnel_positive_id($request[$idField] ?? null)) {
            return null;
        }
    }

    $expected = ['protocol', 'op', 'tenant_id', 'client_id', 'agent_id', 'generation'];
    if (!mp_frontera_tunnel_lease_device_op($op)) {
        if (!mp_frontera_tunnel_positive_id($request['user_id'] ?? null)
            || !in_array($request['role'] ?? null, ['admin', 'tech'], true)) {
            return null;
        }
        $expected[] = 'user_id';
        $expected[] = 'role';
    } elseif ($request['generation'] > (1 << 60)) {
        return null;
    }

    $deviceFields = mp_frontera_tunnel_device_fields($op);
    if ($deviceFields !== null) {
        if (!mp_frontera_tunnel_validate_device_fields($request, $deviceFields)) {
            return null;
        }
        array_push($expected, ...$deviceFields);
    } else {
        $staffFields = match ($op) {
            'status' => ($request['prepare'] ?? null) === true ? ['prepare'] : [],
            'connect' => ['binding'],
            'progress', 'stop' => ['binding', 'attempt'],
            'viewer' => ['binding', 'attempt', 'kx', 'sign'],
            default => null,
        };
        if ($staffFields === null
            || (in_array('binding', $staffFields, true) && !mp_frontera_tunnel_sha256_hex($request['binding'] ?? null))
            || (in_array('attempt', $staffFields, true) && !mp_frontera_attempt($request['attempt'] ?? null))
            || ($op === 'viewer' && !mp_frontera_tunnel_distinct_keypair($request['kx'] ?? null, $request['sign'] ?? null))) {
            return null;
        }
        array_push($expected, ...$staffFields);
    }
    if (array_key_exists('payload', $request)) {
        $consoleFields = mp_frontera_tunnel_console_fields($op, $request);
        if ($consoleFields === null || !mp_frontera_tunnel_validate_console_fields($request, $consoleFields)) {
            return null;
        }
        array_push($expected, ...$consoleFields);
        if ($op === 'poll' && ($request['wake_hint'] ?? null) === true) $expected[] = 'wake_hint';
        if ($op === 'registration_open' && ($request['fleet'] ?? null) === true) $expected[] = 'fleet';
    }

    if (!mp_frontera_tunnel_require_exact_fields($request, $expected)) {
        return null;
    }
    $ordered = [];
    foreach ($expected as $key) {
        $ordered[$key] = $request[$key];
    }
    return $ordered;
}

function mp_frontera_tunnel_distinct_keypair(mixed $kx, mixed $sign): bool
{
    return mp_frontera_tunnel_base64url_nonzero($kx, 32)
        && mp_frontera_tunnel_base64url_nonzero($sign, 32)
        && !hash_equals($kx, $sign);
}

function mp_frontera_tunnel_scope_differs_from_enrollment(string $scopeBase64, string $enrolledFingerprintHex): bool
{
    $scopeRaw = base64_decode(strtr($scopeBase64, '-_', '+/'), true);
    $enrolledRaw = hex2bin($enrolledFingerprintHex);
    return is_string($scopeRaw) && is_string($enrolledRaw)
        && strlen($scopeRaw) === 32 && strlen($enrolledRaw) === 32
        && !hash_equals($enrolledRaw, $scopeRaw);
}

/**
 * Validate a raw JSON response from /v2/milepost for a specific validated operation.
 * Returns null on any protocol, schema, state, side, origin, key, or expiry violation.
 */
function mp_frontera_tunnel_validate_response(
    string $operation,
    array $request,
    string $rawResponse,
    array $profileConfig,
    ?int $nowMs = null,
    bool $fleetDevice = false
): ?array {
    $validatedReq = mp_frontera_tunnel_validate_request($request);
    $endpoints = mp_frontera_tunnel_validate_endpoints($profileConfig);
    if ($validatedReq === null || $validatedReq['op'] !== $operation || $endpoints === null) {
        return null;
    }
    $now = $nowMs ?? mp_frontera_tunnel_now_ms();
    if ($now <= 0 || $now > PHP_INT_MAX - MP_FRONTERA_TUNNEL_MAX_LIFETIME_MS) {
        return null;
    }
    $reply = mp_frontera_tunnel_decode_json_object($rawResponse, MP_FRONTERA_TUNNEL_BODY_LIMIT, 8, false);
    if ($reply === null
        || ($reply['protocol'] ?? null) !== MP_FRONTERA_TUNNEL_PROTOCOL
        || !is_string($reply['state'] ?? null)) {
        return null;
    }
    $state = $reply['state'];
    if ($state === 'unavailable') {
        return mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state'])
            ? mp_frontera_tunnel_unavailable()
            : null;
    }

    $payload = $validatedReq['payload'] ?? null;
    // These replies repeat what their request said. A request of the older kind has nothing to repeat.
    $echo = $payload !== null ? array_intersect_key($validatedReq, array_flip(match ($operation) {
        'registration_open' => ['payload', 'candidate_sha256'],
        'poll' => ['payload', 'admission_revision', 'report_seq'],
        default => [],
    })) : [];
    foreach ($echo as $key => $value) {
        if (($reply[$key] ?? null) !== $value) {
            return null;
        }
    }

    switch ($operation) {
        case 'revoke':
            return $state === 'revoked' && mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state']) ? $reply : null;
        case 'console_locked':
            return $state === 'locked' && mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state'])
                ? ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'locked']
                : null;
        case 'registration_open':
        case 'registration_status':
            $isStatus = $operation === 'registration_status';
            $fields = ['protocol', 'state', 'nonce', 'generation', 'binding', 'lease'];
            if ($isStatus) {
                $fields[] = 'retired_generation';
            }
            array_push($fields, ...array_keys($echo));
            $binding = mp_frontera_tunnel_public_key_binding($validatedReq['public_key']);
            if (!mp_frontera_tunnel_require_exact_fields($reply, $fields)
                || !in_array($state, $isStatus ? ['pending', 'expired'] : ['opened'], true)
                || $reply['generation'] !== $validatedReq['generation']
                || $binding === null || $reply['binding'] !== $binding
                || $reply['nonce'] !== $validatedReq['nonce']
                || !mp_frontera_tunnel_sha256_hex($reply['lease'])
                || ($isStatus && ($reply['lease'] !== $validatedReq['lease']
                    || $reply['retired_generation'] !== $validatedReq['retired_generation']))) {
                return null;
            }
            return $reply;

        case 'poll':
            if ($state === 'registered') {
                if (array_key_exists('wake_pending', $reply)) {
                    if (!$fleetDevice || !isset($profileConfig['fleet']) || empty($validatedReq['wake_hint'])
                        || !is_bool($reply['wake_pending'])) return null;
                    $echo['wake_pending'] = $reply['wake_pending'];
                }
                return mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state', ...array_keys($echo)])
                    ? ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'registered'] + $echo
                    : null;
            }
            if ($state !== 'launch'
                || !mp_frontera_tunnel_require_exact_fields(
                    $reply,
                    ['protocol', 'state', 'attempt', 'user_id', 'role', 'challenge', ...array_keys($echo)]
                )
                || !mp_frontera_attempt($reply['attempt'])
                || $reply['attempt'] !== ($validatedReq['attempt'] ?? $reply['attempt'])
                || !mp_frontera_tunnel_positive_id($reply['user_id'])
                || !in_array($reply['role'], ['admin', 'tech'], true)
                || (array_key_exists('staff_user_id', $profileConfig)
                    && !(isset($profileConfig['fleet']) && $profileConfig['staff_user_id'] === null)
                    && $reply['user_id'] !== $profileConfig['staff_user_id'])
                || !mp_frontera_device_challenge($reply['challenge'], $reply['user_id'], $validatedReq)) {
                return null;
            }
            return [
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'launch',
                'attempt' => $reply['attempt'],
                'user_id' => $reply['user_id'],
                'role' => $reply['role'],
                'challenge' => $reply['challenge'],
            ] + $echo;

        case 'status':
            if (array_key_exists('payload', $reply)) {
                return mp_frontera_tunnel_validate_console_status($reply);
            }
            if (in_array($state, ['waiting', 'locked'], true)) {
                return mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state'])
                    ? ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => $state]
                    : null;
            }
            if ($state === 'ready'
                && mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state', 'binding'])
                && mp_frontera_tunnel_sha256_hex($reply['binding'])) {
                return [
                    'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                    'state' => 'ready',
                    'binding' => $reply['binding'],
                ];
            }
            return null;

        case 'connect':
            if ($state === 'pending'
                && mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state', 'attempt'])
                && mp_frontera_attempt($reply['attempt'])) {
                return [
                    'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                    'state' => 'pending',
                    'attempt' => $reply['attempt'],
                ];
            }
            return null;

        case 'progress':
            if (in_array($state, ['pending', 'authorized'], true)
                && mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state'])) {
                return ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => $state];
            }
            return null;

        case 'prove':
            if ($state !== 'register_required'
                || !mp_frontera_tunnel_require_exact_fields(
                    $reply,
                    ['protocol', 'state', 'attempt', 'session', 'registration']
                )
                || !mp_frontera_attempt($reply['attempt'])
                || !hash_equals($validatedReq['attempt'], $reply['attempt'])
                || !mp_frontera_tunnel_base64url_nonzero($reply['session'], 16)
                || !is_array($reply['registration'])) {
                return null;
            }
            $enrolledBinding = mp_frontera_tunnel_public_key_binding($validatedReq['public_key']);
            $registration = $enrolledBinding === null
                ? null
                : mp_frontera_tunnel_validate_registration($reply['registration'], $endpoints, $enrolledBinding, $now, $payload,
                    $fleetDevice && isset($profileConfig['fleet']));
            if ($registration === null) {
                return null;
            }
            return [
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'register_required',
                'attempt' => $reply['attempt'],
                'session' => $reply['session'],
                'registration' => $registration,
            ];

        case 'viewer':
        case 'register_host':
            if ($state !== 'connected'
                || !mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state', 'bootstrap'])
                || !is_array($reply['bootstrap'])) {
                return null;
            }
            $expectedSide = $operation === 'viewer' ? 'viewer' : 'host';
            $enrolledBinding = $operation === 'viewer'
                ? $validatedReq['binding']
                : mp_frontera_tunnel_public_key_binding($validatedReq['public_key']);
            $bootstrap = $enrolledBinding === null
                ? null
                : mp_frontera_tunnel_validate_bootstrap(
                    $reply['bootstrap'],
                    $expectedSide,
                    $endpoints,
                    $enrolledBinding,
                    $now,
                    $payload,
                    $fleetDevice && isset($profileConfig['fleet'])
                );
            if ($bootstrap === null
                || ($operation === 'register_host' && !hash_equals($validatedReq['session'], $bootstrap['sid']))) {
                return null;
            }
            return [
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'connected',
                'bootstrap' => $bootstrap,
            ];

        case 'challenge_media':
            if ($state === 'renewal'
                && mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state', 'challenge'])
                && mp_frontera_device_challenge(
                    $reply['challenge'],
                    $validatedReq['user_id'],
                    $validatedReq,
                    $validatedReq['session']
                )) {
                return [
                    'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                    'state' => 'renewal',
                    'challenge' => $reply['challenge'],
                ];
            }
            return null;

        case 'renew_media':
            if ($state === 'renewed'
                && mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state'])) {
                return ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'renewed'];
            }
            return null;

        case 'stop':
            if (in_array($state, ['stopped', 'stop_confirmed', 'stop_unconfirmed'], true)
                && mp_frontera_tunnel_require_exact_fields($reply, ['protocol', 'state'])) {
                return ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => $state];
            }
            return null;

        default:
            return null;
    }
}

/** Ready comes only with the two screens that a session may begin on, and only then with the key of the computer. */
function mp_frontera_tunnel_validate_console_status(array $reply): ?array
{
    $ready = in_array($reply['console_state'] ?? null, MP_FRONTERA_CONSOLE_READY, true);
    $fields = ['protocol', 'state', 'payload', 'console_state', 'admission_revision', ...($ready ? ['binding'] : [])];
    return mp_frontera_tunnel_require_exact_fields($reply, $fields)
        && $reply['state'] === ($ready ? 'ready' : 'waiting')
        && mp_frontera_tunnel_validate_console_fields($reply, $fields)
        && (!$ready || mp_frontera_tunnel_sha256_hex($reply['binding']))
            ? $reply : null;
}

function mp_frontera_tunnel_validate_registration(
    array $reg,
    array $endpoints,
    string $enrolledBindingHex,
    int $nowMs,
    ?string $payload = null,
    bool $fleet = false
): ?array {
    $expected = [
        'binding',
        'nonce',
        'registerByMs',
        'authorityPublicKey',
        'hardExpiryMs',
        'viewerOrigin',
        'hostOrigin',
        'hostSocketTarget',
        ...($payload !== null ? ['payload', 'admission_revision'] : []),
    ];
    if (!mp_frontera_tunnel_require_exact_fields($reg, $expected)
        || ($payload !== null && ($reg['payload'] !== $payload
            || !mp_frontera_tunnel_positive_id($reg['admission_revision'])))
        || !mp_frontera_tunnel_base64url_nonzero($reg['binding'], 32)
        || !mp_frontera_tunnel_scope_differs_from_enrollment($reg['binding'], $enrolledBindingHex)
        || !mp_frontera_tunnel_base64url_nonzero($reg['nonce'], 32)
        || !mp_frontera_tunnel_base64url_nonzero($reg['authorityPublicKey'], 32)
        || !is_int($reg['registerByMs'])
        || !is_int($reg['hardExpiryMs'])
        || $reg['registerByMs'] <= $nowMs
        || $reg['registerByMs'] > $nowMs + MP_FRONTERA_TUNNEL_REGISTER_WINDOW_MS
        || $reg['hardExpiryMs'] <= $nowMs
        || ($reg['hardExpiryMs'] > $nowMs + MP_FRONTERA_TUNNEL_MAX_LIFETIME_MS
            && !($fleet && $payload !== null && $reg['hardExpiryMs'] === MP_FRONTERA_TUNNEL_RENEWABLE_MS))
        || $reg['registerByMs'] > $reg['hardExpiryMs']
        || $reg['viewerOrigin'] !== $endpoints['viewer_origin']
        || $reg['hostOrigin'] !== $endpoints['host_origin']
        || $reg['hostSocketTarget'] !== $endpoints['host_socket_target']) {
        return null;
    }
    $ordered = [];
    foreach ($expected as $key) {
        $ordered[$key] = $reg[$key];
    }
    return $ordered;
}

function mp_frontera_tunnel_validate_bootstrap(
    array $boot,
    string $expectedSide,
    array $endpoints,
    string $enrolledBindingHex,
    int $nowMs,
    ?string $payload = null,
    bool $fleet = false
): ?array {
    $expected = [
        'role',
        'sid',
        'binding',
        'purpose',
        'viewerOrigin',
        'hostOrigin',
        'sourceOrigin',
        'socketTarget',
        'authorityPublicKey',
        'hardExpiryMs',
        'tickets',
        ...($payload !== null ? ['payload'] : []),
    ];
    if (!mp_frontera_tunnel_require_exact_fields($boot, $expected)
        || ($payload !== null && $boot['payload'] !== $payload)
        || $boot['role'] !== $expectedSide
        || !mp_frontera_tunnel_base64url_nonzero($boot['sid'], 16)
        || !mp_frontera_tunnel_base64url_nonzero($boot['binding'], 32)
        || !mp_frontera_tunnel_scope_differs_from_enrollment($boot['binding'], $enrolledBindingHex)
        || $boot['purpose'] !== MP_FRONTERA_TUNNEL_PURPOSE
        || $boot['viewerOrigin'] !== $endpoints['viewer_origin']
        || $boot['hostOrigin'] !== $endpoints['host_origin']
        || !mp_frontera_tunnel_base64url_nonzero($boot['authorityPublicKey'], 32)
        || !is_int($boot['hardExpiryMs'])
        || $boot['hardExpiryMs'] <= $nowMs
        || ($boot['hardExpiryMs'] > $nowMs + MP_FRONTERA_TUNNEL_MAX_LIFETIME_MS
            && !($fleet && $payload !== null && $boot['hardExpiryMs'] === MP_FRONTERA_TUNNEL_RENEWABLE_MS))
        || !is_array($boot['tickets'])
        || !mp_frontera_tunnel_require_exact_fields($boot['tickets'], ['control', 'media'])
        || !mp_frontera_tunnel_distinct_keypair($boot['tickets']['control'], $boot['tickets']['media'])) {
        return null;
    }

    $socketTarget = mp_frontera_tunnel_canonical_wss_target($boot['socketTarget']);
    if ($socketTarget === null) {
        return null;
    }
    if ($expectedSide === 'host') {
        if ($boot['sourceOrigin'] !== $endpoints['host_origin']
            || $socketTarget !== $endpoints['host_socket_target']) {
            return null;
        }
    } else {
        if ($boot['sourceOrigin'] !== $endpoints['viewer_origin']
            || $socketTarget !== 'wss://' . $endpoints['viewer_authority']) {
            return null;
        }
    }

    return [
        'role' => $boot['role'],
        'sid' => $boot['sid'],
        'binding' => $boot['binding'],
        'purpose' => MP_FRONTERA_TUNNEL_PURPOSE,
        'viewerOrigin' => $boot['viewerOrigin'],
        'hostOrigin' => $boot['hostOrigin'],
        'sourceOrigin' => $boot['sourceOrigin'],
        'socketTarget' => $socketTarget,
        'authorityPublicKey' => $boot['authorityPublicKey'],
        'hardExpiryMs' => $boot['hardExpiryMs'],
        'tickets' => [
            'control' => $boot['tickets']['control'],
            'media' => $boot['tickets']['media'],
        ],
        ...($payload !== null ? ['payload' => $payload] : []),
    ];
}

/**
 * Execute a strict private POST /v2/milepost exchange over the dedicated loopback forwarder.
 * An optional $transport callable allows deterministic testing without live network sockets.
 */
function mp_frontera_tunnel_bridge_call(
    array $profileConfig,
    string $operation,
    array $fields,
    ?callable $transport = null,
    bool $fleetDevice = false,
    ?FronteraTunnelDiagnostic $diagnostic = null
): array {
    $diagnostic ??= new FronteraTunnelDiagnostic();
    $diagnostic->code = 'relay_request';
    $endpoints = mp_frontera_tunnel_validate_endpoints($profileConfig);
    $secret = $profileConfig['secret'] ?? null;
    $request = mp_frontera_tunnel_build_request($operation, $fields);
    if ($endpoints === null || !mp_frontera_tunnel_sha256_hex($secret) || $request === null) {
        return $diagnostic->refuse('relay_request');
    }
    $body = json_encode($request, JSON_UNESCAPED_SLASHES);
    if (!is_string($body) || strlen($body) > MP_FRONTERA_TUNNEL_BODY_LIMIT) {
        return $diagnostic->refuse('relay_encode');
    }

    $responseBody = '';
    $overrideNowMs = null;
    if ($transport !== null) {
        $result = $transport($profileConfig, $body, $operation);
        if (is_string($result)) {
            $status = 200;
            $contentType = 'application/json';
            $responseBody = $result;
        } elseif (is_array($result)
            && is_int($result['status'] ?? null)
            && is_string($result['body'] ?? null)) {
            $status = $result['status'];
            $contentType = is_string($result['content_type'] ?? null) ? $result['content_type'] : 'application/json';
            $responseBody = $result['body'];
            if (array_key_exists('now_ms', $result)) {
                if (!is_int($result['now_ms'])) {
                    return $diagnostic->refuse('transport_clock');
                }
                $overrideNowMs = $result['now_ms'];
            }
        } else {
            return $diagnostic->refuse('transport_result');
        }
        if ($status !== 200 || $contentType !== 'application/json'
            || strlen($responseBody) > MP_FRONTERA_TUNNEL_BODY_LIMIT) {
            return $diagnostic->refuse('transport_envelope');
        }
    } else {
        if (!function_exists('curl_init')) {
            return $diagnostic->refuse('curl_missing');
        }
        $curl = curl_init($endpoints['admin_origin'] . MP_FRONTERA_TUNNEL_PATH);
        if ($curl === false) {
            return $diagnostic->refuse('curl_init');
        }
        $timeoutMs = $operation === 'stop'
            ? MP_FRONTERA_TUNNEL_STOP_TIMEOUT_MS
            : MP_FRONTERA_TUNNEL_CALL_TIMEOUT_MS;
        try {
            $diagnostic->code = 'relay_io';
            $ok = curl_setopt_array($curl, [
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $body,
                CURLOPT_HTTPHEADER => [
                    'Authorization: Bearer ' . $secret,
                    'Content-Type: application/json',
                    'Accept: application/json',
                    'Expect:',
                ],
                CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
                CURLOPT_CONNECTTIMEOUT_MS => MP_FRONTERA_TUNNEL_CONNECT_TIMEOUT_MS,
                CURLOPT_TIMEOUT_MS => $timeoutMs,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_MAXREDIRS => 0,
                CURLOPT_PROXY => '',
                CURLOPT_NOPROXY => '*',
                CURLOPT_PROTOCOLS => CURLPROTO_HTTP,
                CURLOPT_REDIR_PROTOCOLS => 0,
                CURLOPT_HEADERFUNCTION => static fn($ch, string $line): int => $diagnostic->readHeader($line),
                CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$responseBody): int {
                    $size = strlen($chunk);
                    if (strlen($responseBody) + $size > MP_FRONTERA_TUNNEL_BODY_LIMIT) {
                        return 0;
                    }
                    $responseBody .= $chunk;
                    return $size;
                },
            ]);
            if (!$ok) return $diagnostic->refuse('curl_options');
            if (curl_exec($curl) !== true) return $diagnostic->refuse('relay_io');
            if (curl_getinfo($curl, CURLINFO_RESPONSE_CODE) !== 200) return $diagnostic->refuse('relay_http');
            if (curl_getinfo($curl, CURLINFO_CONTENT_TYPE) !== 'application/json') {
                return $diagnostic->refuse('relay_content');
            }
        } finally {
            curl_close($curl);
        }
    }

    $nowMs = $overrideNowMs ?? mp_frontera_tunnel_now_ms();
    $diagnostic->code = 'relay_invalid';
    $reply = mp_frontera_tunnel_validate_response($operation, $request, $responseBody, $profileConfig, $nowMs, $fleetDevice);
    if ($reply === null) return mp_frontera_tunnel_unavailable();
    if ($reply['state'] === 'unavailable') $diagnostic->code = 'relay_refused';
    return $reply;
}
