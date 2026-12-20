<?php
declare(strict_types=1);

// The deployment key is separate from the database, relay and package pins.
// Only a locked Windows heartbeat writes, and only an authorized handoff reads.
function mp_rd_key(mixed $key): string
{
    if (!is_string($key) || !preg_match('/\A[0-9a-f]{64}\z/', $key) || $key === str_repeat('0', 64)) {
        throw new RuntimeException('Windows credential protection unavailable.');
    }
    return hex2bin($key);
}

function mp_rd_reference(string $value): bool
{
    return preg_match('/\A!rd-v1:[0-9a-f]{64}\z/', $value) === 1;
}

function mp_rd_store(PDO $pdo, int $tenant, int $agent, string $value, string $prior, mixed $key): string
{
    if (!$pdo->inTransaction() || min($tenant, $agent) <= 0) throw new LogicException('Missing credential lock.');
    if ($value === '' && ($prior === '' || mp_rd_reference($prior))) return '';
    $nonce = random_bytes(12);
    $cipher = openssl_encrypt($value !== '' ? $value : $prior, 'aes-256-gcm', mp_rd_key($key),
        OPENSSL_RAW_DATA, $nonce, $tag, "rustdesk-v1/$tenant/$agent");
    if ($cipher === false || strlen($tag) !== 16) throw new RuntimeException('Windows credential unavailable.');
    $sealed = $nonce . $tag . $cipher;
    $pdo->prepare('INSERT INTO rustdesk_windows_credentials (tenant_id,agent_id,envelope) VALUES (?,?,?)
        ON DUPLICATE KEY UPDATE envelope=?')->execute([$tenant, $agent, $sealed, $sealed]);
    return '!rd-v1:' . hash('sha256', $sealed);
}

function mp_rd_read(PDO $pdo, int $tenant, int $agent, string $value, mixed $key): string
{
    if (!$pdo->inTransaction() || min($tenant, $agent) <= 0) throw new LogicException('Missing credential lock.');
    if (!mp_rd_reference($value)) return $value;
    $q = $pdo->prepare('SELECT envelope FROM rustdesk_windows_credentials WHERE tenant_id=? AND agent_id=? FOR UPDATE');
    $q->execute([$tenant, $agent]);
    $blob = $q->fetchColumn();
    if (!is_string($blob) || strlen($blob) < 29 || !hash_equals($value, '!rd-v1:' . hash('sha256', $blob))) {
        throw new RuntimeException('Windows credential unavailable.');
    }
    $plain = openssl_decrypt(substr($blob, 28), 'aes-256-gcm', mp_rd_key($key), OPENSSL_RAW_DATA,
        substr($blob, 0, 12), substr($blob, 12, 16), "rustdesk-v1/$tenant/$agent");
    if ($plain === false) throw new RuntimeException('Windows credential unavailable.');
    return $plain;
}
