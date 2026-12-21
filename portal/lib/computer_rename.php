<?php
declare(strict_types=1);

const CR_SECRET_TTL_SECS = 900;
const CR_ONLINE_SECS = 120;
const CR_EXPIRED = 'The computer did not pick this up within 15 minutes. The password was erased. Try again.';
const CR_REFUSED = 'The rename could not start. Try again.';

// The same name contract is checked again by the Windows agent.
function cr_name_error(string $name, string $current): ?string
{
    if (!preg_match('/\A[A-Za-z0-9-]{1,15}\z/', $name) || $name[0] === '-' || str_ends_with($name, '-')
        || ctype_digit($name)) {
        return 'Use 1 to 15 letters, numbers or hyphens. The name cannot be all numbers or start or end with a hyphen.';
    }
    return strcasecmp($name, $current) === 0 ? 'Choose a different computer name.' : null;
}

function cr_key(): string
{
    $secret = cfg('app_secret');
    if (!is_string($secret) || $secret === '') throw new RuntimeException('Rename encryption unavailable.');
    return hash_hkdf('sha256', $secret, 32, 'milepost:computer-rename:v1');
}

// The authenticated job id prevents moving an encrypted account to a different job.
function cr_seal(int $jobId, #[SensitiveParameter] string $account, #[SensitiveParameter] string $password): string
{
    $iv = random_bytes(12);
    $plain = json_encode(['job_id'=>$jobId, 'account'=>$account, 'password_b64'=>base64_encode($password)],
        JSON_THROW_ON_ERROR);
    $cipher = openssl_encrypt($plain, 'aes-256-gcm', cr_key(), OPENSSL_RAW_DATA, $iv, $tag);
    if ($cipher === false || strlen($tag) !== 16) throw new RuntimeException('Rename encryption unavailable.');
    return $iv . $tag . $cipher;
}

function cr_open(#[SensitiveParameter] string $blob, int $jobId): ?array
{
    if (strlen($blob) <= 28 || strlen($blob) > 4096) return null;
    $plain = openssl_decrypt(substr($blob, 28), 'aes-256-gcm', cr_key(), OPENSSL_RAW_DATA,
        substr($blob, 0, 12), substr($blob, 12, 16));
    if ($plain === false) return null;
    $data = json_decode($plain, true, 4);
    if (!is_array($data) || ($data['job_id'] ?? null) !== $jobId
        || !is_string($data['account'] ?? null) || !is_string($data['password_b64'] ?? null)) return null;
    $password = base64_decode($data['password_b64'], true);
    return $password === false ? null : ['account'=>$data['account'], 'password'=>$password];
}

function cr_request(PDO $pdo, array $agentRow, array $user, string $newName, bool $domain,
    #[SensitiveParameter] ?string $account, #[SensitiveParameter] ?string $password, int $now): array
{
    if (!in_array($user['role'] ?? '', ['admin','tech'], true)) {
        return ['err', 'Only an administrator or technician can rename this PC.', null];
    }
    try {
        $tenant = tenant_require();
        $agent = (int)$agentRow['id'];
        $actor = (int)$user['id'];
        if ((int)($agentRow['tenant_id'] ?? 0) !== $tenant || (int)($user['tenant_id'] ?? 0) !== $tenant) {
            return ['err', 'Computer unavailable.', null];
        }
        return mp_active_tenant_write($pdo, $tenant, static function (PDO $pdo) use (
            $tenant, $agent, $actor, $newName, $domain, $account, $password, $now
        ): array {
            cr_sweep($pdo, $now);
            // Use the same tenant -> agent -> job lock order as the poll and the canonical mint.
            $lookup = $pdo->prepare('SELECT hostname, os_name, agent_version, capabilities_json, last_seen_at, heartbeat_secs
                FROM agents WHERE id=? AND tenant_id=? AND is_archived=0 FOR UPDATE');
            $lookup->execute([$agent, $tenant]);
            $current = $lookup->fetch(PDO::FETCH_ASSOC);
            if (!$current || !mp_agent_job_decision($current, 'computer_rename')['ok']) {
                return ['err', 'Update the Windows agent on this PC before renaming it.', null];
            }
            $error = cr_name_error($newName, $current['hostname']);
            if ($error !== null) return ['err', $error, null];
            $busy = $pdo->prepare("SELECT id FROM jobs WHERE agent_id=? AND job_type='computer_rename'
                AND status IN ('queued','running') LIMIT 1 FOR UPDATE");
            $busy->execute([$agent]);
            if ($busy->fetchColumn() !== false) return ['err', 'A rename is already waiting or running on this PC.', null];
            if ($domain) {
                if ($account === null || $account === '' || !mb_check_encoding($account, 'UTF-8') || mb_strlen($account) > 256
                    || $password === null || $password === '' || strlen($password) > 256 || !mb_check_encoding($password, 'UTF-8')) {
                    return ['err', 'Enter the domain account (up to 256 characters) and password (up to 256 bytes).', null];
                }
                if (!agent_is_online($current)) {
                    return ['err', 'This computer is offline. A domain rename needs it online so the password is not kept waiting.', null];
                }
            }

            $payload = json_encode(['new_name'=>$newName, 'domain'=>$domain], JSON_THROW_ON_ERROR);
            $id = mp_job_insert($pdo, $agent, $actor, 'computer_rename', $payload);
            if ($domain) {
                $blob = cr_seal($id, $account, $password);
                $insert = tenant_query($pdo, 'INSERT INTO computer_rename_secrets (job_id, tenant_id, secret_enc, created_at)
                    VALUES (?, ?, ?, ?)', [$id, $tenant, $blob, gmdate('Y-m-d H:i:s', $now)]);
                if ($insert->rowCount() !== 1) throw new RuntimeException('Rename storage unavailable.');
            }
            audit($actor, $agent, 'computer_rename',
                "job#$id from={$current['hostname']} to=$newName domain=" . ($domain ? 'yes' : 'no'));
            return ['ok', 'Rename queued. Milepost will not restart this computer.', $id];
        });
    } catch (Throwable) {
        return ['err', 'Could not queue the rename. Try again.', null];
    }
}

// Called only for a job already selected under the authenticated tenant and agent locks.
function cr_discard_secret(PDO $pdo, int $jobId): int
{
    return tenant_query($pdo, 'DELETE FROM computer_rename_secrets WHERE tenant_id=? AND job_id=?',
        [tenant_require(), $jobId])->rowCount();
}

// The poll owns the transaction. It must commit the pickup and deletion before sending a response.
function cr_claim_secret(PDO $pdo, array $job, int $now): array
{
    $failed = ['ok'=>false, 'credential'=>null, 'reason'=>CR_REFUSED];
    if (!$pdo->inTransaction() || ($job['job_type'] ?? '') !== 'computer_rename') return $failed;
    $id = (int)$job['id'];
    $tenant = tenant_require();
    $payload = json_decode((string)$job['payload'], true, 4);
    $row = tenant_query($pdo, "SELECT s.secret_enc, UNIX_TIMESTAMP(s.created_at) AS created
        FROM computer_rename_secrets s JOIN jobs j ON j.id=s.job_id JOIN agents a ON a.id=j.agent_id
        WHERE s.job_id=? AND s.tenant_id=? AND a.tenant_id=? AND j.job_type='computer_rename' FOR UPDATE",
        [$id, $tenant, $tenant])->fetch(PDO::FETCH_ASSOC);
    if ($row && cr_discard_secret($pdo, $id) !== 1) return $failed;
    if (!is_array($payload) || count($payload) !== 2 || !is_bool($payload['domain'] ?? null) || !is_string($payload['new_name'] ?? null)
        || cr_name_error($payload['new_name'], '') !== null) return $failed;
    if (!$payload['domain']) return $row ? $failed : ['ok'=>true, 'credential'=>null, 'reason'=>null];
    if (!$row) return $failed;
    if ((int)$row['created'] < $now - CR_SECRET_TTL_SECS) {
        return ['ok'=>false, 'credential'=>null, 'reason'=>CR_EXPIRED];
    }
    try {
        $credential = cr_open($row['secret_enc'], $id);
    } catch (Throwable) {
        return $failed;
    }
    return $credential === null ? $failed : ['ok'=>true, 'credential'=>$credential, 'reason'=>null];
}

// Only the poll may close a running pickup. The sweep can close a queued job only.
function cr_refuse_job(PDO $pdo, int $jobId, bool $expired, bool $pickedUp): void
{
    require_once __DIR__ . '/script_runs.php';
    $stmt = $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs j JOIN agents a ON a.id=j.agent_id
        SET j.status=?, j.output=?, j.finished_at=UTC_TIMESTAMP()
        WHERE j.id=? AND a.tenant_id=? AND j.job_type='computer_rename' AND j.status=?/*script_run_legacy*/", 'j'));
    $stmt->execute([$expired ? 'expired' : 'error', $expired ? CR_EXPIRED : CR_REFUSED, $jobId, tenant_require(),
        $pickedUp ? 'running' : 'queued']);
    if ($stmt->rowCount() !== 1) throw new RuntimeException('Rename refusal unavailable.');
}

// Expire queued jobs in the same transaction as erasure, including for inactive tenants in the cron.
function cr_sweep(PDO $pdo, int $now): int
{
    $tenant = tenant_require();
    $cutoff = gmdate('Y-m-d H:i:s', $now - CR_SECRET_TTL_SECS);
    $owns = !$pdo->inTransaction();
    if ($owns) {
        $stale = tenant_query($pdo, 'SELECT job_id FROM computer_rename_secrets WHERE tenant_id=? AND created_at<? LIMIT 1',
            [$tenant, $cutoff]);
        if ($stale->fetchColumn() === false) return 0;
        $pdo->beginTransaction();
    }
    try {
        if ($owns) {
            $lock = $pdo->prepare('SELECT id FROM tenants WHERE id=? FOR UPDATE');
            $lock->execute([$tenant]);
            if (!$lock->fetchColumn()) throw new RuntimeException('Rename cleanup unavailable.');
        }
        $queued = tenant_query($pdo, "SELECT j.id FROM computer_rename_secrets s
            JOIN jobs j ON j.id=s.job_id JOIN agents a ON a.id=j.agent_id
            WHERE s.tenant_id=? AND a.tenant_id=? AND s.created_at<? AND j.job_type='computer_rename'
              AND j.status='queued' FOR UPDATE", [$tenant, $tenant, $cutoff]);
        foreach ($queued->fetchAll(PDO::FETCH_COLUMN) as $id) cr_refuse_job($pdo, (int)$id, expired: true, pickedUp: false);
        $count = tenant_query($pdo, 'DELETE FROM computer_rename_secrets WHERE tenant_id=? AND created_at<?',
            [$tenant, $cutoff])->rowCount();
        if ($owns) $pdo->commit();
        return $count;
    } catch (Throwable $e) {
        if ($owns && $pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

// Rebuild the receipt from the locked job and typed result. Never persist free text from the agent.
function cr_result_text(PDO $pdo, int $agentId, int $jobId, string $status, ?int $exit): string
{
    if ($status === 'done') {
        $stmt = $pdo->prepare("SELECT j.payload FROM jobs j JOIN agents a ON a.id=j.agent_id
            WHERE j.id=? AND j.agent_id=? AND a.tenant_id=? AND j.job_type='computer_rename'");
        $stmt->execute([$jobId, $agentId, tenant_require()]);
        $name = json_decode((string)$stmt->fetchColumn(), true, 4)['new_name'] ?? null;
        if (!is_string($name) || cr_name_error($name, '') !== null) throw new RuntimeException('Rename result unavailable.');
        return "Renamed to $name. It takes effect at the next restart.";
    }
    return match ($exit) {
        5 => 'Access was denied. The account may not be allowed to rename computers in this domain.',
        1326 => 'The domain account or password was not accepted.',
        52, 2224 => "That computer name is already in use. Windows code $exit.",
        1355 => "The domain controller could not be reached. Windows code $exit.",
        null, 0 => 'The computer could not be renamed.',
        default => "The computer could not be renamed. Windows code $exit.",
    };
}

function cr_pending_note(array $agentRow, ?array $lastRenameJob): ?string
{
    if (($lastRenameJob['status'] ?? '') !== 'done') return null;
    $new = json_decode((string)($lastRenameJob['payload'] ?? ''), true, 4)['new_name'] ?? null;
    if (!is_string($new) || cr_name_error($new, (string)$agentRow['hostname']) !== null) return null;
    return "Renamed to $new. Restart this computer to finish.";
}
