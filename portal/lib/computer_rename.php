<?php
declare(strict_types=1);

const CR_SECRET_TTL_SECS = 900;
const CR_ONLINE_SECS = 120;

// Return a validation message for an invalid or unchanged computer name.
function cr_name_error(string $name, string $current): ?string
{
    throw new RuntimeException('not implemented: cr_name_error');
}

// Derive the encryption key dedicated to computer renames.
function cr_key(): string
{
    throw new RuntimeException('not implemented: cr_key');
}

// Seal a one-time credential for this job only.
function cr_seal(int $jobId, string $account, #[SensitiveParameter] string $password): string
{
    throw new RuntimeException('not implemented: cr_seal');
}

// Authenticate and open the credential only for its original job.
function cr_open(string $blob, int $jobId): ?array
{
    throw new RuntimeException('not implemented: cr_open');
}

// Authorize and queue a poll-only rename and its optional encrypted credential atomically.
function cr_request(PDO $pdo, array $agentRow, array $user, string $newName, bool $domain,
    ?string $account, #[SensitiveParameter] ?string $password, int $now): array
{
    throw new RuntimeException('not implemented: cr_request');
}

// Consume the locked credential at most once during an authorized poll.
function cr_claim_secret(PDO $pdo, array $job, int $now): array
{
    throw new RuntimeException('not implemented: cr_claim_secret');
}

// Erase stale credentials and expire their still-queued rename jobs.
function cr_sweep(PDO $pdo, int $now): int
{
    throw new RuntimeException('not implemented: cr_sweep');
}

// Show a restart reminder until inventory reports the completed rename.
function cr_pending_note(array $agentRow, ?array $lastRenameJob): ?string
{
    throw new RuntimeException('not implemented: cr_pending_note');
}
