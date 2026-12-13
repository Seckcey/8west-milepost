<?php
/**
 * Milepost — Phase 3 patch management (MVP: scan-and-report visibility).
 *
 * Agents run a Windows Update scan and POST the result to /api/patch_report.php; the latest snapshot
 * per agent lives in `agent_patch_status` and is surfaced on the device page + a fleet column.
 * Gated by config.php `patch.enabled` (default off). No installs in this MVP.
 */
declare(strict_types=1);
require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/tenancy.php';   // Phase 7 / T-SR: fleet-wide patch reads must be tenant-scoped
require_once __DIR__ . '/policy.php';   // effective_policy_for_agent() for patch_settings (2b)
require_once __DIR__ . '/winget.php';   // winget_status() for the rollout's winget track (one-way dep)
require_once __DIR__ . '/capabilities.php';
require_once __DIR__ . '/patch_schedule.php';
require_once __DIR__ . '/patch_health_gate.php';
require_once __DIR__ . '/patch_hold.php';
require_once __DIR__ . '/patch_stop.php';
require_once __DIR__ . '/patch_outcome.php';
require_once __DIR__ . '/patch_restart_gate.php';

function patch_enabled(): bool
{
    $p = cfg('patch', []);
    return is_array($p) && !empty($p['enabled']);
}

function patch_scan_interval_hours(): int
{
    $p = cfg('patch', []);
    return max(1, (int)($p['scan_interval_hours'] ?? 8));
}

/** The same definition drives both the stored count and the age threshold. */
function patch_critical_update(array $item): bool
{
    return strtolower((string)($item['severity'] ?? '')) === 'critical'
        || str_contains(strtolower((string)($item['classification'] ?? '')), 'security');
}

/** A stored "since" stamp is exact UTC 'Y-m-d H:i:s' and not in the future. Anything else is no stamp. */
function patch_seen_time(mixed $value, int $now): ?int
{
    if (!is_string($value) || strlen($value) !== 19) return null;
    $at = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $value, new DateTimeZone('UTC'));
    return $at && $at->format('Y-m-d H:i:s') === $value && $at->getTimestamp() <= $now ? $at->getTimestamp() : null;
}

/** When a condition that also held on the previous scan began. A condition that is new, or whose
 *  stored start is unusable, begins now. Only the server's own stamp is read; the device has none. */
function patch_pending_since(bool $heldBefore, mixed $storedSince, int $now): string
{
    return $heldBefore && patch_seen_time($storedSince, $now) !== null ? $storedSince : gmdate('Y-m-d H:i:s', $now);
}

/**
 * Build the stored row from this scan and the previous server row.
 *
 * S11 ages two conditions per computer: "a critical or security update is pending" and "a restart
 * is pending". Each clock starts on the first scan that shows the condition, runs while every
 * later scan still shows it, and clears on a scan that does not. The clock belongs to the computer,
 * not to the update, on purpose: Windows replaces each month's cumulative update with a new KB, so
 * a per-update clock would restart every month on exactly the computers that never patch. A
 * computer that does install its updates has a scan with none pending, and that scan resets it.
 *
 * $trackAge is false only on a database that does not have the two "since" columns yet.
 */
function patch_scan_snapshot(array $scan, array $previous, int $now, bool $trackAge = true): array
{
    $pending = (isset($scan['pending']) && is_array($scan['pending'])) ? $scan['pending'] : [];
    $clean = []; $critical = 0; $n = 0;
    foreach ($pending as $u) {
        if ($n >= 500) break;                     // cap the stored list
        if (!is_array($u)) continue;
        $item = [
            'kb'             => mb_substr((string)($u['kb'] ?? ''), 0, 40),
            'title'          => mb_substr((string)($u['title'] ?? ''), 0, 300),
            'classification' => mb_substr((string)($u['classification'] ?? ''), 0, 64),
            'severity'       => mb_substr((string)($u['severity'] ?? ''), 0, 24),
            'reboot'         => !empty($u['reboot_required']),
        ];
        if (patch_critical_update($item)) $critical++;
        $clean[] = $item; $n++;
    }
    $count  = count($clean);
    $reboot = !empty($scan['reboot_pending']) ? 1 : 0;

    // compliance: honor an agent-supplied value; otherwise 100% only when nothing is pending,
    // else leave NULL (we don't know the installed total without a second, slower scan).
    $compliance = null;
    if (isset($scan['compliance_pct']) && is_numeric($scan['compliance_pct'])) {
        $compliance = max(0.0, min(100.0, (float)$scan['compliance_pct']));
    } elseif ($count === 0) {
        $compliance = 100.0;
    }

    $row = ['last_scan_at' => gmdate('Y-m-d H:i:s', $now), 'compliance_pct' => $compliance, 'pending_count' => $count,
        'critical_count' => $critical, 'reboot_pending' => $reboot,
        'pending_json' => json_encode($clean, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)];
    if ($trackAge) {
        $row['critical_pending_since'] = $critical > 0
            ? patch_pending_since((int)($previous['critical_count'] ?? 0) > 0, $previous['critical_pending_since'] ?? null, $now) : null;
        $row['reboot_pending_since'] = $reboot
            ? patch_pending_since(!empty($previous['reboot_pending']), $previous['reboot_pending_since'] ?? null, $now) : null;
    }
    return $row;
}

/** Whole elapsed UTC days for the two S11 alert metrics. A condition that does not hold, or has no
 *  usable start, is zero: the first scan after the migration starts every clock at zero. */
function patch_age_metrics(array $status, int $now): array
{
    $days = static function (bool $holds, mixed $since) use ($now): int {
        $at = $holds ? patch_seen_time($since, $now) : null;
        return $at === null ? 0 : intdiv($now - $at, 86400);
    };
    return [
        'win_updates_critical_pending_days' => $days((int)($status['critical_count'] ?? 0) > 0, $status['critical_pending_since'] ?? null),
        'win_reboot_pending_days' => $days(!empty($status['reboot_pending']), $status['reboot_pending_since'] ?? null),
    ];
}

/** Count each recent failed target once, even if several of its KBs are still offered. */
function patch_failed_install_count(iterable $targets, ?string $pendingJson): int
{
    $pending = json_decode($pendingJson ?? '[]', true, flags: JSON_THROW_ON_ERROR);
    if (!is_array($pending)) return 0;
    $kbs = array_fill_keys(patch_kb_sanitize(array_filter(array_column($pending, 'kb'), 'is_string'), PHP_INT_MAX), true);
    if (!$kbs) return 0;
    $count = 0;
    foreach ($targets as $target) {
        foreach (patch_kb_sanitize($target['kb_list'], PHP_INT_MAX) as $kb) {
            if (isset($kbs[$kb])) { ++$count; break; }
        }
    }
    return $count;
}

/** An unreadable metric must not clear an alert or prevent the scan's two age samples. */
function patch_failed_install_metric(PDO $pdo, int $agentId, ?string $pendingJson, int $now): ?int
{
    try {
        $targets = tenant_query($pdo, "SELECT t.kb_list FROM patch_rollout_targets t
            JOIN patch_rollouts r ON r.id=t.rollout_id JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
            WHERE r.tenant_id=? AND t.agent_id=? AND t.state='failed' AND t.updated_at BETWEEN ? AND ?",
            [tenant_require(), $agentId, gmdate('Y-m-d H:i:s', $now-30*86400), gmdate('Y-m-d H:i:s', $now)]);
        return patch_failed_install_count($targets, $pendingJson);
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (Throwable $e) { error_log('Update install failure metric unavailable for computer '.$agentId.'.'); return null; }
}

/** Called after the rollout tick commits. Read the current scan under the scan writer's tenant lock. */
function patch_alert_after_install_failure(PDO $pdo, int $agentId): void
{
    try {
        if (!alerts_enabled()) return;
        mp_active_tenant_write($pdo, tenant_require(), static function () use ($pdo, $agentId): void {
            $status = patch_status($agentId);
            if ($status === null) return;
            $now = time();
            $count = patch_failed_install_metric($pdo, $agentId, $status['pending_json'], $now);
            if ($count !== null) alerts_evaluate($pdo, $agentId, [['win_patch_install_failed', '', $count]], gmdate('Y-m-d H:i:s', $now));
        });
    } catch (Throwable $e) {
        error_log('Update plan could not evaluate install failures for computer '.$agentId.'.');
    }
}

/**
 * Validate + upsert one agent's Windows Update scan report.
 * $scan (decoded agent JSON): { pending:[{kb,title,classification,severity,reboot_required}],
 *                               reboot_pending:bool, compliance_pct?:number }.
 * The previous row is read under a lock so two reports cannot both restart a clock.
 */
function patch_upsert_status(int $agentId, array $scan): void
{
    $tenant = tenant_require();
    mp_active_tenant_write(db(), $tenant, static function (PDO $pdo) use ($agentId,$scan,$tenant): void {
        // Lock the parent even on the first scan, when there is no patch row yet.
        $q = $pdo->prepare('SELECT a.id, s.* FROM agents a LEFT JOIN agent_patch_status s ON s.agent_id=a.id
            WHERE a.id=? AND a.tenant_id=? FOR UPDATE');
        $q->execute([$agentId,$tenant]);
        $previous = $q->fetch(PDO::FETCH_ASSOC);
        if (!$previous) throw new TenantLifecycleInvalid('Update report device ownership changed');
        $row = patch_scan_snapshot($scan, $previous, time(),
            array_key_exists('critical_pending_since', $previous) && array_key_exists('reboot_pending_since', $previous));
        // Column names come exclusively from patch_scan_snapshot's fixed server schema.
        $columns = array_keys($row);
        $assign = array_map(static fn(string $name): string => "$name=VALUES($name)", $columns);
        $values = array_fill(0, count($columns)+1, '?');
        $pdo->prepare('INSERT INTO agent_patch_status (agent_id,'.implode(',', $columns).') VALUES ('.implode(',', $values)
            .') ON DUPLICATE KEY UPDATE '.implode(',', $assign))->execute([$agentId,...array_values($row)]);
    });
}

/** Latest patch status for one agent, or null. Tolerant of a pre-migration DB. */
function patch_status(int $agentId): ?array
{
    try {
        $st = db()->prepare(
            'SELECT s.* FROM agent_patch_status s JOIN agents a ON a.id=s.agent_id WHERE a.tenant_id=? AND s.agent_id=?'
        );
        $st->execute([tenant_require(), $agentId]);
        return $st->fetch() ?: null;
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "never scanned"
    catch (Throwable $e) { return null; }
}

/**
 * Fleet map agent_id => status row (no pending_json). When a client is supplied,
 * both the patch query and archive filter remain constrained to that client.
 * Tolerant of a pre-migration DB.
 */
function patch_fleet(?int $clientId = null): array
{
    try {
        $map = [];
        if ($clientId === null) {
            // T-SR: a fleet-wide patch map must be this tenant's fleet only.
            // agents is an inheriting table (R3), not in the closed world, so the predicate is explicit
            // on a raw prepare rather than through tenant_prepare().
            $rows = db()->prepare(
                'SELECT aps.agent_id, aps.last_scan_at, aps.compliance_pct, aps.pending_count,
                        aps.critical_count, aps.reboot_pending
                   FROM agent_patch_status aps
                   JOIN agents a ON a.id = aps.agent_id AND a.tenant_id = ?'
            );
            $rows->execute([tenant_require()]);
        } else {
            // T-SR: even when a clientId is supplied, scope to this tenant's client/agents.
            // agents is an inheriting table (R3), not in the closed world, so the predicate is explicit.
            $rows = db()->prepare(
                'SELECT aps.agent_id, aps.last_scan_at, aps.compliance_pct, aps.pending_count,
                        aps.critical_count, aps.reboot_pending
                   FROM agent_patch_status aps
                   JOIN agents a ON a.id = aps.agent_id
                  WHERE a.client_id = ? AND a.tenant_id = ? AND a.is_archived = 0'
            );
            $rows->execute([$clientId, tenant_require()]);
        }
        foreach ($rows as $r) {
            $map[(int)$r['agent_id']] = $r;
        }
        return $map;
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no fleet data"
    catch (Throwable $e) { return []; }
}

/**
 * Patch-compliance rollup grouped by client → site, from agent_patch_status (WU) + agent_app_updates
 * (winget). One aggregate query grouped by (client, site), folded into client rows with nested sites.
 * Read-only; tolerant of a pre-migration DB. A device is "compliant" when it has reported and has 0
 * pending WU updates.
 */
function patch_compliance_report(): array
{
    return patch_compliance_report_or_null() ?? [];
}

/**
 * The same rollup, for a caller that must tell "the read failed" from "there is nothing to report":
 * null when the query could not run (the case patch_compliance_report() folds into an empty list),
 * otherwise the rows. Each client and site row also carries `critical_devices`, the number of
 * computers with at least one critical update pending, counted in the same query.
 */
function patch_compliance_report_or_null(): ?array
{
    try {
        $rows = tenant_query(db(),
            "SELECT a.client_id,
                    COALESCE(c.name, '(unassigned)') AS client_name,
                    CASE WHEN a.site = '' THEN '(no site)' ELSE a.site END AS site,
                    COUNT(*)                                         AS devices,
                    SUM(aps.agent_id IS NOT NULL)                    AS reporting,
                    AVG(aps.compliance_pct)                          AS avg_compliance,
                    SUM(COALESCE(aps.pending_count, 0))              AS pending,
                    SUM(COALESCE(aps.critical_count, 0))             AS critical,
                    SUM(CASE WHEN COALESCE(aps.critical_count, 0) > 0 THEN 1 ELSE 0 END) AS critical_devices,
                    SUM(COALESCE(aps.reboot_pending, 0))             AS reboots,
                    SUM(COALESCE(aau.update_count, 0))               AS app_updates,
                    SUM(CASE WHEN aps.agent_id IS NOT NULL AND COALESCE(aps.pending_count, 0) = 0 THEN 1 ELSE 0 END) AS compliant
               FROM agents a
               LEFT JOIN clients c            ON c.id = a.client_id AND c.tenant_id = ?
               LEFT JOIN agent_patch_status aps ON aps.agent_id = a.id
               LEFT JOIN agent_app_updates aau  ON aau.agent_id = a.id
              WHERE a.tenant_id = ? AND a.is_archived = 0
              GROUP BY a.client_id, client_name, site
              ORDER BY client_name, site",
            [tenant_require(), tenant_require()]
        )->fetchAll();
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never blank the compliance report
    catch (Throwable $e) { return null; }

    $clients = [];
    foreach ($rows as $r) {
        $cid = (int)$r['client_id'];
        if (!isset($clients[$cid])) {
            $clients[$cid] = ['client_id' => $cid, 'name' => (string)$r['client_name'],
                              'devices' => 0, 'reporting' => 0, 'pending' => 0, 'critical' => 0, 'critical_devices' => 0,
                              'reboots' => 0, 'app_updates' => 0, 'compliant' => 0, '_wsum' => 0.0, '_wn' => 0, 'sites' => []];
        }
        $c =& $clients[$cid];
        foreach (['devices','reporting','pending','critical','critical_devices','reboots','app_updates','compliant'] as $k) $c[$k] += (int)$r[$k];
        if ($r['avg_compliance'] !== null) { $c['_wsum'] += (float)$r['avg_compliance'] * (int)$r['reporting']; $c['_wn'] += (int)$r['reporting']; }
        $c['sites'][] = [
            'site' => (string)$r['site'], 'devices' => (int)$r['devices'], 'reporting' => (int)$r['reporting'],
            'avg_compliance' => $r['avg_compliance'] !== null ? round((float)$r['avg_compliance'], 1) : null,
            'pending' => (int)$r['pending'], 'critical' => (int)$r['critical'], 'critical_devices' => (int)$r['critical_devices'],
            'reboots' => (int)$r['reboots'],
            'app_updates' => (int)$r['app_updates'], 'compliant' => (int)$r['compliant'],
        ];
        unset($c);
    }
    foreach ($clients as &$c) {
        $c['avg_compliance'] = $c['_wn'] > 0 ? round($c['_wsum'] / $c['_wn'], 1) : null;
        unset($c['_wsum'], $c['_wn']);
    }
    return array_values($clients);
}

/* ── Patch policy (patch_settings) — Phase 3 increment 2b ───────────────────────────────────────
   Rides the policy engine under a `patch_settings` doc key (inherited Client→Site→Group→Device,
   like `thresholds`). SERVER-ONLY: policy.php excludes it from the agent-facing policy etag
   (policy_agent_etag()), and no channel serves the full effective doc to a machine (the
   agent_policy.php endpoint was retired 2026-08-09), so patch-policy edits never churn agents. */

/** Built-in floor — applied where a policy doc omits a key, so rings work with zero configuration. */
function patch_default_settings(): array
{
    return [
        'ring'         => 'broad',                                 // canary|early|broad|server|exclude
        'auto_approve' => ['SecurityUpdates', 'CriticalUpdates'],  // WU classifications that auto-install
        'reboot'       => ['policy' => 'if_required', 'grace_min' => 60, 'prompt_user' => true],
        // Third-party app (winget) auto-upgrade in a rollout — opt-in, default OFF. include: 'all' or
        // a list of package Ids; exclude: package Ids to never auto-upgrade.
        'winget'       => ['auto_upgrade' => false, 'include' => 'all', 'exclude' => []],
    ];
}

function patch_is_server_os(array $agentRow): bool
{
    // An unlisted edition still receives workstation updates. The bare family is an agent fallback.
    $os = (string)($agentRow['os_name'] ?? '');
    return mp_agent_platform($agentRow) === 'windows'
        && (strcasecmp(trim($os), 'Windows') === 0 || mp_os_name_is_server($os));
}

function patch_ring_for(string $policyRing, bool $explicit, bool $isServer): string
{
    if ($isServer && !($explicit && $policyRing === 'exclude')) return 'server';
    return $policyRing;
}

function patch_client_block(PDO $pdo, int $clientId, int $nowTs, ?array $stop = null): ?array
{
    $stop ??= patch_tenant_stop($pdo);
    if ($stop['stopped_at'] !== null) return patch_hold_make('updates_stopped_all');
    require_once __DIR__.'/client_autonomy.php';
    $policy = westy_client_policy_row($pdo, $clientId ?: null);
    $row = $policy['row'];
    $reason = $row === null ? null : client_updates_blocked($row, $nowTs);
    if ($reason === null) return null;
    return ['reason'=>$reason, 'until'=>$reason === 'updates_paused' ? ($row['updates_paused_until'] ?? null) : null];
}

function patch_client_block_reason(PDO $pdo, int $clientId, int $nowTs): ?string
{
    return patch_client_block($pdo, $clientId, $nowTs)['reason'] ?? null;
}

/**
 * Effective patch_settings for one agent (inherited policy over the floor). Per-request cached;
 * the key is (effective tenant, agent) — Slice B: a wrong-bind bug under the per-tenant cron loop
 * must produce a wrong-tenant MISS, never a poisoned cross-tenant HIT.
 */
function patch_settings_for_agent(int $agentId): array
{
    static $cache = [];
    $ck = tenant_effective() . ':' . $agentId;
    if (array_key_exists($ck, $cache)) return $cache[$ck];
    $s = patch_default_settings();
    $explicit = false;
    $agent = db()->prepare('SELECT id, client_id, site_id, group_id, os_name FROM agents WHERE tenant_id=? AND id=?');
    $agent->execute([tenant_require(), $agentId]);
    $row = $agent->fetch(PDO::FETCH_ASSOC) ?: [];
    $s['policy_readable'] = false;
    try {
        // The general policy reader substitutes defaults on failure. Only a successful empty read grants them here.
        $assignments = policy_load_assignments();
        $eff = $row && $assignments !== null ? policy_resolve(policy_scope_chain($row), $assignments) : [];
        $ps  = (isset($eff['patch_settings']) && is_array($eff['patch_settings'])) ? $eff['patch_settings'] : [];
        $explicit = isset($ps['ring']) && is_string($ps['ring']);
        if ($explicit) $s['ring'] = $ps['ring'];
        if (isset($ps['auto_approve']) && is_array($ps['auto_approve'])) $s['auto_approve'] = array_values($ps['auto_approve']);
        if (isset($ps['reboot']) && is_array($ps['reboot']))         $s['reboot']       = array_replace($s['reboot'], $ps['reboot']);
        if (isset($ps['winget']) && is_array($ps['winget']))         $s['winget']       = array_replace($s['winget'], $ps['winget']);
        $s['policy_readable'] = $row && $assignments !== null;
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "default rings"
    catch (Throwable $e) { /* pre-migration / no policy tables */ }
    $s['ring'] = patch_ring_for($s['ring'], $explicit, patch_is_server_os($row));
    $s['restart_requires_person'] = patch_restart_needs_person_now(db(), $agentId, $row);
    $s['reboot']['prompt_user'] = true;
    if (!$s['policy_readable'] || $s['restart_requires_person']) $s['reboot']['policy'] = 'never';
    return $cache[$ck] = $s;
}

/** Lock every applicable assignment, including ones whose policy is missing from this tenant. */
function patch_overdue_restart_assignments(PDO $pdo, array $scopes): ?array
{
    $tid = tenant_require();
    // MySQL's null-safe equality also matches the global scope, whose id is NULL.
    $matches = implode(' OR ', array_fill(0, count($scopes), '(pa.scope_type = ? AND pa.scope_id <=> ?)'));
    $rows = tenant_query($pdo, "SELECT pa.scope_type, pa.scope_id, pa.priority, p.doc_json
        FROM policy_assignments pa LEFT JOIN policies p ON p.id = pa.policy_id AND p.tenant_id = ?
        WHERE pa.tenant_id = ? AND pa.is_enabled = 1 AND ($matches)
        ORDER BY pa.id FOR UPDATE", array_merge([$tid, $tid], ...$scopes))->fetchAll(PDO::FETCH_ASSOC);

    $byScope = [];
    foreach ($rows as $row) {
        $doc = json_decode((string)$row['doc_json']);
        if (!($doc instanceof stdClass)) return null;
        if (!property_exists($doc, 'patch_settings')) continue;
        $patch = $doc->patch_settings;
        if (!($patch instanceof stdClass)) return null;
        if (!property_exists($patch, 'reboot')) continue;
        $reboot = $patch->reboot;
        if (!($reboot instanceof stdClass)) return null;
        if (!property_exists($reboot, 'policy')) continue;
        if (!in_array($reboot->policy, ['never', 'if_required', 'force'], true)) return null;
        $key = policy_scope_key($row['scope_type'], $row['scope_id'] === null ? null : (int)$row['scope_id']);
        $byScope[$key][] = ['priority' => (int)($row['priority'] ?? 100), 'doc' => ['policy' => $reboot->policy]];
    }
    return $byScope;
}

/** Both the client's policy and the computer's effective policy must permit the restart. */
function patch_allows_overdue_restart(PDO $pdo, int $agentId): bool
{
    if (!$pdo->inTransaction()) return false;
    try {
        $query = $pdo->prepare('SELECT id,client_id,site_id,group_id,os_name FROM agents
            WHERE id=? AND tenant_id=? AND is_archived=0 FOR UPDATE');
        $query->execute([$agentId, tenant_require()]);
        $agent = $query->fetch(PDO::FETCH_ASSOC);
        if (!$agent || patch_restart_needs_person_now($pdo, $agentId, $agent)) return false;
        if (!patch_stop_overdue_restart_allowed($pdo, $agentId, (int)$agent['client_id'])) return false;
        $scopes = policy_scope_chain($agent);
        if (!in_array('client', array_column($scopes, 0), true)) return false;
        $assignments = patch_overdue_restart_assignments($pdo, $scopes);
    } catch (PDOException $e) {
        require_once __DIR__.'/westy_stop.php';
        if (westy_stop_retryable_database_error($e)) throw $e;
        return false;
    }
    if ($assignments === null) return false;
    $clientScopes = array_filter($scopes, static fn(array $scope): bool => in_array($scope[0], ['global', 'client'], true));
    $defaults = ['policy' => patch_default_settings()['reboot']['policy']];
    foreach ([$clientScopes, $scopes] as $chain) {
        $effective = policy_resolve($chain, $assignments, $defaults);
        if (!in_array($effective['policy'], ['if_required', 'force'], true)) return false;
    }
    return true;
}

/**
 * KBs from an agent's latest scan whose classification/severity matches its auto_approve list.
 * The rollout cron uses this to decide what to auto-install (Security/Critical by default).
 */
function patch_auto_approve_kbs(int $agentId, bool $standard = false, ?bool &$known = null): array
{
    $known = false;
    $st = patch_status($agentId);
    if (!$st) return [];
    $raw = (string)($st['pending_json'] ?? '');
    $pending = json_decode($raw, true);
    if (!is_array($pending)) return [];
    $known = !empty($st['last_scan_at']) && str_starts_with(ltrim($raw), '[');
    return patch_approved_scan_kbs($pending, patch_settings_for_agent($agentId)['auto_approve'], $standard);
}

function patch_approved_scan_kbs(array $pending, array $configuredClasses, bool $standard): array
{
    // normalize the configured classifications for space-insensitive substring matching
    $classes = [];
    foreach ($configuredClasses as $c) {
        $c = strtolower(str_replace(' ', '', (string)$c));
        if ($c !== '') $classes[] = $c;
    }
    if ($standard) $classes = array_intersect($classes, ['securityupdates', 'criticalupdates']);
    $kbs = [];
    foreach ($pending as $u) {
        if (!is_array($u)) continue;
        $kb = strtoupper(trim((string)($u['kb'] ?? '')));
        if (!preg_match('/^KB[0-9]{4,10}$/', $kb)) continue;
        $cls = strtolower(str_replace(' ', '', (string)($u['classification'] ?? '')));
        if ($standard) {
            // Windows reports comma-separated product and classification names. Only a whole approved class qualifies.
            $match = (bool)array_intersect(explode(',', $cls), $classes);
        } else {
            $match = (strtolower((string)($u['severity'] ?? '')) === 'critical');
            foreach ($classes as $c) { if (strpos($cls, $c) !== false) { $match = true; break; } }
        }
        if ($match && !in_array($kb, $kbs, true)) $kbs[] = $kb;
    }
    return $kbs;
}

/**
 * winget package Ids from an agent's latest scan that a rollout should auto-upgrade, per its patch
 * policy (patch_settings.winget). Returns [] when auto_upgrade is off. include='all' upgrades every
 * scanned app except `exclude`; a list restricts to those Ids (minus `exclude`).
 */
function winget_auto_upgrade_ids(int $agentId, ?bool &$known = null): array
{
    $known = true; // A disabled track has nothing to install.
    if (!winget_enabled()) return [];
    $w = patch_settings_for_agent($agentId)['winget'] ?? [];
    if (empty($w['auto_upgrade'])) return [];
    $known = false;
    $st = winget_status($agentId);
    if (!$st) return [];
    $raw = (string)($st['apps_json'] ?? '');
    $apps = json_decode($raw, true);
    if (!is_array($apps)) return [];
    $known = !empty($st['last_scan_at']) && str_starts_with(ltrim($raw), '[');
    $include = $w['include'] ?? 'all';
    $exclude = is_array($w['exclude'] ?? null) ? array_map('strval', $w['exclude']) : [];
    $ids = [];
    foreach ($apps as $a) {
        if (!is_array($a)) continue;
        $id = trim((string)($a['id'] ?? ''));
        if ($id === '' || !preg_match('/^[A-Za-z0-9][A-Za-z0-9.\-+_]{0,127}$/', $id)) continue;
        if (in_array($id, $exclude, true)) continue;
        if (is_array($include) && !in_array($id, $include, true)) continue;   // list restricts; 'all' does not
        if (!in_array($id, $ids, true)) $ids[] = $id;
    }
    return $ids;
}

/** Tenant-bounded capability check used before any automated patch action is minted. */
function patch_agent_supports_action(PDO $pdo, int $agentId, string $capability): bool
{
    $st = $pdo->prepare('SELECT capabilities_json FROM agents WHERE id=? AND tenant_id=? AND is_archived=0');
    $st->execute([$agentId, tenant_require()]);
    $row = $st->fetch();
    return is_array($row) && mp_agent_has_capability($row, $capability);
}

/* ── Rollout reads (used by the UI + cron) ─────────────────────────────────────────────────────── */

function patch_rollouts_list(): array
{
    try { return tenant_query(db(), 'SELECT * FROM patch_rollouts WHERE tenant_id = ? ORDER BY created_at DESC', [tenant_require()])->fetchAll(); }
    catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no rollouts"
    catch (Throwable $e) { return []; }
}

/** Existing append-only audit storage; all evidence reads are bound to the acting tenant. */
function patch_rollout_health_history(PDO $pdo, int $rolloutId): array
{
    // audit_log is tenant-stamped but intentionally outside tenant_scoped_tables(); use
    // the ordinary audit-reader pattern with an explicit mandatory tenant predicate.
    $tenantId = tenant_require();
    $st = $pdo->prepare(
        "SELECT detail FROM audit_log WHERE tenant_id=? AND action='patch_rollout_health_gate' AND detail LIKE ? ORDER BY id DESC LIMIT 20"
    );
    $st->execute([$tenantId, "rollout#$rolloutId %"]);
    return $st->fetchAll();
}

/** Best-effort observation inside the already locked rollout tick; never a promotion decision. */
function patch_rollout_health_observe(PDO $pdo, array $rollout, string $ring, array $verdict, string $observedAt): void
{
    try {
        $rows = patch_rollout_health_history($pdo, (int)$rollout['id']);
        $previous = isset($rows[0]) ? mp_ring_gate_observation_decode((int)$rollout['id'], (string)$rows[0]['detail']) : null;
        $event = mp_ring_gate_observation_next($previous, $rollout, $ring, $verdict, $observedAt);
        if ($event === null) return;
        $detail = 'rollout#' . (int)$rollout['id'] . ' ' . json_encode($event, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (mb_strlen($detail) > 512) throw new RuntimeException('health observation exceeds audit storage');
        mp_audit_write($pdo, tenant_require(), null, null, 'patch_rollout_health_gate', $detail, '', true);
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (Throwable $e) { error_log('patch health-gate observation unavailable'); }
}

function patch_rollout_health_view(PDO $pdo, array $rollout, int $nowTs): array
{
    try {
        $rows = patch_rollout_health_history($pdo, (int)$rollout['id']);
        $latest = isset($rows[0]) ? mp_ring_gate_observation_decode((int)$rollout['id'], (string)$rows[0]['detail']) : null;
        $view = mp_ring_gate_observation_view($latest, $rollout, $nowTs);
        if ($rows && $latest === null) $view['state'] = 'unavailable';
        $view['history'] = [];
        foreach ($rows as $row) {
            $event = mp_ring_gate_observation_decode((int)$rollout['id'], (string)$row['detail']);
            if ($event !== null) $view['history'][] = $event;
        }
        return $view;
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (Throwable $e) {
        return ['state' => 'unavailable', 'held' => false, 'started_at' => null, 'age_seconds' => null, 'reason' => '', 'action' => 'Hold history is unavailable. Check the rollout service and audit storage.', 'history' => []];
    }
}

/** Newest valid observation per computer, including resumes. audit_log requires its own tenant predicate. */
function patch_rollout_hold_latest(PDO $pdo, int $rolloutId): array
{
    $tenantId = tenant_require();
    $st = tenant_query($pdo, 'SELECT l.id, l.agent_id, l.detail FROM patch_rollouts r
        JOIN patch_rollout_targets t ON t.rollout_id=r.id
        JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
        JOIN audit_log l ON l.agent_id=t.agent_id AND l.created_at>=r.created_at
        WHERE r.tenant_id=? AND r.id=? AND l.tenant_id=? AND l.action=? AND l.detail LIKE ? ORDER BY l.id DESC',
        [$tenantId, $rolloutId, $tenantId, PATCH_HOLD_ACTION, "rollout#$rolloutId %"]);
    $latest = [];
    $rejected = 0;
    $newestRejectedId = null;
    foreach ($st as $row) {
        $id = (int)$row['agent_id'];
        if (isset($latest[$id])) continue;
        $event = patch_hold_event_decode($rolloutId, (string)$row['detail']);
        if ($event === null) {
            ++$rejected;
            $newestRejectedId ??= (int)$row['id'];
            continue;
        }
        $latest[$id] = $event;
    }
    if ($rejected > 0) {
        error_log("[milepost] Unreadable patch hold records rollout=$rolloutId rejected=$rejected newest_audit_id=$newestRejectedId");
    }
    return $latest;
}

/** Newest tagged claim expiry since each candidate's resume, read only for this rollout's own agents. */
function patch_rollout_restart_expiries(PDO $pdo, int $rolloutId, array $candidates): array
{
    if (!$candidates) return [];
    $sinceByTarget = [];
    foreach ($candidates as ['target_id'=>$targetId, 'agent_id'=>$agentId, 'since'=>$since]) {
        $sinceByTarget[$targetId][$agentId] = min($sinceByTarget[$targetId][$agentId] ?? $since, $since);
    }
    $kinds = [
        PATCH_RESTART_HELD => 'held',
        PATCH_RESTART_PERSON => 'person',
        PATCH_RESTART_BUSY => 'busy',
        PATCH_RESTART_WARNING_HELD => 'warning',
        PATCH_RESTART_ALREADY_DONE => 'already_done',
    ] + array_flip(PATCH_RESTART_STOP_OUTPUTS);
    $jobs = tenant_query($pdo, 'SELECT t.id AS target_id, t.agent_id, j.payload, j.output, j.finished_at
        FROM patch_rollouts r JOIN patch_rollout_targets t ON t.rollout_id=r.id
        JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id JOIN jobs j ON j.agent_id=a.id
        WHERE r.tenant_id=? AND r.id=? AND t.id IN (' . implode(',', array_fill(0, count($sinceByTarget), '?')) . ')
          AND j.job_type=? AND j.status=? AND CAST(j.output AS BINARY) IN (?,?,?,?,?, ?,?,?,?,?,?)
          AND j.finished_at>=?
        ORDER BY j.finished_at DESC, j.id DESC',
        [tenant_require(), $rolloutId, ...array_keys($sinceByTarget), 'restart', 'expired',
         ...array_keys($kinds), min(array_column($candidates, 'since'))]);
    $expiries = [];
    foreach ($jobs as $job) {
        $agentId = (int)$job['agent_id'];
        $targetId = (int)$job['target_id'];
        $since = $sinceByTarget[$targetId][$agentId] ?? null;
        if (isset($expiries[$agentId]) || $since === null || $job['finished_at'] < $since) continue;
        $payload = json_decode((string)$job['payload'], true);
        if (($payload['patch_rollout_target_id'] ?? null) !== $targetId) continue;
        $kind = $kinds[$job['output']];
        $expiries[$agentId] = ['kind'=>$kind, 'finished_at'=>$job['finished_at']];
    }
    return $expiries;
}

/** Audit outages must not change rollout decisions. Tenant refusals and lost transactions still propagate. */
function patch_rollout_hold_error(PDO $pdo, Throwable $error): void
{
    if ($error instanceof TenantScopeMissing || $error instanceof TenantNotScoped || !$pdo->inTransaction()
        || ($error instanceof PDOException && patch_restart_serialization_failure($error))) throw $error;
    error_log('patch rollout target hold observation unavailable');
}

/** Distinguish a failed post-mint observation from a failure of the restart decision itself. */
class PatchHoldObservationUnavailable extends RuntimeException {}

function patch_rollout_hold_target(PDO $pdo, int $rolloutId, array $target): ?array
{
    return tenant_query($pdo, 'SELECT t.state, t.last_error, t.reboot_job_id FROM patch_rollout_targets t
        JOIN patch_rollouts r ON r.id=t.rollout_id JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
        WHERE r.tenant_id=? AND r.id=? AND t.id=? AND t.agent_id=?',
        [tenant_require(), $rolloutId, $target['id'], $target['agent_id']])->fetch(PDO::FETCH_ASSOC) ?: null;
}

function patch_rollout_hold_observe(PDO $pdo, array $rollout, array $target, ?array $previous, ?array $hold, string $observedAt): void
{
    $rolloutId = (int)$rollout['id'];
    $targetId = (int)$target['id'];
    $agentId = (int)$target['agent_id'];
    try {
        $wasHeld = ($previous['target'] ?? null) === $targetId && $previous['state'] === 'held';
        if ($hold === null && !$wasHeld) return;
        if ((int)$rollout['tenant_id'] !== tenant_require() || (int)$target['rollout_id'] !== $rolloutId) {
            throw new TenantNotScoped('patch hold target is outside the bound rollout');
        }
        // Keep collecting evidence during a stop, but show staff what prevents the restart.
        if (in_array($hold['reason'] ?? null, ['scan_wait','app_restart_scan','restart_policy'], true)
            && $target['state'] === 'installed' && empty($target['reboot_job_id'])) {
            $stop = patch_client_block($pdo, (int)$target['client_id'], strtotime($observedAt . ' UTC'));
            if ($stop !== null) $hold = $stop;
            elseif (array_intersect($rollout['blocked_kbs'], patch_kb_sanitize($target['kb_list']))) {
                $hold = patch_hold_make('kb_blocked');
            }
        }
        $result = '';
        if ($hold === null) {
            $row = patch_rollout_hold_target($pdo, $rolloutId, $target);
            if ($row === null) return;
            $result = patch_hold_result((string)$row['state'], (string)$row['last_error'], (int)$row['reboot_job_id'] > 0);
        }
        $event = patch_hold_event_next($previous, $targetId, $hold, $observedAt, $result);
        if ($event === null) return;
        $detail = "rollout#$rolloutId " . json_encode($event, PATCH_HOLD_JSON);
        if (patch_hold_event_decode($rolloutId, $detail) !== $event) {
            error_log("[milepost] Patch hold event failed round-trip validation rollout=$rolloutId target=$targetId");
            return;
        }
        mp_audit_write($pdo, tenant_require(), null, $agentId, PATCH_HOLD_ACTION, $detail, '', true);
    } catch (Throwable $e) { patch_rollout_hold_error($pdo, $e); }
}

/**
 * List recurring templates for the bound tenant. Global schedules and scopes without an owning client use UTC.
 * The unfiltered list also works before the time-zone migration.
 */
function patch_rollout_schedules_list(?int $clientId = null): array
{
    $tenant = tenant_require();
    try {
        // Resolve ownership for the whole polling response in one read.
        return tenant_query(db(), "SELECT s.*, c.update_time_zone FROM patch_rollout_schedules s
            LEFT JOIN sites site ON s.scope_type='site' AND site.id=s.scope_id
            LEFT JOIN device_groups g ON s.scope_type='group' AND g.id=s.scope_id
            LEFT JOIN agents a ON s.scope_type='device' AND a.id=s.scope_id AND a.tenant_id=s.tenant_id
            LEFT JOIN clients c ON c.tenant_id=s.tenant_id AND c.id=CASE s.scope_type
                WHEN 'client' THEN s.scope_id WHEN 'site' THEN site.client_id WHEN 'group' THEN g.client_id WHEN 'device' THEN a.client_id END
            WHERE s.tenant_id=? AND (? IS NULL OR c.id=?) ORDER BY s.name,s.id", [$tenant,$clientId,$clientId])->fetchAll();
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (PDOException $e) {
        if ($clientId !== null) throw $e;
        if ($e->getCode() !== '42S22' || !str_contains($e->getMessage(), 'update_time_zone')) return [];
        return tenant_query(db(), 'SELECT * FROM patch_rollout_schedules WHERE tenant_id=? ORDER BY name,id', [$tenant])->fetchAll();
    }
}


function patch_rollout_get(int $id): ?array
{
    try {
        $st = tenant_prepare(db(), 'SELECT * FROM patch_rollouts WHERE id=? AND tenant_id=?');
        $st->execute([$id, tenant_require()]);
        return $st->fetch() ?: null;
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no such rollout"
    catch (Throwable $e) { return null; }
}

/**
 * Non-archived agent ids in a rollout's scope whose effective patch_settings.ring == $ring.
 * Slice B: bounded to the tenant in scope (agents.tenant_id, ruling R3) — under the per-tenant
 * cron loop a `global` rollout means "all of THIS tenant's devices", never "any device". One
 * tenant's rollout installing patches (or rebooting machines) on another tenant's fleet is the
 * exact hazard the loop exists to close. With one active tenant the predicate matches every row.
 */
function patch_ring_agents(array $rollout, string $ring): array
{
    $recurring = isset($rollout['schedule_id']);
    if ($recurring && !in_array($ring, ['canary', 'early', 'broad'], true)) return [];
    $type = (string)$rollout['scope_type'];
    $sid  = $rollout['scope_id'] !== null ? (int)$rollout['scope_id'] : null;
    $tid  = tenant_require();
    if ($type === 'global') {
        $st = db()->prepare('SELECT id,os_name FROM agents WHERE is_archived=0 AND tenant_id = ?');
        $st->execute([$tid]);
        $rows = $st->fetchAll();
    } else {
        $col = ['client' => 'client_id', 'site' => 'site_id', 'group' => 'group_id', 'device' => 'id'][$type] ?? null;
        if ($col === null || $sid === null) return [];
        $st = db()->prepare("SELECT id,os_name FROM agents WHERE is_archived=0 AND tenant_id = ? AND $col = ?");
        $st->execute([$tid, $sid]);
        $rows = $st->fetchAll();
    }
    $out = [];
    foreach ($rows as $r) {
        if ($recurring && mp_agent_platform($r) !== 'windows') continue;
        $aid = (int)$r['id'];
        if (patch_settings_for_agent($aid)['ring'] === $ring) $out[] = $aid;
    }
    return $out;
}

/* ── Rollback (Phase 3 increment 3) ──────────────────────────────────────────────────────────────
   Best-effort per-KB uninstall (DISM Remove-WindowsPackage, wusa fallback) run by a 1.4.0+ agent.
   Fix-forward is the primary path; rollback is a human-gated, admin-only recourse. Servicing-stack /
   feature / many cumulative updates cannot be uninstalled — the agent reports that honestly per-KB. */

/** Sanitize a KB list (array or CSV) to unique uppercased KB tokens. Caps at $max. */
function patch_kb_sanitize($list, int $max = 100): array
{
    if (is_string($list)) $list = explode(',', $list);
    $out = [];
    foreach ((array)$list as $k) {
        $k = strtoupper(trim((string)$k));
        if (preg_match('/^KB[0-9]{4,10}$/', $k) && !in_array($k, $out, true)) $out[] = $k;
        if (count($out) >= $max) break;
    }
    return $out;
}

/**
 * KBs Milepost has installed on this device (manual installs + rollout auto-installs both create
 * 'patch_install' jobs), de-duped most-recent-first — the set an admin can choose to roll back.
 * Returns [['kb'=>'KB…','at'=>DATETIME], …]. Tolerant of a pre-migration DB.
 */
function patch_installed_kbs_for_agent(int $agentId, int $limit = 50): array
{
    try {
        $st = db()->prepare(
            "SELECT payload, created_at FROM jobs
              WHERE agent_id=? AND job_type='patch_install' AND status='done'
              ORDER BY id DESC LIMIT 200"
        );
        $st->execute([$agentId]);
        $seen = []; $out = [];
        foreach ($st as $r) {
            foreach (patch_kb_sanitize((string)$r['payload']) as $kb) {
                if (isset($seen[$kb])) continue;
                $seen[$kb] = true;
                $out[] = ['kb' => $kb, 'at' => $r['created_at']];
                if (count($out) >= $limit) return $out;
            }
        }
        return $out;
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no installed KBs"
    catch (Throwable $e) { return []; }
}
