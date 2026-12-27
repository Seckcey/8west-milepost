<?php
/**
 * Milepost — Phase 4 (Automation), increment 3: event-driven automations + self-healing playbooks.
 *
 * An automation fires a saved script on the alerting device when an OPEN alert matches its
 * rule/severity/scope, subject to a per-agent cooldown and a per-automation daily cap. The engine is
 * cron/automation_run.php. Master kill-switch config.php automation.enabled (default off).
 */
declare(strict_types=1);
require_once __DIR__ . '/scripts.php';   // script_run_on_agent + script_get (pulls bootstrap)

// Self-Healing v2 is optional to hermetic Phase 4 fixtures, but present in the complete portal tree.
// Missing integration code can never broaden legacy matching or authorize a v2 row.
$mpSelfHealingLib = __DIR__ . '/self_healing.php';
if (is_file($mpSelfHealingLib)) require_once $mpSelfHealingLib;
$mpScriptCatalogLib = __DIR__ . '/script_catalog.php';
if (is_file($mpScriptCatalogLib)) require_once $mpScriptCatalogLib;

function automation_enabled(): bool
{
    $a = cfg('automation', []);
    return is_array($a) && !empty($a['enabled']);
}

/**
 * Validate the immutable connection between one v2 automation, its exact imported catalogue script,
 * and the code-defined safety profile. Legacy rows (no v2_policy) retain their existing behavior.
 *
 * @return array{ok:bool,mode:string,reason:string,policy:?array,profile:?array}
 */
function automation_v2_contract(array $automation, array $script): array
{
    // Preserve the frozen legacy contract in hermetic/pre-Slice-1 installations that do not carry the
    // catalogue helper. Only a row that actually declares a v2 policy depends on that helper.
    if (!array_key_exists('v2_policy', $automation) || $automation['v2_policy'] === null) {
        return ['ok' => true, 'mode' => 'legacy', 'reason' => 'legacy', 'policy' => null, 'profile' => null];
    }
    if (!function_exists('mp_catalog_self_heal_contract')) {
        return ['ok' => false, 'mode' => 'v2', 'reason' => 'malformed', 'policy' => null, 'profile' => null];
    }
    return mp_catalog_self_heal_contract($automation, $script);
}

/** The fixes that have run before. The database keeps them for their run history, so they cannot be deleted. @return array<int,true> */
function automations_that_ran(): array
{
    try {
        $rows = tenant_query(db(), 'SELECT DISTINCT r.automation_id FROM automation_runs r JOIN automations a ON a.id = r.automation_id
             WHERE a.tenant_id = ?', [tenant_require()])->fetchAll();
        return array_fill_keys(array_map('intval', array_column($rows, 'automation_id')), true);
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (Throwable $e) { return []; }   // not known, so every fix stays on the lists
}

/** Whether Milepost has stopped running this built-in script by itself. */
function automation_builtin_retired(array $script): bool
{
    $entry = array_column(mp_builtin_script_catalog(), null, 'key')[$script['catalog_key'] ?? ''] ?? null;
    // The overdue restart keeps its settings in the catalogue for old records, but nothing runs it.
    return $entry !== null && (!isset($entry['self_heal']) || $entry['key'] === 'fix_restart_overdue');
}

/**
 * A fix that is only history: Milepost no longer runs its built-in by itself, it is off, and its past runs keep it from
 * being deleted. Nobody can turn it on or approve it either, so the lists of fixes leave it out.
 */
function automation_is_history(array $automation, array $script, array $ran): bool
{
    return empty($automation['is_enabled']) && is_array($automation['v2_policy'] ?? null)
        && isset($ran[(int)($automation['id'] ?? 0)]) && automation_builtin_retired($script);
}

/**
 * Why a fix no longer fits the built-in it was made from, and what a person can do. $script is the script it runs,
 * and $ran says whether the fix has run before.
 * @return array{0:string,1:string} the reason and the way out
 */
function automation_broken_builtin_words(array $script, bool $ran = false): array
{
    if (automation_builtin_retired($script)) {
        return ['Milepost no longer runs this built-in fix by itself.', $ran ? 'Turn it off, and it leaves this list.' : 'You can delete it.'];
    }
    $entry = array_column(mp_builtin_script_catalog(), null, 'key')[$script['catalog_key'] ?? ''] ?? null;
    if ($entry !== null && mp_catalog_entry_status($entry, $script) === 'differs') {
        return ['Its script is not the current built-in version.',
            'To let it run again: open the Fix library tab, choose “Import built-in scripts”, tick this script, then choose “Import selected scripts”.'];
    }
    return ['It no longer matches the built-in fix it was made from.', 'Edit it, choose the script and the alert again, then save.'];
}

/**
 * Phase 4A readiness — is a config gate section switched ON?
 *
 * Deliberately strict and presentation-safe: a section is ON only when it is an array carrying a truthy
 * `enabled`. A MISSING, non-array (malformed), or falsey section is interpreted as OFF. This reads only the
 * boolean gate — it never returns, copies, or inspects any other key (API keys, secrets, endpoints, …).
 */
function phase4_gate_is_on($section): bool
{
    return is_array($section) && !empty($section['enabled']);
}

/**
 * Phase 4A production-readiness snapshot — a fixed, deterministic, presentation-safe view of every Phase 4
 * automation surface, for the read-only readiness panel on automation.php.
 *
 * HONEST BY CONSTRUCTION:
 *   - It performs NO database query or mutation and calls NO external service.
 *   - It inspects only three NON-SECRET boolean gates (automation.enabled, automation.scheduled_enabled,
 *     ai.enabled). A master switch that is ON is reported as `gate_on_unverified` — enabled but NOT
 *     production-approved — never as ready.
 *   - Without injected evidence, `production_ready` is false: a switch state is informational only and can
 *     never, on its own, mean a surface passed the Phase 4A audit + controlled activation. With injected
 *     Phase 4A.9 evidence it is the COMPUTED phase4_computed_readiness() verdict — still never implied by
 *     a switch, and still only a snapshot of approval coverage, not a production sign-off.
 *   - The returned structure contains only booleans, known keys, and safe English — never a secret, key,
 *     script body, command payload, or raw config array.
 *
 * $config is injectable for tests; when null the live config is read via cfg(). Only the two gate sections
 * (automation, ai) are ever read. Item statuses are one of: audit_pending | gate_off | gate_on_unverified.
 *
 * Phase 4A.9 — COMPUTED readiness (backward-compatible): an optional second argument $evidence carries
 * INJECTED approval evidence (['rollup' => automation_rollup() array, 'assistant_state' => string]) so the
 * snapshot can replace the hard-coded `production_ready => false` with a truthful computed value via the
 * PURE phase4_computed_readiness() below. When $evidence is null the function behaves EXACTLY as it always
 * has (same keys, same text, production_ready false) — the snapshot itself still performs no DB query; the
 * caller gathers the evidence.
 */
function phase4_readiness_snapshot(?array $config = null, ?array $evidence = null): array
{
    if ($config === null) {
        $config = ['automation' => cfg('automation'), 'ai' => cfg('ai')];
    }
    $automationOn = phase4_gate_is_on($config['automation'] ?? null);
    $aiOn         = phase4_gate_is_on($config['ai'] ?? null);
    // Phase 4A.2: scheduled dispatch has its own INDEPENDENT master gate in the same section. Missing or
    // malformed => OFF (the helper is fail-closed); injected here so the panel stays database-free.
    $scheduledOn  = scheduled_scripts_enabled($config['automation'] ?? null);

    // A gated surface: ON => enabled-but-unverified; OFF => switch off. Neither is ever "approved".
    $gatedStatus = static fn (bool $on): string => $on ? 'gate_on_unverified' : 'gate_off';

    $items = [
        [
            'key'       => 'script_library',
            'label'     => 'Script library',
            'status'    => 'review_available',
            'gate'      => null,
            'switch_on' => false,
            'detail'    => 'Read-only Script Library Safety Audit is available: each saved script\'s content-risk signals, AI-review status, declared risk, and reachability are classified. A review surface existing does not mean the scripts are reviewed, approved, safe, or production-ready — explicit human review and controlled activation remain required.',
        ],
        [
            'key'       => 'scheduled_scripts',
            'label'     => 'Scheduled tasks',
            'status'    => $gatedStatus($scheduledOn),
            'gate'      => 'automation.scheduled_enabled',
            'switch_on' => $scheduledOn,
            'detail'    => $scheduledOn
                ? 'The Scheduled tasks master switch is on, so a scheduled task can run once it is turned on and both it and its script have approval for their current versions. The switch being on is not a sign-off for production.'
                : 'The Scheduled tasks master switch is off, so no scheduled task can run — not even one whose own status shows On.',
        ],
        [
            'key'       => 'event_automations',
            'label'     => 'Alert-triggered fixes',
            'status'    => $gatedStatus($automationOn),
            'gate'      => 'automation.enabled',
            'switch_on' => $automationOn,
            'detail'    => $automationOn
                ? 'The Alert-triggered fixes master switch is on, so an alert-triggered fix can run once it is turned on and both it and its script have approval for their current versions. The switch being on is not a sign-off for production.'
                : 'The Alert-triggered fixes master switch is off, so no alert-triggered fix can run.',
        ],
        [
            'key'       => 'self_healing_playbooks',
            'label'     => 'Self-healing playbooks',
            'status'    => 'review_available',
            'gate'      => null,
            'switch_on' => false,
            'detail'    => 'Read-only playbook review is available (Automation Review Closeout): each built-in playbook\'s actions, operational impact, library presence, and references are classified. Wiring a playbook to run on its own still requires explicit review and separate approval.',
        ],
        [
            'key'       => 'ai_assistant',
            'label'     => 'Script assistant',
            'status'    => $gatedStatus($aiOn),
            'gate'      => 'ai.enabled',
            'switch_on' => $aiOn,
            'detail'    => $aiOn
                ? 'The separate AI switch is on, and the assistant also requires version-bound approval of its exact current configuration on the Automation Approvals page; it is unverified for production.'
                : 'The separate AI switch is off; the assistant is activation-pending and also requires version-bound approval of its configuration.',
        ],
        [
            'key'       => 'activity_history',
            'label'     => 'Automation activity history',
            'status'    => 'review_available',
            'gate'      => null,
            'switch_on' => false,
            'detail'    => 'Read-only activity-history verification is available (Automation Review Closeout): recent runs are classified from real job evidence (dispatched / succeeded / failed / pending / missing / no-job). Still not signed off for production.',
        ],
    ];

    $snapshot = [
        'phase'            => '4A',
        'production_ready' => false,   // default (no evidence): a switch state never means Phase 4A-approved.
        'summary'          => 'Scheduled tasks, alert-triggered fixes and the script assistant are built in but not yet approved for production use. The items below are reviewed and switched on one controlled step at a time.',
        'gates'            => [
            'automation.enabled'           => $automationOn,
            'automation.scheduled_enabled' => $scheduledOn,
            'ai.enabled'                   => $aiOn,
        ],
        'items'            => $items,
    ];

    // Phase 4A.9: with injected approval evidence, compute readiness truthfully (fail closed). The not-ready
    // summary is unchanged on purpose — "not yet approved for production" remains the honest headline.
    if ($evidence !== null) {
        $computed = phase4_computed_readiness($evidence);
        $snapshot['production_ready']  = $computed['production_ready'];
        $snapshot['readiness_reasons'] = $computed['readiness_reasons'];
        if ($computed['production_ready']) {
            $snapshot['summary'] = 'All automation surfaces are approved at their exact current revisions — approval coverage is complete. This is a snapshot of approval coverage, not an ongoing guarantee; production use remains a separate release decision.';
        }
    }
    return $snapshot;
}

/**
 * Phase 4A.9 — PURE computed production readiness over INJECTED approval evidence (no DB, no config, no I/O;
 * exhaustively testable). $evidence = ['rollup' => ?array (the automation_rollup() aggregate),
 * 'assistant_state' => ?string (the assistant approval state)].
 *
 * RULE — production_ready is true ONLY when ALL hold, and false otherwise (anything missing, unavailable,
 * or ambiguous fails closed):
 *   - the roll-up's data_available is true, and
 *   - across the script/schedule/automation kinds, EVERY item's effective state is the approved-current
 *     state (zero unreviewed/stale/rejected/storage_unavailable/etc.), and
 *   - the assistant state is approved-current.
 *
 * 'readiness_reasons' explains the verdict in safe English (state LABELS only — never a fingerprint, body,
 * secret, or SQL detail). The approved-current state is compared as the literal 'approved', which mirrors
 * MP_APPROVAL_APPROVED from lib/automation_approval.php — this file deliberately does not require that
 * module (the hermetic 4A.1 test copies only bootstrap/scripts/automation), and every state seen here was
 * produced through the 4A.4 constant set by the roll-up/assistant layers. Even when ready, the reasons say
 * plainly that this is a snapshot of approval coverage, not an ongoing guarantee, and that production use
 * remains a separate release decision.
 */
function phase4_computed_readiness(array $evidence): array
{
    $reasons = [];
    $rollup  = $evidence['rollup'] ?? null;
    $assistantState = (string)($evidence['assistant_state'] ?? '');
    $kindNames = ['script' => 'scripts', 'schedule' => 'scheduled tasks', 'automation' => 'alert-triggered fixes'];

    if (!is_array($rollup) || ($rollup['data_available'] ?? false) !== true) {
        $reasons[] = 'Approval coverage is unavailable (approval storage unreachable) — everything is treated as unverified.';
    } else {
        foreach ($kindNames as $kind => $name) {
            $k = ($rollup['kinds'][$kind] ?? null);
            if (!is_array($k)) { $reasons[] = "Approval coverage for $name is missing — treated as unverified."; continue; }
            $total   = (int)($k['total'] ?? 0);
            $states  = is_array($k['states'] ?? null) ? $k['states'] : [];
            $approved = (int)($states['approved'] ?? 0);
            if ($approved !== $total) {
                $labels = is_array($k['labels'] ?? null) ? $k['labels'] : [];
                $parts  = [];
                foreach ($labels as $lbl => $n) {
                    if ($lbl === 'Approved') continue;
                    $parts[] = strtolower((string)$lbl) . ': ' . (int)$n;
                }
                $reasons[] = ($total - $approved) . " of $total $name not approved at the current revision"
                           . ($parts ? ' (' . implode(', ', $parts) . ')' : '') . '.';
            }
        }
    }

    if ($assistantState !== 'approved') {
        switch ($assistantState) {
            case 'stale':               $reasons[] = 'Automation Assistant approval is stale after a configuration change.'; break;
            case 'rejected':            $reasons[] = "The Automation Assistant's current configuration was rejected."; break;
            case 'storage_unavailable': $reasons[] = 'Automation Assistant approval status is unavailable — treated as unverified.'; break;
            case 'unreviewed':          $reasons[] = 'The Automation Assistant is not reviewed for its current configuration.'; break;
            default:                    $reasons[] = 'The Automation Assistant is not approved for its current configuration.';
        }
    }

    if ($reasons !== []) return ['production_ready' => false, 'readiness_reasons' => $reasons];
    return ['production_ready' => true, 'readiness_reasons' => [
        'All automation surfaces are approved at their exact current revisions. This is a snapshot of approval coverage at render time — not an ongoing guarantee: any later edit or configuration change invalidates the affected approval, and production use remains a separate release decision.',
    ]];
}

function automations_list(): array
{
    try {
        $tid = tenant_require();
        return tenant_query(db(),
            'SELECT a.*, s.name AS script_name FROM automations a JOIN scripts s ON s.id = a.script_id
              WHERE a.tenant_id = ? AND (s.tenant_id IS NULL OR s.tenant_id = ?) ORDER BY a.name, a.id',
            [$tid, $tid])->fetchAll();
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no automations"
    catch (Throwable $e) { return []; }
}

/**
 * Add the optional v2 policy to the existing list without changing the frozen legacy query contract.
 * A missing/unreadable v2 table is presentation-only here: rows remain visible but are marked unavailable;
 * the ON and dispatch paths perform their own strict storage checks and still fail closed.
 */
function automations_list_with_v2(): array
{
    $rows = automations_list();
    if (!function_exists('self_healing_v2_policy_attach_many')) {
        foreach ($rows as &$row) { $row['v2_policy'] = null; $row['v2_storage_unavailable'] = true; }
        unset($row);
        return $rows;
    }
    try {
        return self_healing_v2_policy_attach_many(db(), $rows);
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        throw $e;
    } catch (Throwable $e) {
        foreach ($rows as &$row) { $row['v2_policy'] = null; $row['v2_storage_unavailable'] = true; }
        unset($row);
        return $rows;
    }
}

/**
 * Create/update a v2 automation from an exact eligible catalogue script. Safety limits always come from
 * code-defined profile metadata; crafted POST values cannot weaken them. New rows are forced OFF and edits
 * never write is_enabled. The legacy automation_save() path remains unchanged for existing legacy rows.
 */
function automation_v2_save(array $in, ?int $uid): array
{
    $input = automation_v2_save_input($in);
    if (isset($input['error'])) return $input;
    try {
        $pdo = db();
        return automation_save_transaction($pdo, static fn() => automation_v2_save_locked($pdo, $input, $uid), 'Save failed.');
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (Throwable $e) { return ['ok' => false, 'error' => 'Save failed.']; }
}

/** The page keeps its preflight refusals even when called in an already open transaction. */
function automation_v2_save_input(array $in): array
{
    if (!function_exists('mp_catalog_self_heal_profile_for_script')
        || !function_exists('self_healing_v2_profile_bind')
        || !function_exists('self_healing_v2_policy_save')) {
        return ['ok' => false, 'error' => 'Self-healing v2 is unavailable, so this rule was not saved.'];
    }
    $scriptId = (int)($in['script_id'] ?? 0);
    $script = $scriptId > 0 ? script_get($scriptId) : null;
    if (!is_array($script)) return ['ok' => false, 'error' => 'Pick a script.'];
    $profile = mp_catalog_self_heal_profile_for_script($script);
    if (!is_array($profile)) {
        return ['ok' => false, 'error' => 'Pick an exact eligible canonical self-healing catalog script.'];
    }

    $rule = mb_substr(trim((string)($in['match_rule_key'] ?? $in['match_rule'] ?? '')), 0, 80);
    $scopeType = in_array($in['scope_type'] ?? 'global', ['global', 'client', 'site', 'group', 'device'], true)
        ? (string)$in['scope_type'] : 'global';
    $scopeId = $scopeType === 'global' ? null : ((int)($in['scope_id'] ?? 0) ?: null);
    if ($scopeType !== 'global' && $scopeId === null) return ['ok' => false, 'error' => 'Pick a scope target.'];
    $severity = in_array($in['match_severity'] ?? 'any', ['any', 'warning', 'critical'], true)
        ? (string)$in['match_severity'] : 'any';
    $name = mb_substr(trim((string)($in['name'] ?? '')), 0, 160);
    $id = (int)($in['id'] ?? 0);

    return compact('scriptId', 'rule', 'scopeType', 'scopeId', 'severity', 'name', 'id');
}

/** Caller owns the transaction. Parent, exact script, then policy retain the page's lock order. */
function automation_v2_save_locked(PDO $pdo, array $input, ?int $uid): array
{
    if (!$pdo->inTransaction() || $pdo !== db()) throw new LogicException('An active save transaction is required');
    ['scriptId'=>$scriptId, 'rule'=>$rule, 'scopeType'=>$scopeType, 'scopeId'=>$scopeId,
        'severity'=>$severity, 'name'=>$name, 'id'=>$id] = $input;
    $tid = tenant_require();
    if ($id > 0) {
        $owner = tenant_query($pdo,
            'SELECT id, is_enabled FROM automations WHERE id=? AND tenant_id=? FOR UPDATE', [$id, $tid])->fetch();
        if (!is_array($owner) || (int)$owner['id'] !== $id) throw new UnexpectedValueException('automation owner mismatch');
        if (!empty($owner['is_enabled'])) {
            return ['ok' => false, 'error' => 'Turn this alert-triggered fix off before changing its v2 trigger or safety profile.'];
        }
    }

    // Lock and revalidate the exact script after the parent automation lock. A catalogue script edit
    // cannot race this save and leave a newly-written policy bound to stale body/profile material.
    $scriptSt = tenant_prepare($pdo,
        'SELECT * FROM scripts WHERE id=? AND tenant_id=? FOR UPDATE');
    $scriptSt->execute([$scriptId, $tid]);
    $lockedScript = $scriptSt->fetch() ?: null;
    $profile = is_array($lockedScript) ? mp_catalog_self_heal_profile_for_script($lockedScript) : null;
    if (!is_array($profile)) {
        return ['ok' => false, 'error' => 'Pick an exact eligible canonical self-healing catalog script.'];
    }
    $cooldown = (int)$profile['cooldown_min'];
    $maxPerDay = (int)$profile['max_per_day'];
    $trigger = array_column($profile['triggers'], null, 'rule_key')[$rule] ?? null;
    $schema = self_healing_v2_empty_instance_form($rule, $trigger['metric_key'] ?? null);
    if ($schema !== null && !self_healing_v2_device_wide_ready($pdo, $schema)) {
        return ['ok'=>false, 'error'=>'Apply the whole-computer self-healing migration before saving this fix.'];
    }

    if ($id > 0) {
        tenant_query($pdo,
            'UPDATE automations SET name=?,match_rule=?,match_severity=?,scope_type=?,scope_id=?,script_id=?,cooldown_min=?,max_per_day=? WHERE id=? AND tenant_id=?',
            [$name, $rule, $severity, $scopeType, $scopeId, $scriptId, $cooldown, $maxPerDay, $id, $tid]);
    } else {
        tenant_query($pdo,
            'INSERT INTO automations (tenant_id,name,match_rule,match_severity,scope_type,scope_id,script_id,cooldown_min,max_per_day,is_enabled,created_by) VALUES (?,?,?,?,?,?,?,?,?,0,?)',
            [$tid, $name, $rule, $severity, $scopeType, $scopeId, $scriptId, $cooldown, $maxPerDay, $uid]);
        $id = (int)$pdo->lastInsertId();
        if ($id <= 0) throw new RuntimeException('automation insert failed');
    }
    $bound = self_healing_v2_profile_bind($id, $profile, $rule);
    if (empty($bound['ok']) || !is_array($bound['policy'] ?? null)
        || !self_healing_v2_policy_save($pdo, $id, $bound['policy'])) {
        throw new UnexpectedValueException('self-healing policy refused');
    }
    return ['ok' => true, 'id' => $id];
}

function automation_save_transaction(PDO $pdo, callable $save, string $error): array
{
    if ($pdo->inTransaction()) return ['ok' => false, 'error' => 'Save failed.'];
    try {
        if (!$pdo->beginTransaction()) return ['ok' => false, 'error' => 'Save failed.'];
        $result = $save();
        if (empty($result['ok'])) $pdo->rollBack();
        elseif (!$pdo->commit()) throw new RuntimeException('Automation save did not commit');
        return $result;
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        return ['ok' => false, 'error' => $error];
    }
}

/**
 * Route a form save from persisted state, never only from a caller-controlled mode field. An existing v2
 * row cannot be downgraded through the legacy writer; conversion in either direction is an explicit future
 * workflow. A legacy row may opt into v2 only while Off (enforced by automation_v2_save()).
 */
function automation_save_routed(array $in, ?int $uid, ?PDO $transaction = null): array
{
    if ($transaction !== null && (!$transaction->inTransaction() || $transaction !== db())) {
        throw new LogicException('An active save transaction is required');
    }
    $requested = (string)($in['automation_mode'] ?? 'legacy');
    if (!in_array($requested, ['legacy', 'v2'], true)) {
        return ['ok' => false, 'error' => 'Pick a valid automation safety model.'];
    }
    $id = (int)($in['id'] ?? 0);
    if ($requested === 'v2') {
        if ($transaction === null) return automation_v2_save($in, $uid);
        $input = automation_v2_save_input($in);
        return isset($input['error']) ? $input : automation_v2_save_locked($transaction, $input, $uid);
    }
    if ($id <= 0) return automation_save($in, $uid);
    if (!function_exists('self_healing_v2_policy_fetch')) {
        return ['ok' => false, 'error' => 'Automation safety storage is unavailable, so this edit was refused.'];
    }
    if ($transaction !== null) return automation_legacy_edit_locked($transaction, $in, $uid);
    $error = 'Automation safety storage is unavailable, so this edit was refused.';
    try {
        $pdo = db();
        return automation_save_transaction($pdo, static fn() => automation_legacy_edit_locked($pdo, $in, $uid), $error);
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (Throwable $e) { return ['ok' => false, 'error' => $error]; }
}

/** Conversion and edits contend on the same parent before reading the persisted safety model. */
function automation_legacy_edit_locked(PDO $pdo, array $in, ?int $uid): array
{
    if (!$pdo->inTransaction() || $pdo !== db()) throw new LogicException('An active save transaction is required');
    $id = (int)$in['id'];
    $tid = tenant_require();
    $owner = tenant_query($pdo,
        'SELECT id FROM automations WHERE id=? AND tenant_id=? FOR UPDATE', [$id, $tid])->fetchColumn();
    if ((int)$owner !== $id) {
        return ['ok' => false, 'error' => 'This alert-triggered fix no longer exists.'];
    }
    $policy = self_healing_v2_policy_fetch($pdo, $id);
    if (is_array($policy)) {
        return ['ok' => false, 'error' => 'This is an outcome-verified v2 rule and cannot be downgraded through the legacy editor.'];
    }
    return automation_save($in, $uid);
}

/** Create (id<=0) or update an automation. Returns ['ok'=>bool, 'id'|'error'=>…]. */
function automation_save(array $in, ?int $uid): array
{
    $scriptId = (int)($in['script_id'] ?? 0);
    if ($scriptId <= 0 || !script_get($scriptId)) return ['ok' => false, 'error' => 'Pick a script.'];
    $scopeType = in_array($in['scope_type'] ?? 'global', ['global', 'client', 'site', 'group', 'device'], true) ? (string)$in['scope_type'] : 'global';
    $scopeId   = $scopeType === 'global' ? null : ((int)($in['scope_id'] ?? 0) ?: null);
    if ($scopeType !== 'global' && $scopeId === null) return ['ok' => false, 'error' => 'Pick a scope target.'];
    $sev  = in_array($in['match_severity'] ?? 'any', ['any', 'warning', 'critical'], true) ? (string)$in['match_severity'] : 'any';
    $rule = mb_substr(trim((string)($in['match_rule'] ?? '')), 0, 80);
    $name = mb_substr(trim((string)($in['name'] ?? '')), 0, 160);
    $cool = max(0, (int)($in['cooldown_min'] ?? 60));
    $maxd = max(0, (int)($in['max_per_day'] ?? 10));
    $id   = (int)($in['id'] ?? 0);
    // Phase 4A.2 — a save NEVER activates: new rules are forced OFF and an edit leaves is_enabled untouched.
    $newEnabled = saved_is_enabled_value($id, $in);
    try {
        if ($id > 0) {
            // is_enabled is deliberately ABSENT from this UPDATE, so editing a rule cannot enable or disable
            // it. Its on/off state changes only through automation_set_enabled() (a gated toggle).
            tenant_query(db(), 'UPDATE automations SET name=?,match_rule=?,match_severity=?,scope_type=?,scope_id=?,script_id=?,cooldown_min=?,max_per_day=? WHERE id=? AND tenant_id=?',
                [$name, $rule, $sev, $scopeType, $scopeId, $scriptId, $cool, $maxd, $id, tenant_require()]);
        } else {
            tenant_query(db(), 'INSERT INTO automations (tenant_id,name,match_rule,match_severity,scope_type,scope_id,script_id,cooldown_min,max_per_day,is_enabled,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                [tenant_require(), $name, $rule, $sev, $scopeType, $scopeId, $scriptId, $cool, $maxd, (int)$newEnabled, $uid]);
            $id = (int)db()->lastInsertId();
        }
        return ['ok' => true, 'id' => $id];
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as a generic save failure
    catch (Throwable $e) { return ['ok' => false, 'error' => 'Save failed.']; }
}

function automation_delete(int $id): void
{
    try { tenant_query(db(), 'DELETE FROM automations WHERE id=? AND tenant_id=?', [$id, tenant_require()]); }
    catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as a silent no-op
    catch (Throwable $e) {}
}

/** Truthful delete route: database RESTRICT keeps every v2 outcome joined to its original parents. */
function automation_delete_routed(int $id): array
{
    if ($id <= 0) return ['ok' => false, 'changed' => false, 'error' => 'Alert-triggered fix not found.'];
    try {
        $st = tenant_query(db(), 'DELETE FROM automations WHERE id=? AND tenant_id=?', [$id, tenant_require()]);
        $changed = $st->rowCount() === 1;
        return ['ok' => true, 'changed' => $changed,
                'error' => $changed ? null : 'Alert-triggered fix not found.'];
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        throw $e;
    } catch (PDOException $e) {
        if ((string)$e->getCode() === '23000') {
            return ['ok' => false, 'changed' => false,
                    'error' => 'This alert-triggered fix cannot be deleted because self-healing run history must be retained. Turn it off instead.'];
        }
        return ['ok' => false, 'changed' => false, 'error' => 'Delete failed.'];
    } catch (Throwable $e) {
        return ['ok' => false, 'changed' => false, 'error' => 'Delete failed.'];
    }
}

/**
 * The ONLY way an event automation becomes enabled (Phase 4A.2 + Phase 4A.4). Returns ['ok'=>bool,
 * 'changed'=>bool,'error'=>?string] — truthful, never a silent swallow.
 *
 * Turning ON is REFUSED before any mutation unless (1) the event-automation master gate (automation.enabled)
 * is on AND (2) the exact current automation and its referenced script are production-approved (version-
 * bound, Phase 4A.4). A same-state ON still runs both checks, so a stale/rejected/unapproved row can never
 * report "already on". Turning OFF is ALWAYS permitted and never queries approval storage — containment must
 * never be blocked.
 */
function automation_set_enabled(int $id, bool $on): array
{
    return automation_apply_toggle($id, $on, null);
}

/** Caller holds the active tenant lock and owns the ledger, audit and transaction. */
function automation_enable_locked(PDO $pdo, int $id): array
{
    return automation_apply_toggle($id, true, $pdo);
}

/** Both entry points use one master decision and one protected v2 callback. */
function automation_apply_toggle(int $id, bool $on, ?PDO $transaction): array
{
    $d = mp_toggle_decision('automation', $on, automation_enabled());
    if (!$d['ok']) return $d;                       // refused (master gate off) — the row is NOT touched
    if (!$on) return mp_set_row_enabled('automations', $id, false);   // OFF: unconditional containment
    // ON: Phase 4A.4 ATOMICITY — lock the exact current automation + referenced script + decisions, confirm
    // BOTH approved UNDER LOCK, and apply the conditional enable + read-back INSIDE the SAME transaction, so
    // no edit or rejection can slip between the approval check and the enablement. Same-state ON revalidates
    // under lock. Fail closed if the approval library is unavailable.
    if (!function_exists('automation_approval_guarded')) {
        return ['ok' => false, 'changed' => false, 'error' => 'Approval status is unavailable, so turning this on is refused.'];
    }
    $enable = static function (array $ctx): array {
        $contract = automation_v2_contract($ctx['subject'], $ctx['script']);
        if (empty($contract['ok'])) {
            return ['ok' => false, 'changed' => false, 'reason' => 'malformed',
                    'error' => 'This self-healing rule no longer matches its approved catalog profile, so turning it on is refused.'];
        }
        return mp_set_row_enabled('automations', (int)$ctx['subject']['id'], true);
    };
    if ($transaction !== null) return automation_approval_guarded_locked($transaction, 'automation', $id, $enable);
    return automation_approval_guarded('automation', $id, $enable, true);
}

/** Recent automation firings (self-heal activity log), joined for display. Tolerant of a pre-migration DB. */
function automation_recent_runs(int $limit = 30): array
{
    $limit = max(1, min(200, $limit));
    try {
        $st = tenant_prepare(db(),
            "SELECT ar.created_at, ar.alert_id, ar.job_id,
                    a.name AS automation_name,
                    COALESCE(NULLIF(ag.display_name,''), ag.hostname) AS device,
                    al.rule_key, al.severity,
                    j.status AS job_status
               FROM automation_runs ar
               JOIN automations a  ON a.id  = ar.automation_id AND a.tenant_id = ?
               LEFT JOIN agents  ag ON ag.id = ar.agent_id
               LEFT JOIN alerts  al ON al.id = ar.alert_id
               LEFT JOIN jobs    j  ON j.id  = ar.job_id
              ORDER BY ar.id DESC LIMIT $limit"
        );
        $st->execute([tenant_require()]);
        return $st->fetchAll();
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no runs"
    catch (Throwable $e) { return []; }
}

/**
 * Match severity and scope against an already-locked agent snapshot.  The v2 dispatcher uses this
 * after locking the current endpoint row so an earlier cache entry cannot authorize a repair after
 * the endpoint moves between client/site/group scopes.
 */
function automation_matches_agent_snapshot(array $a, array $al, array $agent): bool
{
    if ((int)($agent['id'] ?? 0) !== (int)($al['agent_id'] ?? 0)) return false;
    if (($a['match_severity'] ?? 'any') !== 'any'
        && (string)($al['severity'] ?? '') !== (string)$a['match_severity']) return false;

    $type = (string)($a['scope_type'] ?? '');
    if ($type === 'global') return true;
    $scopeId = isset($a['scope_id']) ? (int)$a['scope_id'] : 0;
    if ($scopeId <= 0) return false;
    if ($type === 'device') return (int)$agent['id'] === $scopeId;
    $column = ['client' => 'client_id', 'site' => 'site_id', 'group' => 'group_id'][$type] ?? null;
    return $column !== null && (int)($agent[$column] ?? 0) === $scopeId;
}

/** Does automation $a apply to open alert $al (rule substring + severity + the alert agent's scope)? */
function automation_matches(array $a, array $al): bool
{
    // What to do about a threat Bitdefender found is for a person to decide, also where an automation matches every alert.
    if (str_starts_with((string)$al['rule_key'], 'bitdefender_threat:')) return false;
    $rule = (string)$a['match_rule'];
    if ($rule !== '' && stripos((string)$al['rule_key'], $rule) === false) return false;
    if ($a['match_severity'] !== 'any' && (string)$al['severity'] !== (string)$a['match_severity']) return false;

    $type = (string)$a['scope_type'];
    if ($type === 'global') return true;
    $aid = (int)$al['agent_id'];
    $sid = $a['scope_id'] !== null ? (int)$a['scope_id'] : 0;
    if ($type === 'device') return $aid === $sid;

    static $cache = [];
    $ck = tenant_effective() . ':' . $aid;   // Slice B: wrong-bind = miss, never a poisoned hit
    if (!isset($cache[$ck])) {
        $st = db()->prepare('SELECT client_id, site_id, group_id FROM agents WHERE id=?');
        $st->execute([$aid]);
        $cache[$ck] = $st->fetch() ?: [];
    }
    $ag = $cache[$ck];
    $col = ['client' => 'client_id', 'site' => 'site_id', 'group' => 'group_id'][$type] ?? null;
    return $col !== null && (int)($ag[$col] ?? 0) === $sid;
}

/**
 * Ready-to-add self-healing playbook scripts (admin one-click "Add to library"). Concrete + safe
 * remediations; the admin then wires an automation (e.g. clear_temp on a disk_free/disk_pct alert).
 */
function automation_playbook_templates(): array
{
    return [
        ['key' => 'clear_temp', 'name' => 'Clear temporary files', 'language' => 'powershell',
         'desc' => 'Deletes %TEMP% and C:\\Windows\\Temp contents to reclaim disk. Self-heal for low-disk alerts.',
         'body' => "Get-ChildItem -Path \$env:TEMP,'C:\\Windows\\Temp' -Recurse -Force -ErrorAction SilentlyContinue | " .
                   "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue\nWrite-Output 'Temp files cleared.'"],
        ['key' => 'flush_dns', 'name' => 'Flush DNS cache', 'language' => 'powershell',
         'desc' => 'Clears the DNS resolver cache. Self-heal for name-resolution problems.',
         'body' => "Clear-DnsClientCache\nWrite-Output 'DNS cache flushed.'"],
        ['key' => 'restart_spooler', 'name' => 'Restart Print Spooler', 'language' => 'powershell',
         'desc' => 'Restarts the Print Spooler service (example service self-heal).',
         'body' => "Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue\nWrite-Output 'Print Spooler restarted.'"],
    ];
}

/** Required human risk declaration for the three legacy one-click playbooks. */
function automation_playbook_risk_level(string $key): ?string
{
    return [
        'clear_temp' => 'medium',
        'flush_dns' => 'low',
        'restart_spooler' => 'medium',
    ][$key] ?? null;
}
