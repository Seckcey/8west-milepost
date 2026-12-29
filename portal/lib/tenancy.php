<?php
/**
 * Milepost — Phase 7 / T-1: the tenancy scoping seam.
 *
 * Design: docs/PHASE_7_T0_TENANCY_DECISIONS.md §5. Rollout: docs/PHASE_7_MULTITENANCY_ROLLOUT_PLAN.md.
 *
 * WHY THIS EXISTS. Milepost is single-tenant today and multi-MSP tomorrow. There are ~177 SQL
 * references to tenant-scoped tables across the portal. A single missing tenant predicate is a
 * cross-tenant disclosure that FAILS SILENTLY — the page renders, the query succeeds, the numbers
 * simply include rows they should not — and it is not recoverable by a rollback, because once data
 * has been shown to the wrong tenant it has been shown. Correctness therefore must NOT depend on 79
 * files each being right forever, including every file written after this project ends.
 *
 * So: one seam, a closed-world guard that fails the build outside it, and fail-closed on absence.
 *
 * BUILT WHILE EXACTLY ONE TENANT EXISTS, deliberately. A mistake today has zero blast radius —
 * there is no second tenant's data to leak — and that condition will never be true again.
 *
 * HOW SCOPING ACTUALLY WORKS (decided in T-7, 2026-08-10 — revising the T-1 sketch). T-1 routed
 * every scoped statement through here while there was no `tenant_id` column; T-2 added the columns;
 * the T-1 sketch then had this one function rewrite the SQL to inject the predicate. That rewriting
 * design was REJECTED: a central rewriter that is subtly wrong about OR precedence, aliases, UNION
 * branches, subqueries or positional-parameter order fails OPEN — every call site looks protected
 * while queries return other tenants' rows — and being right about all of that for arbitrary SQL is
 * parser-grade work. Instead the predicate is EXPLICIT in every call site's SQL, reviewed like any
 * other code, and this seam VERIFIES rather than rewrites: a scoped statement that does not carry a
 * tenant predicate for every scoped table it touches is refused before the driver is touched
 * (tenant_sql_predicate_gaps), exactly as a statement with no resolved tenant is. Wrongness in the
 * verifier fails CLOSED — a refused correct statement, loud — never open. The repository guard
 * (tests/repo/tenancy_predicates.test.js) enforces the same property at build time, and the
 * executed two-tenant suite (portal/tests/tenancy_db_test.php) proves the semantics against a real
 * MySQL with two tenants present. Correctness therefore still does not depend on 79 files being
 * right forever: a file that is wrong cannot build, and its statement cannot run.
 */
declare(strict_types=1);
require_once __DIR__ . '/bootstrap.php';

/** The one tenant that exists today (8 West). T-2 replaces this with real rows in `tenants`. */
const MP_SINGLE_TENANT_ID = 1;

/** The platform-owned destination for endpoints reclaimed from a suspended or closed MSP. */
const MP_HOUSE_RECLAIM_CLIENT_NAME = '8 West Reclaimed Devices';
const MP_HOUSE_RECLAIM_CLIENT_NOTE = 'SYSTEM RESERVED: tenant lifecycle reclaim destination; do not rename or delete.';

/** Raised when a scoped statement is attempted with no tenant in scope. Fail closed, loudly. */
class TenantScopeMissing extends RuntimeException {}

/** Raised when a statement touching NO scoped table is routed through the seam (see tenant_query). */
class TenantNotScoped extends LogicException {}

/** Raised when a bind is nonsensical, or conflicts with a bind already in force. */
class TenantBindInvalid extends LogicException {}

/** Raised when an explicitly configured tenancy mode is malformed or unknown. */
class TenantModeInvalid extends RuntimeException {}

/** Raised when the configured mode cannot safely represent the live tenant registry. */
class TenantModeSchemaMismatch extends TenantModeInvalid {}

/** Raised when a tenant lifecycle transition cannot be completed without breaking ownership. */
class TenantLifecycleInvalid extends RuntimeException {}

/**
 * Raised when a scoped statement reaches the seam WITHOUT a visible tenant predicate for every
 * scoped table it touches (T-7). Extends TenantNotScoped DELIBERATELY: the tolerant catch blocks
 * that T-3 taught to re-throw the seam's refusals name TenantScopeMissing and TenantNotScoped —
 * a new root class would be swallowed by every one of them into a wrong-but-plausible default.
 */
class TenantPredicateMissing extends TenantNotScoped {}

/**
 * Holder for the bound tenant.
 *
 * A PRIVATE static on a final class, deliberately. NOT $GLOBALS — a global is writable from any file
 * without ever calling tenant_bind(), which would make every textual guard around binding
 * unenforceable at a stroke. NOT $_SESSION — a persisted bind is standing cross-tenant access that
 * survives logout, which is exactly the shape T-0 §2.2 rejected, arrived at by an implementation
 * detail rather than a decision.
 */
final class MpTenantBinding
{
    private static ?int $bound = null;
    public static function get(): ?int { return self::$bound; }
    public static function set(?int $id): void { self::$bound = $id; }
}

/**
 * The closed world: tables whose rows belong to exactly one tenant. Code-defined on purpose — the
 * repository guard reads this list, so adding a table here immediately extends the guard's reach.
 *
 * Deliberately ABSENT:
 *   - `service_nonces` — random anti-replay tokens. They describe nobody, so partitioning them per
 *     tenant would add a failure mode (a replay slipping a boundary) for no confidentiality benefit.
 *   - `tenant_provision_requests` — the global control-plane identity ledger beside `tenants`, not
 *     tenant-owned application data. Its cross-registry reads/writes live behind the provisioning
 *     receiver; tenant-facing onboarding may ask only whether its own bound tenant has a receipt.
 *   - `script_community_publications` and `script_community_withdrawals` — global sharing
 *     control-plane records. A publication is intentionally visible across tenant boundaries, while
 *     ownership and visibility are enforced by the closed script-community store. No ordinary tenant
 *     query may treat either table as tenant-owned application data or compose its own access policy.
 *   - every table carrying `agent_id` or `client_id` (agents, jobs, alerts, inventory, audit_log,
 *     the metric tables, …). They reach a tenant through their parent, so the seam scopes them via
 *     the join. A second `tenant_id` on those would be a copy of the parent's value that can
 *     disagree with it — two sources of truth, which is the bug, not the fix.
 *
 *     TWO EXCEPTIONS TO THAT ARGUMENT carry a tenant_id COLUMN since T-2 (founder rulings R3/R6,
 *     2026-08-09) while staying OUT of this list: `agents`, because a device's owner must be
 *     re-assignable and must survive the client row it would otherwise inherit through
 *     (fk_agents_client is ON DELETE SET NULL — the parent can vanish), and `audit_log`, because it
 *     demonstrably cannot inherit at all (measured: 8,048 of 9,904 production rows carry neither
 *     user_id nor agent_id; audit() stamps the value at write time instead). They stay out of this
 *     list for now because listing a table here extends the closed world to every raw read of it in
 *     the tree — that re-baselining belongs to the slice that migrates those READ paths, not to the
 *     schema change that added the columns.
 *
 * `scripts` and `tool_actions` are shared catalogues with tenant-owned rows (T-0 §3.4): a NULL
 * tenant means "ships with the product", a value means "owned by that tenant". They are listed here
 * because reading them still requires knowing who is asking.
 *
 * `tenant_settings` (Slice B, 2026-08-09) is per-tenant configuration — alert recipients first,
 * room for later keys. Listed BEFORE the table exists (the T-6 migration creates it) on purpose:
 * the vocabulary is a closed world, not a schema probe, and pre-listing it means no raw read of
 * the table can ever ship, not even in the window between this slice and the migration.
 * `onboarding_tutorial_state` follows the same rule: it is presentation-only but still belongs to
 * one exact tenant and user, so every read and write must pass through this seam.
 */
function tenant_scoped_tables(): array
{
    return [
        'agent_auto_updates',
        'ai_actions',
        'ai_spend_ledger',
        'ai_staff_caps',
        'ai_staff_member_events',
        'ai_staff_members',
        'ai_supervisor_actions',
        'ai_supervisor_digests',
        'ai_supervisor_reviews',
        'ai_supervisor_samples',
        'alert_deliveries',
        'alert_ignores',
        'alert_workflows',
        'android_device_operations',
        'android_devices',
        'android_enrollment_sessions',
        'android_enterprise_mappings',
        'android_enterprise_signups',
        'android_policy_revisions',
        'android_security_alerts',
        'assistant_approval_routing',
        'automation_approval_decisions',
        'automation_standing_policy',
        'automation_standing_policy_history',
        'automations',
        'bitdefender_actions',
        'bitdefender_agent_work',
        'bitdefender_client_protection',
        'bitdefender_customer_deployments',
        'bitdefender_deployment_events',
        'bitdefender_deployments',
        'bitdefender_install_exchanges',
        'bitdefender_match_decisions',
        'bitdefender_match_reviews',
        'bitdefender_saved_software',
        'bitdefender_saved_status',
        'business_customer_signups',
        'central_device_accounts',
        'client_autonomy_consents',
        'client_autonomy_policies',
        'clients',
        'computer_rename_secrets',
        'customer_benefit_employee_attributions',
        'customer_benefit_owner_requests',
        'customer_benefit_protection_events',
        'customer_benefit_protection_intents',
        'customer_device_access',
        'customer_device_operations',
        'customer_physical_binding_aliases',
        'customer_physical_bindings',
        'customer_physical_observations',
        'customer_portal_enrollments',
        'customer_protection_replacement_events',
        'customer_protection_replacement_heads',
        'customer_protection_replacement_step_events',
        'customer_protection_replacement_steps',
        'customer_protection_replacements',
        'customer_security_agent_locks',
        'customer_security_installations',
        'customer_security_order_association_assertions',
        'customer_security_order_associations',
        'customer_security_orders',
        'customer_subject_access',
        'customer_subject_access_events',
        'desktop_interactive_actions',
        'desktop_interactive_events',
        'desktop_interactive_sessions',
        'endpoint_shell_actions',
        'endpoint_shell_preferences',
        'endpoint_shell_presence',
        'file_transfers',
        'frontera_attempts',
        'frontera_health',
        'frontera_offer_stops',
        'frontera_offers',
        'frontera_switches',
        'help_article_votes',
        'help_gap_questions',
        'help_health_marks',
        'maintenance_windows',
        'managed_customer_identity_bindings',
        'managed_customer_identity_outbox',
        'managed_customer_outbox',
        'native_job_requests',
        'native_telemetry_latest',
        'network_alert_deliveries',
        'network_alert_policies',
        'network_alerts',
        'network_collectors',
        'network_credential_receipts',
        'network_credential_tests',
        'network_credentials',
        'network_device_addresses',
        'network_device_metric_rollups',
        'network_device_metric_samples',
        'network_device_poll_state',
        'network_devices',
        'network_interface_metric_rollups',
        'network_interface_metric_samples',
        'network_interface_runs',
        'network_interfaces',
        'network_lldp_neighbors',
        'network_lldp_runs',
        'network_map_edits',
        'network_map_nodes',
        'network_maps',
        'network_poll_run_targets',
        'network_poll_runs',
        'network_rule_alerts',
        'network_rule_deliveries',
        'network_rule_policies',
        'network_rule_states',
        'network_scan_consents',
        'network_scan_profiles',
        'network_scan_runs',
        'onboarding_tutorial_state',
        'patch_rollout_schedules',
        'patch_rollouts',
        'policies',
        'policy_assignments',
        'repair_executions',
        'repair_reconciliations',
        'script_run_targets',
        'script_runs',
        'script_schedules',
        'scripts',
        'software_licenses',
        'suite_managed_providers',
        'svc_outbox',
        'tenant_settings',
        'tool_actions',
        'unifi_account_site_maps',
        'unifi_accounts',
        'unifi_connections',
        'users',
        /* Phase 6.3: the diagnostics session row is tenant-owned and scoped here.
           westy_diag_probes is deliberately ABSENT: it carries no tenant_id column (the §5 schema,
           verbatim) and inherits tenancy through its session row — the same T-0 §3.1 doctrine that
           keeps jobs/alerts inheriting through agents. Registering it would demand a tenant_id
           predicate the column cannot satisfy, making the table unwritable through the seam and
           unbuildable raw; probe rows are only ever reached after a tenant-scoped session fetch
           (portal/lib/westy_diag.php). */
        'westy_alert_queue_items',
        'westy_alert_queues',
        'westy_alert_workflows',
        'westy_automatic_intake',
        'westy_automatic_queue_origins',
        'westy_case_log_entries',
        'westy_case_log_outbox',
        'westy_device_cleanup_stops',
        'westy_device_contacts',
        'westy_diag_sessions',
        'westy_failure_outbox',
        'westy_hardware_deliveries',
        'westy_hardware_findings',
        'westy_hardware_issues',
        'westy_lesson_case_marks',
        'westy_lessons',
        'westy_memory_tests',
        'westy_provider_health',
        'westy_queue_approvals',
        'westy_recipe_overrides',
        'westy_recipe_requests',
        'westy_repair_attempts',
        'westy_runbook_recalls',
        'westy_runbook_sources',
        'westy_runbooks',
        'westy_tenant_policies',
        'westy_tenant_sponsors',
        'westy_threat_diagnoses',
    ];
}

/**
 * Which tenant-scoped tables a SQL statement touches (PURE; sorted, unique, possibly empty).
 *
 * Used by the seam to refuse an unscoped statement, and by the repository guard to find raw SQL that
 * never reached the seam. Matching is on the table position of FROM / JOIN / INTO / UPDATE, so a
 * scoped NAME used as a column or inside a string is not a match — `SELECT users FROM agents` reads
 * the agents table, and mistaking it for the users table would make the guard cry wolf until someone
 * switched it off.
 */
function tenant_sql_scoped_tables(string $sql): array
{
    if ($sql === '') return [];
    // Strip single-quoted literals first: a table name mentioned inside a string is prose, not SQL.
    $stripped = preg_replace("/'(?:[^'\\\\]|\\\\.)*'/", "''", $sql);
    if ($stripped === null) $stripped = $sql;   // pathological pattern — fall back to the raw text

    $scoped = tenant_scoped_tables();
    $hits = [];
    if (preg_match_all('/\b(?:FROM|JOIN|INTO|UPDATE)\s+`?([A-Za-z_][A-Za-z0-9_]*)`?/i', $stripped, $m)) {
        foreach ($m[1] as $name) {
            $name = strtolower($name);
            if (in_array($name, $scoped, true) && !in_array($name, $hits, true)) $hits[] = $name;
        }
    }
    sort($hits);
    return $hits;
}

/* ══ Phase 7 / T-7: the predicate verifier ════════════════════════════════════════════════════════
 *
 * The seam VERIFIES that every scoped statement carries its tenant predicate; it never rewrites SQL.
 * Rationale in the file header. The three functions below are PURE and are mirrored VERBATIM in
 * tests/repo/tenancy_predicates.test.js — if the semantics here change, change them there in the
 * same commit, or the build-time and runtime views of "scoped" drift apart.
 */

/**
 * Words that can legally follow a table name without being its alias. Without this list,
 * `FROM clients WHERE …` would read WHERE as an alias and the verifier would demand
 * `WHERE.tenant_id` — refusing every unaliased statement that has a WHERE clause.
 */
const MP_SQL_NOT_AN_ALIAS = [
    'AS', 'WHERE', 'SET', 'ON', 'JOIN', 'INNER', 'LEFT', 'RIGHT', 'CROSS', 'OUTER',
    'STRAIGHT_JOIN', 'NATURAL', 'ORDER', 'GROUP', 'HAVING', 'LIMIT', 'UNION', 'VALUES', 'SELECT',
    'USING', 'FOR', 'LOCK', 'IGNORE', 'PARTITION', 'USE', 'FORCE', 'AND', 'OR', 'NOT', 'WHEN',
    'THEN', 'ELSE', 'END', 'DUPLICATE', 'KEY', 'RETURNING',
];

/** Strip single- AND double-quoted literals: predicate tokens inside strings are prose, not scope. */
function mp_sql_strip_literals(string $sql): string
{
    $out = preg_replace("/'(?:[^'\\\\]|\\\\.)*'/", "''", $sql);
    if ($out === null) $out = $sql;
    $out2 = preg_replace('/"(?:[^"\\\\]|\\\\.)*"/', '""', $out);
    return $out2 === null ? $out : $out2;
}

/**
 * Scoped-table OCCURRENCES in a statement, each with the alias in force (PURE).
 *
 * The unit is the occurrence, not the table: `users u` in the outer query and `users u2` in a
 * subquery are two scopes, and a UNION reads a table once per branch — each needs its own
 * predicate, which is why the verifier COUNTS rather than merely detects. Matching is the same
 * FROM/JOIN/INTO/UPDATE table position as tenant_sql_scoped_tables(); the token after the table
 * name is its alias unless it is SQL vocabulary (MP_SQL_NOT_AN_ALIAS).
 *
 * Returns a list of ['table' => string, 'alias' => ?string, 'kind' => 'insert'|'ref'].
 */
function tenant_sql_scoped_occurrences(string $sql): array
{
    if ($sql === '') return [];
    $stripped = mp_sql_strip_literals($sql);
    $scoped = tenant_scoped_tables();
    $out = [];
    if (preg_match_all('/\b(FROM|JOIN|INTO|UPDATE)\s+`?([A-Za-z_][A-Za-z0-9_]*)`?(?:[ \t\r\n]+(?:AS[ \t\r\n]+)?`?([A-Za-z_][A-Za-z0-9_]*)`?)?/i',
                       $stripped, $m, PREG_SET_ORDER)) {
        foreach ($m as $hit) {
            $tbl = strtolower($hit[2]);
            if (!in_array($tbl, $scoped, true)) continue;
            $alias = $hit[3] ?? '';
            if ($alias !== '' && in_array(strtoupper($alias), MP_SQL_NOT_AN_ALIAS, true)) $alias = '';
            $out[] = [
                'table' => $tbl,
                'alias' => $alias === '' ? null : $alias,
                'kind'  => strtoupper($hit[1]) === 'INTO' ? 'insert' : 'ref',
            ];
        }
    }
    return $out;
}

/**
 * THE T-7 VERIFIER: scoped-table occurrences with NO visible tenant predicate (PURE; [] = pass).
 *
 * This is deliberately a CHECKER, not a rewriter — the reasoning is in the file header. What is
 * verified, per occurrence:
 *
 *   - an INSERT must NAME `tenant_id` in its explicit column list (or SET clause). The column is
 *     NOT NULL DEFAULT 1, so an INSERT that omits it lands in tenant 1 silently — naming it is
 *     what makes the stamp reviewable, and an INSERT with no column list at all is refused;
 *   - every other occurrence needs its qualified `<alias-or-table>.tenant_id` token, counted at
 *     least as many times as that name is opened — a UNION's branches or a subquery re-opening
 *     the same alias each need their own predicate, and one token cannot serve two scopes;
 *   - a BARE `tenant_id` token is accepted only when the statement has exactly ONE scoped
 *     occurrence — with two, a bare token cannot say which table it scopes;
 *   - old-style comma joins (`FROM a, b`) are refused outright whenever the statement mentions a
 *     scoped name anywhere: the table after the comma is invisible to this scanner (and to the
 *     repository guard, which shares its grammar), so the shape cannot be verified — rewrite it
 *     as an explicit JOIN.
 *
 * TEXTUAL, BY DESIGN. This cannot prove the predicate sits in the right clause or is correctly
 * parenthesised against an OR — the executed two-tenant suite and code review own that. It proves
 * the cheaper, load-bearing property: ABSENCE IS IMPOSSIBLE. A verifier mistake is a refused
 * correct statement (loud, fixed by qualifying the predicate), never a silent cross-tenant read.
 */
function tenant_sql_predicate_gaps(string $sql): array
{
    $occ = tenant_sql_scoped_occurrences($sql);
    $stripped = mp_sql_strip_literals($sql);
    $scoped = tenant_scoped_tables();

    $commaJoin = preg_match(
        '/\bFROM[ \t\r\n]+`?[A-Za-z_][A-Za-z0-9_]*`?(?:[ \t\r\n]+(?:AS[ \t\r\n]+)?`?[A-Za-z_][A-Za-z0-9_]*`?)?[ \t\r\n]*,/i',
        $stripped) === 1;
    if ($commaJoin && preg_match('/\b(' . implode('|', $scoped) . ')\b/i', $stripped) === 1) {
        return ['comma-join (rewrite as explicit JOIN — tables after the comma cannot be verified)'];
    }
    if ($occ === []) return [];

    $gaps = [];
    $total = count($occ);
    $groups = [];
    foreach ($occ as $o) {
        if ($o['kind'] === 'insert') {
            $t = $o['table'];
            $named = preg_match('/\bINTO[ \t\r\n]+`?' . $t . '`?[ \t\r\n]*\(([^()]*)\)/i', $stripped, $mm) === 1
                     && preg_match('/\btenant_id\b/i', $mm[1]) === 1;
            if (!$named) {
                $named = preg_match('/\bINTO[ \t\r\n]+`?' . $t . '`?[ \t\r\n]+SET\b.*\btenant_id\b/is', $stripped) === 1;
            }
            if (!$named) $gaps[] = $t . ' (INSERT must name tenant_id in its column list)';
            continue;
        }
        $name = $o['alias'] ?? $o['table'];
        $groups[$name] = ($groups[$name] ?? 0) + 1;
    }
    foreach ($groups as $name => $needed) {
        $have = preg_match_all('/\b' . preg_quote((string)$name, '/') . '\.tenant_id\b/i', $stripped);
        if ($have >= $needed) continue;
        if ($total === 1 && preg_match('/(?<![A-Za-z0-9_.])tenant_id\b/i', $stripped) === 1) continue;
        $gaps[] = (string)$name;
    }
    return array_values(array_unique($gaps));
}

/**
 * Which tenancy model is in force: 'single' (today) or 'pool' (after the separately approved
 * activation release). An ABSENT tenancy block or an array with no `mode` key remains `single` for
 * backward compatibility with pre-Phase-7 configs. Once an operator explicitly supplies `mode`,
 * however, it must be the exact string `single` or `pool`: malformed/unknown values REFUSE instead
 * of silently becoming `single`.
 *
 * Why the distinction is load-bearing: after a second tenant exists, a typo that silently selects
 * single mode can re-enable the tenant-1 fallback and the claim-less service-channel tolerance.
 * Refusing an explicit typo is an outage that announces itself; guessing `single` is a quiet routing
 * change. The live registry assertion below also makes a deliberate pool -> single rollback refuse
 * after a second tenant row exists. The operator-facing preflight/rollback gates live in
 * docs/PHASE_7_POOL_ACTIVATION_READINESS.md.
 *
 * The optional PDO exists for executed tests and read-only preflight code. Normal callers omit it.
 * A hermetic fixture with no DB config exercises only the config parser; every real portal config
 * carries the DB block and therefore receives the live registry assertion.
 */
function tenant_mode(?PDO $pdo = null): string
{
    /** @var array<string, true> $validatedRuntimeModes */
    static $validatedRuntimeModes = [];

    $t = cfg('tenancy', null);
    if ($t === null || (is_array($t) && !array_key_exists('mode', $t))) {
        $mode = 'single';
    } else {
        $mode = is_array($t) ? ($t['mode'] ?? null) : null;
        if (!is_string($mode) || ($mode !== 'single' && $mode !== 'pool')) {
            // Never include the supplied value: config is a secret-bearing file, and even a nominally
            // harmless value has no place in an application log. The fixed reason is enough to diagnose.
            error_log('[milepost] MP_TENANCY_MODE_INVALID refusing explicit tenancy mode');
            throw new TenantModeInvalid('explicit tenancy.mode must be exactly single or pool');
        }
    }

    // DB-free fixtures deliberately test the parser in isolation. A production config always has a
    // DB block; skipping here cannot make a real request usable because db() itself also requires it.
    //
    // Ordinary request-time callers share one validated result. tenant_mode($pdo), however, is the
    // explicit read-through used by preflight and executed tests while they change registry state;
    // it intentionally NEVER consults or fills this cache.
    if ($pdo !== null || is_array(cfg('db', null))) {
        try {
            $modePdo = $pdo ?? db();
        } catch (Throwable $e) {
            error_log('[milepost] MP_TENANCY_MODE_SCHEMA_MISMATCH refusing runtime tenancy mode');
            throw new TenantModeSchemaMismatch('tenancy mode is incompatible with the tenant registry');
        }

        $runtimeCacheKey = null;
        if ($pdo === null) {
            $runtimeCacheKey = spl_object_id($modePdo) . ':' . $mode;
            if (isset($validatedRuntimeModes[$runtimeCacheKey])) return $mode;
        }

        mp_assert_tenancy_mode_schema($mode, $modePdo);
        if ($runtimeCacheKey !== null) $validatedRuntimeModes[$runtimeCacheKey] = true;
    }
    return $mode;
}

/**
 * Runtime mode/schema invariant.
 *
 * - Before T-2, an absent `tenants` table is compatible only with legacy `single` mode.
 * - With T-2 present, the house row must always be id=1 / slug=8west / active.
 * - `single` is safe only while that house row is the registry's ONLY row. Any second row — even a
 *   suspended or closed one — means tenant-stamped data may exist, so collapsing resolution back to
 *   tenant 1 is forbidden.
 * - `pool` requires the registry and the valid house anchor.
 *
 * No supplied config, DB error text, slug, or customer value is logged. Operators get a fixed marker;
 * the exception remains deliberately generic at the HTTP boundary.
 */
function mp_assert_tenancy_mode_schema(string $mode, PDO $pdo): void
{
    try {
        $rows = $pdo->query('SELECT id, slug, status FROM tenants ORDER BY id LIMIT 2')->fetchAll();
    } catch (Throwable $e) {
        $driverCode = $e instanceof PDOException && is_array($e->errorInfo ?? null)
            ? (int)($e->errorInfo[1] ?? 0) : 0;
        $missingRegistry = $e instanceof PDOException
            && ($e->getCode() === '42S02' || $driverCode === 1146);
        if ($missingRegistry && $mode === 'single') return;

        error_log('[milepost] MP_TENANCY_MODE_SCHEMA_MISMATCH refusing runtime tenancy mode');
        throw new TenantModeSchemaMismatch('tenancy mode is incompatible with the tenant registry');
    }

    $houseOk = count($rows) >= 1
        && (int)($rows[0]['id'] ?? 0) === MP_SINGLE_TENANT_ID
        && (string)($rows[0]['slug'] ?? '') === '8west'
        && (string)($rows[0]['status'] ?? '') === 'active';
    $singleOk = $houseOk && count($rows) === 1;
    if (!$houseOk || ($mode === 'single' && !$singleOk)) {
        error_log('[milepost] MP_TENANCY_MODE_SCHEMA_MISMATCH refusing runtime tenancy mode');
        throw new TenantModeSchemaMismatch('tenancy mode is incompatible with the tenant registry');
    }
}

/**
 * Resolve the acting tenant from a user row (PURE). Null means "no tenant", which the seam turns
 * into a refusal.
 *
 * In 'single' mode a logged-in user with no `tenant_id` resolves to the one tenant that exists —
 * today's users table has no such column, and this is what keeps behaviour byte-identical during
 * T-1. That fallback MUST NOT survive into 'pool' mode: there, a user without a tenant is a bug,
 * and answering "tenant 1" would silently disclose 8 West's data to them.
 */
function tenant_resolve(?array $user, string $mode): ?int
{
    if ($user === null) return null;
    if ($mode !== 'single' && $mode !== 'pool') return null;   // unknown mode: refuse everything

    if (array_key_exists('tenant_id', $user)) {
        $raw = $user['tenant_id'];
        if (!is_int($raw) && !(is_string($raw) && preg_match('/^\d+$/', $raw))) return null;
        $id = (int)$raw;
        return $id > 0 ? $id : null;
    }
    return $mode === 'single' ? MP_SINGLE_TENANT_ID : null;
}

/**
 * The acting tenant for this request, or null. Reads the session user via auth.php's current_user()
 * when that is loaded; the function-exists check keeps this lib hermetically testable and mirrors
 * how the rest of portal/lib avoids hard-wiring the auth layer.
 */
function tenant_current(): ?int
{
    $user = function_exists('current_user') ? current_user() : null;
    return tenant_resolve(is_array($user) ? $user : null, tenant_mode());
}

/** The acting tenant, or refuse. Use where a caller genuinely cannot proceed without one. */
function tenant_require(): int
{
    $id = tenant_effective();
    if ($id === null) throw new TenantScopeMissing('no tenant in scope');
    return $id;
}

/**
 * THE SEAM. Every read and write against a tenant-scoped table goes through here.
 *
 * Refuses — before touching the database — when no tenant is in scope. That refusal is the whole
 * point: a forgotten scope must yield an empty screen (loud, obvious, reported in minutes) rather
 * than everyone's data (silent, invisible, indefinite).
 *
 * It also refuses a statement that touches NO scoped table. That is not pedantry: the guard treats
 * "went through the seam" as evidence a statement is scoped, so letting unscoped SQL through here
 * would launder it and make the evidence worthless.
 *
 * @param ?int $tenantId Explicit tenant, or null to resolve from the session. Passing an explicit id
 *                       is for callers that already resolved one (and for tests); it never widens
 *                       scope, because T-2's predicate is built from whatever value lands here.
 */
function tenant_query(PDO $pdo, string $sql, array $params = [], ?int $tenantId = null): PDOStatement
{
    $st = tenant_prepare($pdo, $sql, $tenantId);
    $st->execute($params);
    return $st;
}

/**
 * The same gate, returning the statement UNEXECUTED.
 *
 * Exists because most call sites are `$st = db()->prepare($sql); … $st->execute($p);` — two
 * statements, often far apart, sometimes with the execute inside a loop or a conditional. Folding
 * those into tenant_query() by hand across 146 sites is exactly where a migration introduces its
 * bugs. With this, each one is a single-token change that cannot alter control flow, and the
 * refusal still happens before the driver is touched.
 */
function tenant_prepare(PDO $pdo, string $sql, ?int $tenantId = null): PDOStatement
{
    $touches = tenant_sql_scoped_tables($sql);
    if ($touches === []) {
        throw new TenantNotScoped('the tenancy seam received a statement touching no tenant-scoped table');
    }
    $tenantId = $tenantId ?? tenant_effective();
    if ($tenantId === null || $tenantId <= 0) {
        // LOG BEFORE THROWING. Several libraries wrap their reads in a tolerant
        // `catch (Throwable) { return <default>; }` written for the pre-migration era, and those
        // would swallow this refusal into a wrong-but-plausible default — policy.php would hand back
        // DEFAULT POLICY FOR EVERY DEVICE with no exception, no log line and no empty screen. Until
        // each of those blocks learns to re-throw TenantScopeMissing, this line is the only evidence
        // the refusal ever happened.
        error_log('[milepost] MP_TENANCY_REFUSED no tenant in scope for: ' . implode(',', $touches));
        throw new TenantScopeMissing('refusing to run a scoped statement with no tenant: ' . implode(',', $touches));
    }

    // T-7: the tenant is resolved — now verify the statement actually USES one. Checked after the
    // resolution refusal on purpose: "no tenant at all" is the T-1 contract's primary refusal and
    // stays the reported cause when both conditions hold.
    $gaps = tenant_sql_predicate_gaps($sql);
    if ($gaps !== []) {
        // Same log-before-throw idiom as above, for the same reason: a tolerant catch upstream
        // must not be able to erase the only evidence this refusal ever happened.
        error_log('[milepost] MP_TENANCY_PREDICATE_MISSING for: ' . implode(', ', $gaps));
        throw new TenantPredicateMissing(
            'refusing a scoped statement with no tenant predicate for: ' . implode(', ', $gaps));
    }

    // T-7 (2026-08-10): the predicate is EXPLICIT in every call site's SQL — the checks above have
    // refused any statement that omits one, and any statement with no resolved tenant. Preparing
    // the statement unmodified is correct because the SQL is already scoped, not because scoping
    // is pending. (The T-1-era comment that stood here described injection work that was scheduled
    // for T-2 and superseded by the T-7 verify-don't-rewrite decision — see the file header.)
    return $pdo->prepare($sql);
}

/**
 * Bind exactly ONE tenant for this process/request. Never widens.
 *
 * `int`, not `?int`, and no default: there must be no SYNTAX for "bind nothing" or "bind whatever".
 * A nullable parameter is how the ambient default gets in. There is deliberately no array or
 * variadic form either — tenant_bind(array $ids) is "bind all tenants" wearing a plural. Work that
 * spans tenants LOOPS, which keeps every individual statement scoped to one.
 *
 * Re-binding a DIFFERENT tenant throws rather than stacking. A stack lets an unbalanced inner unbind
 * silently restore an outer scope; refusing means a stray inner unbind leaves the outer work
 * UNBOUND, which fails closed loudly at the seam instead of running under the wrong tenant silently.
 */
function tenant_bind(int $tenantId): void
{
    if ($tenantId <= 0) {
        throw new TenantBindInvalid('tenant_bind: the id must be positive — there is no "all" or "none"');
    }
    $current = MpTenantBinding::get();
    if ($current !== null && $current !== $tenantId) {
        throw new TenantBindInvalid('tenant_bind: tenant ' . $current . ' is already bound');
    }
    MpTenantBinding::set($tenantId);
}

/** Clear the bound tenant. Idempotent — unbinding nothing is a no-op, not an error. */
function tenant_unbind(): void
{
    MpTenantBinding::set(null);
}

/** Terminal and reservation entry points can open this scope before the optional AI library
 * is loaded. ai.php owns the tenant/revision keys. Nothing survives the outermost callback. */
function ai_tenant_context_memo_scope(?callable $run=null):mixed
{
    static $active=null;
    if($run===null)return $active;
    $previous=$active;$active=new ArrayObject();
    try{return $run();}finally{$active=$previous;}
}

/** The bound tenant, or null. Read-only introspection for the seam, tests and audit. */
function tenant_bound(): ?int
{
    return MpTenantBinding::get();
}

/**
 * Safety metadata for a device CURRENTLY owned by the bound tenant, never job data.
 * Execution receipts retain their original tenant after reassignment. The new device
 * owner must still honor that fence without being able to read the prior customer's
 * script, result, identity or receipt. Keep this exceptional lineage join in the
 * tenancy boundary and return only existence. A locking read rejects stale snapshots.
 */
function tenant_device_has_execution_fence(PDO $pdo, int $agentId): bool
{
    $tenantId=tenant_require();
    $q=$pdo->prepare('SELECT 1 FROM repair_executions r
        JOIN agents a ON a.id=r.agent_id
        WHERE a.id=? AND a.tenant_id=? LIMIT 1 FOR UPDATE');
    $q->execute([$agentId,$tenantId]);
    return $q->fetchColumn()!==false;
}

/** Current device ownership permits only a yes/no check of a prior tenant's live lease.
 * Keep expired history and all prior tenant data private; callers never receive a receipt.
 */
function tenant_device_has_foreign_live_execution(PDO $pdo,int $agentId,bool $lock=true): bool
{
    if($lock&&!$pdo->inTransaction())throw new LogicException('Device lease inspection requires a transaction');
    $tenantId=tenant_require();
    $q=$pdo->prepare("SELECT 1 FROM repair_executions r
        JOIN agents a ON a.id=r.agent_id
        JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id
        WHERE a.id=? AND a.tenant_id=? AND a.is_archived=0 AND r.tenant_id<>a.tenant_id
        AND r.expires_at>UTC_TIMESTAMP() AND (r.refused_at IS NULL OR r.delivered_at IS NOT NULL)
        AND (j.status NOT IN ('done','error') OR j.exit_code IS NULL) LIMIT 1".($lock?' FOR UPDATE':''));
    $q->execute([$agentId,$tenantId]);
    return $q->fetchColumn()!==false;
}

/** Observe only an unexpired native owner of the current device; never expose its row. */
function tenant_device_has_foreign_active_native(PDO $pdo,int $agentId,bool $lock=true): bool
{
    if($lock&&!$pdo->inTransaction())throw new LogicException('Native ownership inspection requires a transaction');
    $tenantId=tenant_require();
    $q=$pdo->prepare("SELECT 1 FROM endpoint_shell_actions n JOIN agents a ON a.id=n.agent_id
        WHERE a.id=? AND a.tenant_id=? AND a.is_archived=0 AND n.tenant_id<>a.tenant_id
        AND n.state IN ('queued','claimed','running') AND n.expires_at>UTC_TIMESTAMP() LIMIT 1".($lock?' FOR UPDATE':''));
    $q->execute([$agentId,$tenantId]);
    return $q->fetchColumn()!==false;
}

/** A job belongs to its current device. A previous tenant's receipt still excludes
 * it from manual review. Return only existence, never the earlier owner's data. */
function tenant_device_job_has_receipt(PDO $pdo, int $agentId, int $jobId, bool $lock, bool $includeArchived = false): bool
{
    $q=$pdo->prepare('SELECT 1 FROM agents a JOIN jobs j ON j.agent_id=a.id
        JOIN repair_executions r ON r.job_id=j.id
        WHERE a.tenant_id=? AND a.id=? AND j.id=?'.($includeArchived?'':' AND a.is_archived=0').' LIMIT 1'.($lock?' FOR UPDATE':''));
    $q->execute([tenant_require(),$agentId,$jobId]);
    return $q->fetchColumn()!==false;
}

/** Only return current tenant jobs. A link from any owner excludes its globally unique job,
 * including after a computer changes tenants. No linked record is projected or locked. */
function tenant_stale_queue_jobs(PDO $pdo, array $tables, int $limit, ?int $agentId = null, array $ids = [], int $after = 0): array
{
    $params = [tenant_require()];
    $filter = $lock = '';
    $skip = [];
    if ($agentId !== null) {
        if (!$ids) return [];
        $marks = implode(',', array_fill(0, count($ids), '?'));
        $filter = " AND j.agent_id=? AND j.id IN ($marks)";
        $params = [...$params, $agentId, ...$ids];
        $lock = ' FOR UPDATE OF j';
    } else {
        $filter = ' AND j.id>?';
        $params[] = $after;
        // Discovery only. The write path locks and checks the actual receipt after all jobs.
        if (isset($tables['repair_executions'])) {
            $skip[] = 'EXISTS (SELECT 1 FROM repair_executions r WHERE r.job_id=j.id
                AND (r.tenant_id<>a.tenant_id OR r.agent_id<>a.id OR r.delivered_at IS NOT NULL
                    OR (r.refused_at IS NULL AND r.expires_at>UTC_TIMESTAMP())))';
        }
    }
    foreach (['agent_auto_updates', 'customer_security_installations', 'endpoint_shell_actions',
              'customer_benefit_protection_intents'] as $table) {
        if (isset($tables[$table])) $filter .= " AND NOT EXISTS (SELECT 1 FROM $table link WHERE link.job_id=j.id)";
    }
    if (isset($tables['lan_install_targets'])) {
        $skip[] = "EXISTS (SELECT 1 FROM lan_install_targets t
            LEFT JOIN clients c ON c.id=t.client_id
            WHERE t.job_id=j.id AND NOT (c.tenant_id <=> a.tenant_id))";
    }
    if (isset($tables['tool_invocations'])) {
        $skip[] = "EXISTS (SELECT 1 FROM tool_invocations i
            LEFT JOIN users u ON u.id=i.approved_by
            LEFT JOIN tool_actions t ON t.id=i.action_id
            WHERE i.job_id=j.id AND (i.agent_id<>a.id OR (i.approved_by IS NOT NULL AND NOT (u.tenant_id <=> a.tenant_id))
                OR t.id IS NULL OR t.tenant_id<>a.tenant_id))";
    }
    $skipped = $skip ? implode(' OR ', $skip) : '0';
    $days = REPAIR_EXECUTION_QUEUE_MAX_DAYS;
    $q = $pdo->prepare(script_runs_legacy_sql($pdo, "SELECT j.id,j.agent_id,j.job_type,($skipped) AS skip_job FROM jobs j
        JOIN agents a ON a.id=j.agent_id WHERE a.tenant_id=? AND j.status='queued' AND j.picked_at IS NULL
        AND j.created_at<=UTC_TIMESTAMP()-INTERVAL $days DAY
        AND j.job_type NOT IN ('file_push','file_pull')
        AND j.job_type NOT IN ('host_isolate','host_isolate_lift')
        $filter/*script_run_legacy*/ ORDER BY j.id LIMIT ? $lock", 'j'));
    foreach ([...$params, $limit] as $i => $value) $q->bindValue($i + 1, $value, PDO::PARAM_INT);
    $q->execute();
    return $q->fetchAll(PDO::FETCH_ASSOC);
}

/** Ordinary read for a single current computer, including archived computers and earlier claims. */
function tenant_device_prior_claims(PDO $pdo, int $agentId, array $jobIds): array
{
    if (!$jobIds) return [];
    $marks = implode(',', array_fill(0, count($jobIds), '?'));
    $q = $pdo->prepare("SELECT j.id FROM agents a JOIN jobs j ON j.agent_id=a.id
        WHERE a.tenant_id=? AND a.id=? AND j.id IN ($marks)
        AND EXISTS (SELECT 1 FROM audit_log l WHERE l.agent_id=a.id AND l.action='job_requeue'
            AND l.detail=CONCAT('job=',j.id)) ORDER BY j.id");
    $q->execute([tenant_require(), $agentId, ...$jobIds]);
    return array_fill_keys($q->fetchAll(PDO::FETCH_COLUMN), true);
}

function tenant_recent_job_prior_claims(PDO $pdo, int $agentId, array $rows): array
{
    $ids = [];
    foreach ($rows as $row) {
        if ($row['status'] === 'expired' && $row['picked_at'] === null) $ids[] = (int)$row['id'];
    }
    return tenant_device_prior_claims($pdo, $agentId, $ids);
}

/** A real-time claim can return to poll with no pickup timestamp. Only disclose
 * whether this exact device/job has such history, including before reassignment.
 * This must remain an ordinary read, even during the locked confirmation. */
function tenant_device_job_has_prior_claim(PDO $pdo, int $agentId, int $jobId): bool
{
    $q=$pdo->prepare("SELECT 1 FROM agents a JOIN jobs j ON j.agent_id=a.id
        JOIN audit_log l ON l.agent_id=a.id AND l.action='job_requeue' AND l.detail=?
        WHERE a.tenant_id=? AND a.id=? AND a.is_archived=0 AND j.id=? LIMIT 1");
    $q->execute(['job='.$jobId,tenant_require(),$agentId,$jobId]);
    return $q->fetchColumn()!==false;
}

/** Current device owner may detect a job's native binding, never read a former tenant's action. */
function tenant_device_has_native_job(PDO $pdo,int $agentId,int $jobId,bool $lock=true): bool
{
    if($lock&&!$pdo->inTransaction())throw new LogicException('Native binding inspection requires a transaction');
    $q=$pdo->prepare('SELECT 1 FROM endpoint_shell_actions n JOIN agents a ON a.id=n.agent_id
        WHERE a.id=? AND a.tenant_id=? AND a.is_archived=0 AND n.job_id=? LIMIT 1'.($lock?' FOR UPDATE':''));
    $q->execute([$agentId,tenant_require(),$jobId]);
    return $q->fetchColumn()!==false;
}

/** Current device owner may detect an installation receipt, never read a former
 * customer's authority/provider facts. Used only to prevent a reassigned job
 * from falling through to a generic result/link handler. */
function tenant_device_has_customer_installation(PDO $pdo,int $agentId,int $jobId,bool $lock=false): bool
{
    $q=$pdo->prepare('SELECT 1 FROM customer_security_installations i JOIN agents a ON a.id=i.agent_id
        WHERE a.id=? AND a.tenant_id=? AND i.job_id=? LIMIT 1'.($lock?' FOR UPDATE':''));
    $q->execute([$agentId,tenant_require(),$jobId]);
    return $q->fetchColumn()!==false;
}

/** Session IDs are unique across tenants. A mismatched queue item still counts as an item. */
function tenant_session_without_queue_item(PDO $pdo, int $sid): bool
{
    $q=$pdo->prepare('SELECT 1 FROM westy_diag_sessions s LEFT JOIN westy_alert_queue_items i ON i.session_id=s.id
        WHERE s.tenant_id=? AND s.id=? AND i.session_id IS NULL'
        . ($pdo->inTransaction() && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql'?' FOR UPDATE':''));
    $q->execute([tenant_require(),$sid]);
    return $q->fetchColumn()!==false;
}

/** Same current-owner boolean exception as execution fences; exposes no former tenant evidence. */
function tenant_device_has_queue_fence(PDO $pdo, int $agentId): bool
{
    $q=$pdo->prepare('SELECT i.id FROM westy_alert_queue_items i JOIN agents a ON a.id=i.agent_id
        WHERE a.id=? AND a.tenant_id=? AND i.session_id IS NOT NULL LIMIT 1'
        . ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql'?' FOR UPDATE':''));
    $q->execute([$agentId,tenant_require()]);
    return $q->fetchColumn()!==false;
}

/**
 * THE PREFERRED PUBLIC API: run $fn with $tenantId bound, unbinding in a `finally`.
 *
 * Preferred because the unbind is STRUCTURAL. A bind that is never unbound in a long-running CLI
 * pass means the next tenant's work runs under the previous tenant's scope — a cross-tenant WRITE,
 * not merely a read. Hand-written bind/unbind pairs are where that goes wrong; this cannot.
 */
function tenant_scope(int $tenantId, callable $fn)
{
    tenant_bind($tenantId);
    try {
        return $fn();
    } finally {
        tenant_unbind();
    }
}

/**
 * The single resolution entry point: bound, else session. Never falls through to a default.
 *
 * BOUND OUTRANKS SESSION on purpose. T-0 §2.2 requires 8 West maintenance access to be "a scope the
 * seam accepts, not a bypass around the seam", which means a logged-in operator's session tenant has
 * to be overridable for a bounded window. If session outranked bind, break-glass could only be built
 * as a bypass — the design that was rejected. The cost is that a leaked bind in a web request beats
 * the logged-in user's own tenant, which is exactly why tenant_scope() is the sanctioned API.
 *
 * Nothing follows session. No `?? MP_SINGLE_TENANT_ID`, no `?: 1`. The chain ends in null and hits
 * the seam's refusal.
 */
function tenant_effective(): ?int
{
    return tenant_bound() ?? tenant_current();
}

/**
 * The tenant an agents row resolves to, or null (PURE). The ONE device-to-tenant derivation —
 * tenant_of_agent() and the T-5 service-channel gate both call this, so they can never disagree.
 *
 * SINGLE MODE: every device belongs to the one tenant, whatever the row says — including a NULL
 * client_id, which is a real state (fk_agents_client is ON DELETE SET NULL).
 *
 * POOL MODE: the row's own `tenant_id` column (founder ruling R3, T-0 §10.3: agents carries the
 * authoritative, re-assignable owner precisely BECAUSE the client parent can vanish — never derive
 * through `clients` here). A missing/invalid value returns null, which every caller must treat as
 * a refusal, never as tenant 1.
 */
function mp_agent_row_tenant(array $agent, string $mode): ?int
{
    if ($mode === 'single') return MP_SINGLE_TENANT_ID;
    if ($mode !== 'pool') return null;   // unknown mode: refuse everything
    $raw = $agent['tenant_id'] ?? null;
    if (!is_int($raw) && !(is_string($raw) && preg_match('/^\d+$/', $raw))) return null;
    $id = (int)$raw;
    return $id > 0 ? $id : null;
}

/**
 * The tenant that owns a device, or refuse.
 *
 * SINGLE MODE: the one tenant — the literal truth today rather than an assumption, so binding it
 * changes no behaviour.
 *
 * POOL MODE (implemented in T-5, completing the T-2 IOU this branch used to throw for): the row's
 * `tenant_id` per ruling R3. A row without a resolvable owner REFUSES — flipping tenancy.mode to
 * 'pool' against data that cannot prove its owner breaks loudly on the first heartbeat, instead of
 * silently binding somebody to tenant 1. Callers must therefore pass a row that includes
 * `tenant_id` (require_agent()'s SELECT * does).
 */
function tenant_of_agent(array $agent): int
{
    $tid = mp_agent_row_tenant($agent, tenant_mode());
    if ($tid === null) {
        throw new TenantScopeMissing('tenant_of_agent: device carries no resolvable tenant');
    }
    return $tid;
}

/**
 * Decide whether a service-channel request may act as an agent, and under WHICH tenant. PURE.
 *
 * Phase 7 / T-5 (blocker 3). The svc channel authenticates ONE principal — the RT backend, via the
 * global service_secret — so a tenant field in its requests is an assertion by trusted
 * infrastructure, not proof. The rule (T-1 §4): the portal DERIVES the binding tenant from its own
 * agents row; the request's claim is a cross-check that must match, never the source. The claim is
 * an echo of what the portal itself asserted at hello time (verify_agent now returns tenant_id),
 * so a mismatch means stale identity (a device reassigned mid-connection) or a routing bug — both
 * refuse, audited.
 *
 * A claim-less request is tolerated in 'single' mode (the production RT container predates the
 * claim and the portal must deploy first — the same tolerance T-3 gave claim-less tokens) and
 * REFUSED in pool mode, where the channel must prove it knows who it is acting for.
 *
 * SUSPENSION (Phase 7 / T-6, the decided lean: refuse-in-pool / tolerate-in-single): in POOL mode
 * the caller passes the device tenant's lifecycle status (joined from `tenants` in the same row
 * fetch) and a non-'active' tenant refuses — a suspended MSP's fleet stops landing telemetry and
 * results the moment the mode is pool. In SINGLE mode the status is ignored entirely, so today's
 * behaviour is byte-identical and a suspended house tenant cannot cut off its own channel. A pool
 * caller that passes no status refuses too (fail closed — status is then part of the proof).
 *
 * Returns ['ok'=>bool, 'reason'=>'ok'|'agent_unknown'|'tenant_unresolved'|'tenant_not_active'|
 * 'claim_missing'|'claim_invalid'|'tenant_mismatch', 'tenant_id'=>?int]. The reason is for the
 * AUDIT LOG; the outward response stays generic.
 */
function mp_svc_tenant_gate(?array $agentRow, mixed $claim, string $mode, ?string $tenantStatus = null): array
{
    if ($agentRow === null) return ['ok' => false, 'reason' => 'agent_unknown', 'tenant_id' => null];
    $derived = mp_agent_row_tenant($agentRow, $mode);
    if ($derived === null) return ['ok' => false, 'reason' => 'tenant_unresolved', 'tenant_id' => null];
    if ($mode === 'pool' && $tenantStatus !== 'active') {
        return ['ok' => false, 'reason' => 'tenant_not_active', 'tenant_id' => null];
    }
    if ($claim === null) {
        if ($mode === 'pool') return ['ok' => false, 'reason' => 'claim_missing', 'tenant_id' => null];
        return ['ok' => true, 'reason' => 'ok', 'tenant_id' => $derived];
    }
    if (!is_int($claim) && !(is_string($claim) && preg_match('/^\d+$/', $claim))) {
        return ['ok' => false, 'reason' => 'claim_invalid', 'tenant_id' => null];
    }
    if ((int)$claim <= 0) return ['ok' => false, 'reason' => 'claim_invalid', 'tenant_id' => null];
    if ((int)$claim !== $derived) return ['ok' => false, 'reason' => 'tenant_mismatch', 'tenant_id' => null];
    return ['ok' => true, 'reason' => 'ok', 'tenant_id' => $derived];
}

/**
 * Device lineage for portal → RT-backend calls (T-5 routing discipline), or null.
 *
 * The tenant the portal passes to /internal/dispatch and /internal/presence comes from the DEVICE
 * (agents.tenant_id via the one derivation above), never from the session — cron callers have no
 * session, and under the future per-tenant cron loop the bound tenant is whoever the loop is
 * visiting, which is exactly the wrong stamp for another tenant's device. Null (unknown agent, or
 * a pool-mode row without an owner) means the caller omits the parameter — the backend then
 * behaves as today, and the portal-side gate remains the enforcement.
 */
function mp_agent_tenant_lineage(PDO $pdo, int $agentId): ?int
{
    if ($agentId <= 0) return null;
    $st = $pdo->prepare('SELECT id, tenant_id FROM agents WHERE id = ?');
    $st->execute([$agentId]);
    $row = $st->fetch();
    if ($row === false) return null;
    return mp_agent_row_tenant($row, tenant_mode());
}

/**
 * Normalise a typed login identity, or null if it is not a usable email address. PURE.
 *
 * Email is the login identity (founder ruling, 2026-08-08): it is already unique across every MSP,
 * 8 West ID already authenticates by it, and usernames cannot be unique once a second MSP exists —
 * two MSPs will both have an "admin".
 *
 * Lower-cased so that Frank@… and frank@… can never become two identities under a UNIQUE index.
 * Length-capped to the column width, so an overlong value is refused here rather than silently
 * truncated into a collision with someone else's address.
 */
function mp_login_identity(string $typed): ?string
{
    $e = strtolower(trim($typed));
    if ($e === '' || strlen($e) > 190) return null;
    if (filter_var($e, FILTER_VALIDATE_EMAIL) === false) return null;
    return $e;
}

/**
 * Exactly one row, or nothing. Two rows is a HARD ERROR. PURE.
 *
 * A login lookup is a resolver: it finds who you are BEFORE any tenant is known, which makes it the
 * one read that cannot be tenant-scoped. "Take the first" is how one MSP's technician would sign in
 * as another's, so an ambiguous result must stop the login rather than pick a winner. The UNIQUE
 * index should make this impossible; this is the belt to that braces, and it is the layer that still
 * holds if the index is ever dropped by a future migration.
 */
function mp_resolve_login_row(array $rows): ?array
{
    if ($rows === []) return null;
    if (count($rows) > 1) {
        throw new RuntimeException('login resolver matched ' . count($rows) . ' rows — refusing to choose');
    }
    return $rows[0];
}

/* ══ Phase 7 / T-3: resolvers — the enumerated pre-tenant reads ═══════════════════════════════════
 *
 * Design: docs/PHASE_7_T1_TENANT_BINDING_DESIGN.md §5. Login, session rehydrate and password reset
 * must read the scoped `users` table in order to DISCOVER the tenant — they cannot go through
 * tenant_query(), because tenant resolution is the very thing they are computing. That would be a
 * hole in the closed world, so it is fenced three ways instead of left open:
 *
 *   - the reads are ENUMERATED: tenant_resolvers() below is the complete list, each a single named
 *     narrow statement with exactly one credential placeholder. tests/repo/tenancy_resolvers.test.js
 *     pins the registry verbatim and fails the build if it grows, changes, or is called from a file
 *     not on its allowlist — a resolver that can expand casually becomes the bypass everyone uses;
 *   - a resolver returns AT MOST ONE row (mp_resolve_login_row — two matches is a hard error, never
 *     "take the first");
 *   - every resolver call site sits inside a flow whose OUTCOME is already audited (login success /
 *     failure, sso_deny, pw_reset_request / complete). The T-1 design proposed auditing each read
 *     individually; that is deliberately NOT done, because the rehydrate resolver runs on every
 *     authenticated request — one audit row per page load would bury the log (the 7,933-row
 *     sso_deny pile is the cautionary tale), and audit() itself resolves the tenant through
 *     current_user(), so a per-read audit inside the rehydrate path would recurse.
 */

/** Raised when a resolver name is not in the registry. Never catch-and-default this. */
class TenantResolverInvalid extends LogicException {}

/**
 * The RESOLVER REGISTRY — the complete set of pre-tenant reads, name => SQL.
 *
 * Growing this list is a deliberate, reviewed act: the repo guard pins it exactly. Every statement
 * must resolve a single presented credential to at most one `users` row; anything broader belongs
 * behind the seam, with a tenant.
 *
 *   login_email       — the typed login identity (founder ruling 2026-08-08: email IS the identity)
 *                       and the password-reset request address. Globally unique (uniq_users_email).
 *   user_id           — session rehydrate ($_SESSION['uid']) and the uid embedded in a signed
 *                       password-reset token. Primary key.
 *   suite_subject     — 8 West ID SSO's immutable subject (`sub`). Globally unique
 *                       (uq_users_suite_subject).
 *   enrollment_key    — T-4: a presented agent-enrollment key (globally unique, uq_enroll_key),
 *                       active keys only. Resolves key → client → tenant in ONE statement, so an
 *                       enrolling device's tenant derives from the key's customer, never from the
 *                       request. Also serves the legacy installer download (same active-only match).
 *   enrollment_key_id — T-4: the key row named by an ALREADY-VERIFIED share token / install ticket
 *                       (Phase 1D immutable delivery). Primary key; is_active/expiry stay checked
 *                       by id_row_is_valid() after the fetch, exactly as before T-4.
 */
function tenant_resolvers(): array
{
    return [
        'login_email'       => "SELECT * FROM users WHERE email = ? AND email <> '' AND is_active = 1",
        'user_id'           => 'SELECT * FROM users WHERE id = ? AND is_active = 1',
        'suite_subject'     => 'SELECT * FROM users WHERE suite_subject = ?',
        'enrollment_key'    => 'SELECT k.*, c.name AS client_name, c.tenant_id AS client_tenant_id, t.status AS tenant_status FROM enrollment_keys k LEFT JOIN clients c ON c.id = k.client_id LEFT JOIN tenants t ON t.id = c.tenant_id WHERE k.key_value = ? AND k.is_active = 1',
        'enrollment_key_id' => 'SELECT k.*, c.name AS client_name, c.tenant_id AS client_tenant_id, t.status AS tenant_status FROM enrollment_keys k LEFT JOIN clients c ON c.id = k.client_id LEFT JOIN tenants t ON t.id = c.tenant_id WHERE k.id = ?',
        // Native companion bootstrap: digest of a random 256-bit capability,
        // never a caller-supplied tenant; duplicate matches are a hard refusal.
        'desktop_native_capability' => "SELECT * FROM desktop_interactive_sessions WHERE native_capability_hash = ? AND expires_at > UTC_TIMESTAMP() AND state NOT IN ('revoked','expired')",
    ];
}

/**
 * Decide whether a resolved enrollment credential admits a device, and to WHICH tenant. PURE.
 *
 * Founder ruling (2026-08-09, T-4): a device is never tenant-less, so an enrollment key with no
 * customer must refuse — under T-2's DEFAULT it would silently mint a machine in tenant 1 that the
 * fail-closed device pages cannot even display (the exact orphan the 2026-08-09 device-ownership
 * note warned about). A non-active tenant refuses too, mirroring T-3's login door: suspended
 * tenants keep their data, not their ability to grow their fleet.
 *
 * Returns ['ok'=>bool, 'reason'=>'ok'|'bad_key'|'key_without_client'|'tenant_unresolved'|
 * 'tenant_not_active', 'tenant_id'=>?int]. The reason is for the AUDIT LOG; the outward response
 * stays generic — an unauthenticated installer learns only "not accepted", never tenant state.
 */
function mp_enroll_tenant_gate(?array $row): array
{
    if ($row === null) return ['ok' => false, 'reason' => 'bad_key', 'tenant_id' => null];
    if (!isset($row['client_id']) || $row['client_id'] === null || (int)$row['client_id'] <= 0) {
        return ['ok' => false, 'reason' => 'key_without_client', 'tenant_id' => null];
    }
    $tid = $row['client_tenant_id'] ?? null;
    if (!is_int($tid) && !(is_string($tid) && preg_match('/^\d+$/', $tid))) {
        return ['ok' => false, 'reason' => 'tenant_unresolved', 'tenant_id' => null];
    }
    if ((string)($row['tenant_status'] ?? '') !== 'active') {
        return ['ok' => false, 'reason' => 'tenant_not_active', 'tenant_id' => null];
    }
    return ['ok' => true, 'reason' => 'ok', 'tenant_id' => (int)$tid];
}

/**
 * Turn a presented credential into at most one `users` row, through a registered resolver.
 *
 * The returned row carries `tenant_id` (post-T-2), which is how the caller learns the tenant — the
 * whole point of a resolver. $pdo exists for the hermetic tests; production callers pass nothing.
 */
function tenant_resolve_by(string $resolver, string|int $credential, ?PDO $pdo = null): ?array
{
    $registry = tenant_resolvers();
    if (!array_key_exists($resolver, $registry)) {
        throw new TenantResolverInvalid('tenant_resolve_by: unknown resolver "' . $resolver . '"');
    }
    $st = ($pdo ?? db())->prepare($registry[$resolver]);
    $st->execute([$credential]);
    return mp_resolve_login_row($st->fetchAll());
}

/**
 * First-run setup's gate: does ANY user exist, in ANY tenant? Yes or no, and nothing else.
 *
 * setup.php is a public page that makes a house-tenant admin, so it must stay closed once an account
 * exists anywhere. It cannot ask that through tenant_query(): the seam refuses a `users` statement
 * with no tenant predicate, and the scoped version, a house-tenant count, is how the gate once
 * narrowed: in pool mode a house tenant with no user rows would have reopened setup on the public
 * site while other MSPs still had users (found 2026-10-31, following up MP-01). So this read lives
 * here, beside the other pre-tenant reads, and tests/repo/tenancy_seam.test.js pins it: this one
 * statement, a bool out (no count, id or tenant fact leaves the seam), setup.php its only caller.
 * Deactivated accounts count. Errors are deliberately not caught: setup must fail with an error page,
 * never read a failed query as "no users".
 */
function mp_setup_any_user_exists(PDO $pdo): bool
{
    return $pdo->query('SELECT 1 FROM users LIMIT 1')->fetchColumn() !== false;
}

/* ══ Phase 7 / T-3: the tenant registry (the `tenants` table) ═════════════════════════════════════
 *
 * `tenants` is deliberately NOT in tenant_scoped_tables(): it is the registry OF tenants, not data
 * belonging to one, so reading it needs no tenant in scope. It is still read only through the two
 * narrow functions below — auth code never composes its own SQL against it.
 */

/**
 * Is a tenant slug syntactically plausible? PURE.
 *
 * The producer contract (CLAIMS_CONTRACT_V1 §5.3) pins slugs as unique, lowercase, stable. This
 * validates shape only — existence is tenant_registry_lookup()'s job. Anything failing here is
 * refused before the database is asked, so a garbage claim cannot become a probe.
 */
function mp_tenant_slug_valid(string $slug): bool
{
    return $slug !== '' && strlen($slug) <= 64 && preg_match('/^[a-z0-9][a-z0-9-]*$/', $slug) === 1;
}

/**
 * Atomically create one registry row and its durable admission marker.
 *
 * The signed provisioning caller owns request authentication and validation. This helper owns the
 * irreversible database boundary: the supplied marker writer runs on the same PDO while its
 * transaction is open; an insert, marker, or commit failure rolls everything back and is rethrown.
 *
 * @param callable(int, PDO):void $writeAdmissionMarker
 */
function mp_tenant_create_atomic(
    PDO $pdo,
    string $slug,
    string $name,
    callable $writeAdmissionMarker
): int {
    if ($pdo->inTransaction()) {
        throw new RuntimeException('tenant admission requires a standalone transaction');
    }

    if (!$pdo->beginTransaction() || !$pdo->inTransaction()) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw new RuntimeException('tenant admission could not start its transaction');
    }
    try {
        $insert = $pdo->prepare("INSERT INTO tenants (slug, name, status) VALUES (?,?, 'active')");
        if (!$insert instanceof PDOStatement || $insert->execute([$slug, $name]) !== true) {
            throw new RuntimeException('tenant admission insert failed');
        }
        $newId = (int)$pdo->lastInsertId();
        if ($newId <= 0) throw new RuntimeException('tenant admission did not produce an id');

        $writeAdmissionMarker($newId, $pdo);
        if (!$pdo->commit()) throw new RuntimeException('tenant admission could not commit');
        return $newId;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

/**
 * Resolve the globally unique enrollment identity under a row lock.
 *
 * This deliberately lives in the tenancy seam because enrollment must detect a GUID already owned
 * by another tenant before it can safely decide whether to update or refuse. Ordinary tenant-scoped
 * callers must not use this cross-tenant resolver.
 *
 * @return array{id:int,tenant_id:int}|null
 */
function mp_agent_uid_lock(PDO $pdo, string $agentUid): ?array
{
    if (!$pdo->inTransaction()) {
        throw new TenantLifecycleInvalid('agent uid lock requires an active transaction');
    }
    $agentUid = trim($agentUid);
    if ($agentUid === '') throw new TenantLifecycleInvalid('agent uid is required');
    $st = $pdo->prepare('SELECT id, tenant_id FROM agents WHERE agent_uid = ? FOR UPDATE');
    if (!$st instanceof PDOStatement || $st->execute([$agentUid]) !== true) {
        throw new TenantLifecycleInvalid('agent uid lookup failed');
    }
    $rows = $st->fetchAll();
    if (count($rows) > 1) throw new TenantLifecycleInvalid('agent uid is not unique');
    if (count($rows) === 0) return null;
    return ['id' => (int)$rows[0]['id'], 'tenant_id' => (int)$rows[0]['tenant_id']];
}

/** Bearer authentication is global. Even an archived row can later be restored. */
function mp_agent_token_hash_in_use(PDO $pdo, string $hashHex, int $exceptAgentId): bool
{
    if (!$pdo->inTransaction() || $exceptAgentId <= 0 || preg_match('/^[0-9a-f]{64}$/D', $hashHex) !== 1) {
        throw new RuntimeException('Invalid rotation check');
    }
    $st = $pdo->prepare('SELECT 1 FROM agents WHERE auth_token_hash = ? AND id <> ? LIMIT 1');
    if (!$st->execute([$hashHex, $exceptAgentId])) throw new RuntimeException('Rotation check unavailable');
    return $st->fetchColumn() !== false;
}

/** Is this the reserved house-client name that ordinary client workflows must never claim? PURE. */
function mp_house_reclaim_client_name_reserved(int $tenantId, string $name): bool
{
    // Production's client-name uniqueness uses a case-insensitive collation. Refuse every spelling
    // that would collide there, not only byte-identical casing.
    return $tenantId === MP_SINGLE_TENANT_ID
        && strcasecmp(MP_HOUSE_RECLAIM_CLIENT_NAME, $name) === 0;
}

/** Does a fetched row claim the reserved house-client name? PURE; lifecycle validates its note. */
function mp_house_reclaim_client_row_reserved(array $row): bool
{
    return mp_house_reclaim_client_name_reserved(
        (int)($row['tenant_id'] ?? 0),
        (string)($row['name'] ?? '')
    );
}

/**
 * Probe one optional additive schema family. A genuine absence is compatible with code-first
 * deployment and returns false. A metadata/query failure is different: lifecycle cleanup must fail
 * closed and roll its transaction back rather than silently treating live work as absent.
 */
function mp_lifecycle_optional_tables_present(
    PDO $pdo,
    string $sqliteSql,
    string $mysqlSql,
    int $expected
): bool {
    if ($expected <= 0) throw new TenantLifecycleInvalid('invalid lifecycle schema probe');
    try {
        $sql = (string)$pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite' ? $sqliteSql : $mysqlSql;
        $st = $pdo->query($sql);
        if (!$st instanceof PDOStatement) {
            throw new RuntimeException('lifecycle schema metadata query failed');
        }
        $count = $st->fetchColumn();
        if ($count === false || !is_numeric($count)) {
            throw new RuntimeException('lifecycle schema metadata result failed');
        }
        $present = (int)$count;
    } catch (Throwable $e) {
        throw new TenantLifecycleInvalid('tenant lifecycle schema probe failed', 0, $e);
    }
    if ($present === 0) return false;
    if ($present !== $expected) {
        throw new TenantLifecycleInvalid('tenant lifecycle schema family is incomplete');
    }
    return true;
}

/** Additive-deploy compatibility for the optional SNMP network-alert lifecycle surfaces. */
function mp_network_alert_lifecycle_tables_present(PDO $pdo): bool
{
    return mp_lifecycle_optional_tables_present(
        $pdo,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'
          AND name IN('network_alert_policies','network_alerts','network_alert_deliveries')",
        "SELECT COUNT(*) FROM information_schema.tables
          WHERE table_schema=DATABASE()
            AND table_name IN('network_alert_policies','network_alerts','network_alert_deliveries')",
        3
    );
}

/** Additive-deploy compatibility for the optional SNMP health-run lifecycle surface. */
function mp_network_health_lifecycle_tables_present(PDO $pdo): bool
{
    return mp_lifecycle_optional_tables_present(
        $pdo,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='network_poll_runs'",
        "SELECT COUNT(*) FROM information_schema.tables
          WHERE table_schema=DATABASE() AND table_name='network_poll_runs'",
        1
    );
}

/** Additive-deploy compatibility for the optional SNMP discovery-run lifecycle surface. */
function mp_network_discovery_lifecycle_tables_present(PDO $pdo): bool
{
    return mp_lifecycle_optional_tables_present(
        $pdo,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='network_scan_runs'",
        "SELECT COUNT(*) FROM information_schema.tables
          WHERE table_schema=DATABASE() AND table_name='network_scan_runs'",
        1
    );
}

/** Additive-deploy compatibility for the shared optional SNMP profile/lease surface. */
function mp_network_profile_lifecycle_table_present(PDO $pdo): bool
{
    return mp_lifecycle_optional_tables_present(
        $pdo,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='network_scan_profiles'",
        "SELECT COUNT(*) FROM information_schema.tables
          WHERE table_schema=DATABASE() AND table_name='network_scan_profiles'",
        1
    );
}

/** Additive-deploy compatibility for the optional SNMP interface lifecycle surfaces. */
function mp_network_interface_lifecycle_tables_present(PDO $pdo): bool
{
    return mp_lifecycle_optional_tables_present(
        $pdo,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'
          AND name IN('network_interface_runs','network_interfaces')",
        "SELECT COUNT(*) FROM information_schema.tables
          WHERE table_schema=DATABASE()
            AND table_name IN('network_interface_runs','network_interfaces')",
        2
    );
}

/** Additive-deploy compatibility for the optional SNMP LLDP lifecycle surfaces. */
function mp_network_lldp_lifecycle_tables_present(PDO $pdo): bool
{
    return mp_lifecycle_optional_tables_present(
        $pdo,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'
          AND name IN('network_lldp_runs','network_lldp_neighbors')",
        "SELECT COUNT(*) FROM information_schema.tables
          WHERE table_schema=DATABASE()
            AND table_name IN('network_lldp_runs','network_lldp_neighbors')",
        2
    );
}

/** Additive-deploy compatibility for the Westy failure-only provider reporting family. */
function mp_westy_failure_lifecycle_tables_present(PDO $pdo): bool
{
    return mp_lifecycle_optional_tables_present(
        $pdo,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'
          AND name IN('westy_provider_health','westy_failure_outbox')",
        "SELECT COUNT(*) FROM information_schema.tables
          WHERE table_schema=DATABASE()
            AND table_name IN('westy_provider_health','westy_failure_outbox')",
        2
    );
}

/** Strict optional-family probe for typed SNMP network rules. */
function mp_network_rule_lifecycle_tables_present(PDO $pdo): bool
{
    return mp_lifecycle_optional_tables_present(
        $pdo,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'
          AND name IN('network_rule_policies','network_rule_states','network_rule_alerts','network_rule_deliveries')",
        "SELECT COUNT(*) FROM information_schema.tables
          WHERE table_schema=DATABASE()
            AND table_name IN('network_rule_policies','network_rule_states','network_rule_alerts','network_rule_deliveries')",
        4
    );
}

/**
 * Run one write while holding the target tenant's registry row and proving it is still active.
 * The helper owns a transaction only when the caller does not already have one.
 *
 * @template T
 * @param callable(PDO):T $write
 * @return T
 */
function mp_active_tenant_write(PDO $pdo, int $tenantId, callable $write): mixed
{
    if ($tenantId <= 0) throw new TenantLifecycleInvalid('invalid active-tenant target');
    $ownTransaction = !$pdo->inTransaction();
    if ($ownTransaction && (!$pdo->beginTransaction() || !$pdo->inTransaction())) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw new TenantLifecycleInvalid('active-tenant write could not start its transaction');
    }

    try {
        $tenantSql = 'SELECT status FROM tenants WHERE id = ?';
        if ((string)$pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'sqlite') $tenantSql .= ' FOR UPDATE';
        $tenant = $pdo->prepare($tenantSql);
        if (!$tenant instanceof PDOStatement || $tenant->execute([$tenantId]) !== true
            || $tenant->fetchColumn() !== 'active') {
            throw new TenantLifecycleInvalid('tenant is not active');
        }
        $result = $write($pdo);
        if ($ownTransaction && !$pdo->commit()) {
            throw new TenantLifecycleInvalid('active-tenant write could not commit');
        }
        return $result;
    } catch (Throwable $e) {
        if ($ownTransaction && $pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

/** Reactivate one owned enrollment key only while its tenant is still active. */
function mp_enrollment_key_activate_atomic(PDO $pdo, int $tenantId, int $keyId): void
{
    if ($keyId <= 0) throw new TenantLifecycleInvalid('invalid enrollment key target');
    mp_active_tenant_write($pdo, $tenantId, static function (PDO $transactionPdo) use ($tenantId, $keyId): void {
        $owned = $transactionPdo->prepare(
            'SELECT k.id, k.is_active, c.tenant_id, c.name, c.notes
               FROM enrollment_keys k JOIN clients c ON c.id = k.client_id
              WHERE k.id = ? AND c.tenant_id = ? FOR UPDATE'
        );
        if (!$owned instanceof PDOStatement || $owned->execute([$keyId, $tenantId]) !== true) {
            throw new TenantLifecycleInvalid('enrollment key ownership lookup failed');
        }
        $row = $owned->fetch();
        if (!is_array($row) || mp_house_reclaim_client_row_reserved($row)) {
            throw new TenantLifecycleInvalid('enrollment key activation target is invalid');
        }
        if ((int)$row['is_active'] !== 1) {
            $activate = $transactionPdo->prepare('UPDATE enrollment_keys SET is_active = 1 WHERE id = ?');
            if (!$activate instanceof PDOStatement || $activate->execute([$keyId]) !== true
                || $activate->rowCount() !== 1) {
                throw new TenantLifecycleInvalid('enrollment key activation failed');
            }
        }
    });
}

/**
 * Find or create the exact reserved house client while the caller's transaction is open.
 *
 * Name is the existing clients-table identity key. The fixed note is the second marker that keeps
 * a coincidentally named ordinary client from being commandeered. Ordinary create/delete paths
 * refuse the reserved name, so only this function can establish the row.
 */
function mp_house_reclaim_client(PDO $pdo): int
{
    if (!$pdo->inTransaction()) {
        throw new TenantLifecycleInvalid('house reclaim client requires an active transaction');
    }

    $find = $pdo->prepare(
        'SELECT id, notes FROM clients
          WHERE tenant_id = ? AND name = ? FOR UPDATE'
    );
    if (!$find instanceof PDOStatement
        || $find->execute([MP_SINGLE_TENANT_ID, MP_HOUSE_RECLAIM_CLIENT_NAME]) !== true) {
        throw new TenantLifecycleInvalid('house reclaim client lookup failed');
    }
    $row = $find->fetch();
    if (is_array($row)) {
        if (!hash_equals(MP_HOUSE_RECLAIM_CLIENT_NOTE, (string)($row['notes'] ?? ''))) {
            throw new TenantLifecycleInvalid('reserved house client name is already in ordinary use');
        }
        $id = (int)($row['id'] ?? 0);
        if ($id <= 0) throw new TenantLifecycleInvalid('house reclaim client id is invalid');
        return $id;
    }

    $insert = $pdo->prepare('INSERT INTO clients (tenant_id, name, notes) VALUES (?,?,?)');
    if (!$insert instanceof PDOStatement
        || $insert->execute([
            MP_SINGLE_TENANT_ID,
            MP_HOUSE_RECLAIM_CLIENT_NAME,
            MP_HOUSE_RECLAIM_CLIENT_NOTE,
        ]) !== true) {
        throw new TenantLifecycleInvalid('house reclaim client creation failed');
    }
    $id = (int)$pdo->lastInsertId();
    if ($id <= 0) throw new TenantLifecycleInvalid('house reclaim client creation produced no id');
    return $id;
}

function mp_script_run_lifecycle_scope(int $tenantId, callable $body): mixed
{
    // Only the maintenance seam switches an existing explicit binding. Restore it even
    // on retry/refusal; tenant_scope owns cleanup of the temporary target binding.
    $previous = tenant_bound();
    tenant_unbind();
    try { return tenant_scope($tenantId, $body); }
    finally { if ($previous !== null) tenant_bind($previous); }
}

/** Orphaned links cannot be mistaken for a successfully delegated run. Nonlocking under tenant mutex.
 * Retained history follows its ORIGINAL run tenant, even when its computer has already moved.
 * This maintenance-only existence check exposes no foreign data and never mutates that history.
 */
function mp_script_run_lifecycle_validate_links(PDO $pdo, int $tenantId): void
{
    if (!$pdo->inTransaction()) throw new LogicException('Lifecycle links require the team transaction');
    mp_script_run_lifecycle_scope($tenantId, static function () use ($pdo, $tenantId): void {
        if (!script_runs_storage_available($pdo)) return; // compatibility was checked before this call
        $q = $pdo->prepare('SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id
            LEFT JOIN script_runs r ON r.id=j.script_run_id
            LEFT JOIN script_run_targets t ON t.run_id=r.id AND t.tenant_id=r.tenant_id AND t.agent_id=j.agent_id AND t.job_id=j.id
            WHERE a.tenant_id=? AND j.script_run_id IS NOT NULL AND (r.id IS NULL OR t.agent_id IS NULL) LIMIT 1');
        $q->execute([$tenantId]);
        if ($q->fetchColumn() !== false) throw new ScriptRunLinkedJob('Script-run lifecycle link unavailable');
    });
}

/** Root/target and current agent locks were taken by lifecycle before this final job stage. */
function mp_script_run_lifecycle_close(PDO $pdo, int $tenantId, array $sets): int
{
    $pending = script_run_pending_children($sets);
    [$jobs, $repairs] = script_run_lock_children($pdo, $pending);
    return script_run_close_sets($pdo, $sets, $jobs, $repairs, 'tenant_access_changed',
        (string)$pdo->query('SELECT UTC_TIMESTAMP()')->fetchColumn());
}

/** CLI maintenance only. Ordinary tenant delete routes never accept NULL-owned catalog rows.
 * Rare global deletion locks the registry in ascending order, including currently unaffected
 * tenants, so a newly accepted run cannot enter an undiscovered tenant while withdrawal waits.
 */
function mp_script_run_builtin_delete(PDO $pdo, int $scriptId): bool
{
    if (PHP_SAPI !== 'cli') throw new LogicException('Built-in maintenance is CLI-only');
    require_once __DIR__ . '/script_run_controls.php';
    return script_run_retry_transaction($pdo, static function () use ($pdo, $scriptId): bool {
        $tenants = $pdo->query('SELECT id FROM tenants ORDER BY id FOR UPDATE')->fetchAll(PDO::FETCH_COLUMN);
        $runs = [];
        foreach ($tenants as $tenantId) mp_script_run_lifecycle_scope((int)$tenantId, static function () use ($pdo, $scriptId, &$runs): void {
            if (!script_runs_storage_available($pdo)) throw new ScriptRunUnavailable('Built-in withdrawal needs complete run storage');
            foreach (tenant_query($pdo, 'SELECT id,tenant_id FROM script_runs WHERE tenant_id=? AND script_id=?',
                [tenant_require(), $scriptId])->fetchAll(PDO::FETCH_ASSOC) as $run) $runs[] = $run;
        });
        usort($runs, static fn(array $a, array $b): int => (int)$a['id'] <=> (int)$b['id']);
        foreach ($runs as &$run) $run = mp_script_run_lifecycle_scope((int)$run['tenant_id'], static fn(): array =>
            tenant_query($pdo, 'SELECT * FROM script_runs WHERE tenant_id=? AND id=? AND script_id=? FOR UPDATE',
                [tenant_require(), (int)$run['id'], $scriptId])->fetch(PDO::FETCH_ASSOC));
        unset($run);
        $sets = [];
        foreach ($runs as $run) $sets[] = mp_script_run_lifecycle_scope((int)$run['tenant_id'],
            static fn(): array => script_run_lock_target_sets($pdo, [$run])[0]);
        $q = $pdo->prepare('SELECT id FROM scripts WHERE id=? AND tenant_id IS NULL FOR UPDATE'); $q->execute([$scriptId]);
        if (!$q->fetchColumn()) return false;
        $pending = array_values(array_filter(script_run_pending_children($sets), static fn(array $t): bool => $t['job_id'] !== null));
        usort($pending, static fn(array $a, array $b): int => (int)$a['job_id'] <=> (int)$b['job_id']);
        // All child jobs, globally sorted, precede the first repair read.
        foreach ($pending as $target) {
            $q = $pdo->prepare('SELECT id FROM jobs WHERE id=? FOR UPDATE'); $q->execute([(int)$target['job_id']]); $q->fetchColumn();
        }
        $jobs = []; $repairs = [];
        foreach ($pending as $target) {
            [$j, $r] = mp_script_run_lifecycle_scope((int)$target['tenant_id'],
                static fn(): array => script_run_lock_children($pdo, [$target]));
            $jobs += $j; $repairs += $r;
        }
        $now = (string)$pdo->query('SELECT UTC_TIMESTAMP()')->fetchColumn();
        foreach ($sets as $set) mp_script_run_lifecycle_scope((int)$set['run']['tenant_id'], static fn(): int =>
            script_run_close_sets($pdo, [$set], $jobs, $repairs, 'script_withdrawn', $now));
        $q = $pdo->prepare('DELETE FROM scripts WHERE id=? AND tenant_id IS NULL'); $q->execute([$scriptId]);
        return $q->rowCount() === 1;
    });
}

/**
 * Atomically suspend, close, or reactivate a non-house tenant.
 *
 * Suspend/close reclaim every live endpoint to the reserved house client, preserve its first
 * external tenant/client origin, clear the old hierarchy, disable enrollment, and expire work
 * that must not execute after ownership moves. Reactivation changes only the registry status:
 * devices and enrollment keys are deliberately restored by a human, never guessed.
 *
 * The tenant registry row is locked first. Enrollment uses the same first lock, so either the
 * enrollment commits and this transaction reclaims that new endpoint, or this transition commits
 * first and enrollment sees a non-active tenant and refuses. There is no gap between the two.
 *
 * @param callable(array<string,mixed>, string, array<string,int>, PDO):void $writeAudit
 * @return array<string,int|string>
 */
function mp_tenant_lifecycle_atomic(
    PDO $pdo,
    int $tenantId,
    string $action,
    callable $writeAudit
): array {
    if (!in_array($action, ['suspend', 'reactivate', 'close'], true)) {
        throw new TenantLifecycleInvalid('unknown tenant lifecycle action');
    }
    if ($tenantId <= 0) throw new TenantLifecycleInvalid('invalid tenant lifecycle target');
    if ($pdo->inTransaction()) {
        throw new TenantLifecycleInvalid('tenant lifecycle requires a standalone transaction');
    }
    require_once __DIR__ . '/script_run_controls.php';
    return script_run_retry_transaction($pdo, static function () use ($pdo, $tenantId, $action, $writeAudit): array {
        // Every transition locks the house row and the target in fixed id order before touching
        // the shared reclaim client. Concurrent MSP transitions therefore cannot race its create.
        $tenantSt = $pdo->prepare(
            'SELECT id, slug, name, status FROM tenants
              WHERE id IN (?, ?) ORDER BY id FOR UPDATE'
        );
        if (!$tenantSt instanceof PDOStatement
            || $tenantSt->execute([MP_SINGLE_TENANT_ID, $tenantId]) !== true) {
            throw new TenantLifecycleInvalid('tenant lifecycle lookup failed');
        }
        $tenant = null;
        $houseFound = false;
        foreach ($tenantSt->fetchAll() as $lockedTenant) {
            if ((int)($lockedTenant['id'] ?? 0) === MP_SINGLE_TENANT_ID) $houseFound = true;
            if ((int)($lockedTenant['id'] ?? 0) === $tenantId) $tenant = $lockedTenant;
        }
        if (!$houseFound) throw new TenantLifecycleInvalid('house tenant does not exist');
        if (!is_array($tenant)) throw new TenantLifecycleInvalid('tenant does not exist');
        if ($tenantId === MP_SINGLE_TENANT_ID && $action !== 'reactivate') {
            throw new TenantLifecycleInvalid('house tenant cannot be suspended or closed');
        }

        $status = (string)($tenant['status'] ?? '');
        if ($action === 'suspend' && $status !== 'active') {
            throw new TenantLifecycleInvalid('only an active tenant can be suspended');
        }
        if ($action === 'reactivate' && $status !== 'suspended') {
            throw new TenantLifecycleInvalid('only a suspended tenant can be reactivated');
        }
        if ($action === 'close' && !in_array($status, ['active', 'suspended'], true)) {
            throw new TenantLifecycleInvalid('only an active or suspended tenant can be closed');
        }

        $counts = [
            'agents_reclaimed' => 0,
            'enrollment_keys_disabled' => 0,
            'alert_deliveries_skipped' => 0,
            'network_alert_deliveries_skipped' => 0,
            'network_alert_policies_disabled' => 0,
            'network_rule_deliveries_skipped' => 0,
            'network_rule_alerts_resolved' => 0,
            'network_rule_policies_disabled' => 0,
            'network_poll_runs_cancelled' => 0,
            'network_scan_runs_cancelled' => 0,
            'network_interface_runs_cancelled' => 0,
            'network_lldp_runs_cancelled' => 0,
            'network_profile_leases_cleared' => 0,
            'unifi_connections_disabled' => 0,
            'svc_outbox_dead_lettered' => 0,
            'westy_failure_outbox_dead_lettered' => 0,
            'westy_threats_stopped' => 0,
            'jobs_expired' => 0,
            'tool_invocations_expired' => 0,
            'patch_targets_failed' => 0,
            'patch_rollouts_halted' => 0,
            'patch_schedules_disabled' => 0,
        ];
        $houseClientId = 0;

        if ($action !== 'reactivate') {
            // Stage 1: roots before house-client or endpoint locks. The scope is the
            // already-locked lifecycle target, not the maintenance operator's session.
            $runSets = mp_script_run_lifecycle_scope($tenantId, static fn(): array => script_run_lock_affected($pdo));
            mp_script_run_lifecycle_validate_links($pdo, $tenantId);
            $houseClientId = mp_house_reclaim_client($pdo);

            // Lock and validate the complete live endpoint set before changing any ownership.
            $agentsSt = $pdo->prepare(
                'SELECT a.id, a.client_id, c.tenant_id AS client_tenant_id, c.name AS client_name
                   FROM agents a
                   LEFT JOIN clients c ON c.id = a.client_id
                  WHERE a.tenant_id = ? AND a.is_archived = 0
                  ORDER BY a.id FOR UPDATE'
            );
            if (!$agentsSt instanceof PDOStatement || $agentsSt->execute([$tenantId]) !== true) {
                throw new TenantLifecycleInvalid('tenant endpoint lock failed');
            }
            $agentRows = $agentsSt->fetchAll();
            foreach ($agentRows as $agentRow) {
                if ((int)($agentRow['client_id'] ?? 0) <= 0
                    || (int)($agentRow['client_tenant_id'] ?? 0) !== $tenantId
                    || (string)($agentRow['client_name'] ?? '') === '') {
                    throw new TenantLifecycleInvalid('tenant has an endpoint without valid client lineage');
                }
            }

            $keys = $pdo->prepare(
                'UPDATE enrollment_keys k
                   JOIN clients c ON c.id = k.client_id
                    SET k.is_active = 0
                  WHERE c.tenant_id = ? AND k.is_active = 1'
            );
            if (!$keys instanceof PDOStatement || $keys->execute([$tenantId]) !== true) {
                throw new TenantLifecycleInvalid('tenant enrollment-key shutdown failed');
            }
            $counts['enrollment_keys_disabled'] = $keys->rowCount();

            if (mp_lifecycle_optional_tables_present($pdo,
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='unifi_connections'",
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='unifi_connections'", 1)) {
                $unifi = $pdo->prepare('UPDATE unifi_connections SET is_enabled=0,revision=revision+1,next_sync_at=NULL
                    WHERE tenant_id=? AND is_enabled=1');
                if (!$unifi instanceof PDOStatement || $unifi->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant UniFi reader shutdown failed');
                }
                $counts['unifi_connections_disabled'] = $unifi->rowCount();
            }

            // These outboxes contain frozen tenant data and ordinary cron deliberately ignores
            // non-active tenants. Terminalize their unsent rows now so reactivation cannot release
            // stale customer notifications after the endpoints have moved to the house tenant.
            $alertDeliveries = $pdo->prepare(
                "UPDATE alert_deliveries
                    SET status = 'skipped',
                        last_error = 'Stopped by tenant lifecycle transition'
                  WHERE tenant_id = ? AND status = 'pending'"
            );
            if (!$alertDeliveries instanceof PDOStatement
                || $alertDeliveries->execute([$tenantId]) !== true) {
                throw new TenantLifecycleInvalid('tenant alert-delivery shutdown failed');
            }
            $counts['alert_deliveries_skipped'] = $alertDeliveries->rowCount();

            if (mp_network_alert_lifecycle_tables_present($pdo)) {
                $networkAlertDeliveries = $pdo->prepare(
                    "UPDATE network_alert_deliveries
                        SET status = 'skipped',
                            last_error = 'Stopped by tenant lifecycle transition'
                      WHERE tenant_id = ? AND status = 'pending'"
                );
                if (!$networkAlertDeliveries instanceof PDOStatement
                    || $networkAlertDeliveries->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-alert delivery shutdown failed');
                }
                $counts['network_alert_deliveries_skipped'] = $networkAlertDeliveries->rowCount();

                $networkAlertPolicies = $pdo->prepare(
                    'UPDATE network_alert_policies
                        SET is_enabled = 0, notifications_enabled = 0
                      WHERE tenant_id = ? AND (is_enabled = 1 OR notifications_enabled = 1)'
                );
                if (!$networkAlertPolicies instanceof PDOStatement
                    || $networkAlertPolicies->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-alert policy shutdown failed');
                }
                $counts['network_alert_policies_disabled'] = $networkAlertPolicies->rowCount();
            }

            if (mp_network_rule_lifecycle_tables_present($pdo)) {
                $networkRuleDeliveries = $pdo->prepare(
                    "UPDATE network_rule_deliveries
                        SET status = 'skipped',
                            last_error = 'Stopped by tenant lifecycle transition'
                      WHERE tenant_id = ? AND status = 'pending'"
                );
                if (!$networkRuleDeliveries instanceof PDOStatement
                    || $networkRuleDeliveries->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-rule delivery shutdown failed');
                }
                $counts['network_rule_deliveries_skipped'] = $networkRuleDeliveries->rowCount();

                $networkRuleAlerts = $pdo->prepare(
                    "UPDATE network_rule_alerts
                        SET status='resolved',resolution_reason='policy_disabled',
                            last_observed_at=GREATEST(last_observed_at,opened_at,
                                COALESCE(acked_at,opened_at),UTC_TIMESTAMP()),
                            resolved_at=GREATEST(last_observed_at,opened_at,
                                COALESCE(acked_at,opened_at),UTC_TIMESTAMP())
                      WHERE tenant_id=? AND status IN ('open','acked')"
                );
                if (!$networkRuleAlerts instanceof PDOStatement
                    || $networkRuleAlerts->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-rule incident shutdown failed');
                }
                $counts['network_rule_alerts_resolved'] = $networkRuleAlerts->rowCount();

                $networkRuleStates = $pdo->prepare(
                    "UPDATE network_rule_states SET condition_state='unknown',breach_streak=0,
                        clear_streak=0,observed_value=NULL,last_evaluated_at=GREATEST(last_evaluated_at,UTC_TIMESTAMP())
                      WHERE tenant_id=?"
                );
                if (!$networkRuleStates instanceof PDOStatement
                    || $networkRuleStates->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-rule state shutdown failed');
                }

                $networkRulePolicies = $pdo->prepare(
                    'UPDATE network_rule_policies
                        SET is_enabled=0,notifications_enabled=0
                      WHERE tenant_id=? AND (is_enabled=1 OR notifications_enabled=1)'
                );
                if (!$networkRulePolicies instanceof PDOStatement
                    || $networkRulePolicies->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-rule policy shutdown failed');
                }
                $counts['network_rule_policies_disabled'] = $networkRulePolicies->rowCount();
            }

            // Every run family must become terminal before its shared profile lease is cleared.
            // Otherwise a late report can no longer prove its lease while the durable run remains
            // queued/running forever. Each schema probe preserves code-first additive deployment
            // compatibility, but a metadata failure itself aborts the lifecycle transaction.
            if (mp_network_health_lifecycle_tables_present($pdo)) {
                $networkPollRuns = $pdo->prepare(
                    "UPDATE network_poll_runs
                        SET run_status = 'cancelled', failure_code = '',
                            targets_attempted = 0, targets_reachable = 0, targets_failed = 0,
                            is_truncated = 0,
                            finished_at = GREATEST(COALESCE(started_at, scheduled_at), UTC_TIMESTAMP())
                      WHERE tenant_id = ? AND run_status IN ('queued','running')"
                );
                if (!$networkPollRuns instanceof PDOStatement
                    || $networkPollRuns->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-health run shutdown failed');
                }
                $counts['network_poll_runs_cancelled'] = $networkPollRuns->rowCount();
            }

            if (mp_network_discovery_lifecycle_tables_present($pdo)) {
                $networkScanRuns = $pdo->prepare(
                    "UPDATE network_scan_runs
                        SET run_status = 'cancelled', failure_code = 'lease_released',
                            hosts_attempted = 0, hosts_reachable = 0, devices_identified = 0,
                            is_truncated = 0,
                            finished_at = GREATEST(COALESCE(started_at, queued_at), UTC_TIMESTAMP())
                      WHERE tenant_id = ? AND run_status IN ('queued','running')"
                );
                if (!$networkScanRuns instanceof PDOStatement
                    || $networkScanRuns->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-discovery run shutdown failed');
                }
                $counts['network_scan_runs_cancelled'] = $networkScanRuns->rowCount();
            }

            if (mp_network_interface_lifecycle_tables_present($pdo)) {
                $networkInterfaceRates = $pdo->prepare(
                    "UPDATE network_interfaces i
                       JOIN network_interface_runs r
                         ON r.tenant_id = i.tenant_id AND r.device_id = i.device_id
                        SET i.rate_state = 'unavailable', i.in_bps = NULL, i.out_bps = NULL,
                            i.updated_at = GREATEST(i.updated_at, UTC_TIMESTAMP())
                      WHERE r.tenant_id = ? AND r.run_status = 'running'"
                );
                if (!$networkInterfaceRates instanceof PDOStatement
                    || $networkInterfaceRates->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-interface rate shutdown failed');
                }
                $networkInterfaceRuns = $pdo->prepare(
                    "UPDATE network_interface_runs
                        SET run_status = 'cancelled', failure_code = '', interface_count = 0,
                            sys_uptime_ticks = NULL, report_hash = '', observed_at = NULL,
                            finished_at = GREATEST(started_at, UTC_TIMESTAMP())
                      WHERE tenant_id = ? AND run_status = 'running'"
                );
                if (!$networkInterfaceRuns instanceof PDOStatement
                    || $networkInterfaceRuns->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-interface run shutdown failed');
                }
                $counts['network_interface_runs_cancelled'] = $networkInterfaceRuns->rowCount();
            }

            if (mp_network_lldp_lifecycle_tables_present($pdo)) {
                $networkLldpRuns = $pdo->prepare(
                    "UPDATE network_lldp_runs
                        SET run_status = 'cancelled', failure_code = '', neighbor_count = 0,
                            sys_uptime_ticks = NULL, remote_table_change_ticks = NULL,
                            local_chassis_subtype = NULL, local_chassis_id_hex = '',
                            report_hash = '', observed_at = NULL,
                            finished_at = GREATEST(started_at, UTC_TIMESTAMP())
                      WHERE tenant_id = ? AND run_status = 'running'"
                );
                if (!$networkLldpRuns instanceof PDOStatement
                    || $networkLldpRuns->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-LLDP run shutdown failed');
                }
                $counts['network_lldp_runs_cancelled'] = $networkLldpRuns->rowCount();
            }

            if (mp_network_profile_lifecycle_table_present($pdo)) {
                $networkProfileLeases = $pdo->prepare(
                    'UPDATE network_scan_profiles
                        SET lease_owner_agent_id = NULL, lease_token_hash = NULL,
                            lease_acquired_at = NULL, lease_renewed_at = NULL, lease_expires_at = NULL
                      WHERE tenant_id = ?
                        AND (lease_owner_agent_id IS NOT NULL OR lease_token_hash IS NOT NULL
                          OR lease_acquired_at IS NOT NULL OR lease_renewed_at IS NOT NULL
                          OR lease_expires_at IS NOT NULL)'
                );
                if (!$networkProfileLeases instanceof PDOStatement
                    || $networkProfileLeases->execute([$tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant network-profile lease shutdown failed');
                }
                $counts['network_profile_leases_cleared'] = $networkProfileLeases->rowCount();
            }

            $svcOutbox = $pdo->prepare(
                "UPDATE svc_outbox
                    SET attempts = max_attempts,
                        last_error = 'Stopped by tenant lifecycle transition',
                        next_attempt_at = UTC_TIMESTAMP()
                  WHERE tenant_id = ? AND delivered_at IS NULL AND attempts < max_attempts"
            );
            if (!$svcOutbox instanceof PDOStatement || $svcOutbox->execute([$tenantId]) !== true) {
                throw new TenantLifecycleInvalid('tenant service-outbox shutdown failed');
            }
            $counts['svc_outbox_dead_lettered'] = $svcOutbox->rowCount();

            // Westy has no success/recovery wire event. Terminalize only unsent failure rows so a
            // later reactivation cannot release stale provider incidents for a suspended tenant.
            if (mp_westy_failure_lifecycle_tables_present($pdo)) {
                $westyOutbox = $pdo->prepare(
                    "UPDATE westy_failure_outbox
                        SET attempts=max_attempts, last_error='tenant_lifecycle', next_attempt_at=?,
                            dead_lettered_at=COALESCE(dead_lettered_at, ?)
                      WHERE tenant_id=? AND delivered_at IS NULL AND dead_lettered_at IS NULL"
                );
                $lifecycleAt = gmdate('Y-m-d H:i:s');
                if (!$westyOutbox instanceof PDOStatement
                    || $westyOutbox->execute([$lifecycleAt, $lifecycleAt, $tenantId]) !== true) {
                    throw new TenantLifecycleInvalid('tenant Westy failure-outbox shutdown failed');
                }
                $counts['westy_failure_outbox_dead_lettered'] = $westyOutbox->rowCount();
            }

            // An open investigation of a threat holds a copy of what an attacker may have written, and the job that ends it
            // visits active tenants only. End it here, delete the copy and send no late email.
            if (mp_lifecycle_optional_tables_present($pdo,
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='westy_threat_diagnoses'",
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='westy_threat_diagnoses'", 1)) {
                $endedAt = gmdate('Y-m-d H:i:s');
                foreach ([
                    ["UPDATE westy_diag_sessions SET status='aborted', closed_at=? WHERE tenant_id=? AND status IN ('active','awaiting_approval')
                        AND id IN (SELECT session_id FROM westy_threat_diagnoses WHERE tenant_id=? AND open_key IS NOT NULL)", [$endedAt, $tenantId, $tenantId]],
                    ["UPDATE westy_threat_diagnoses SET state='stopped', reason='stopped', open_key=NULL, threat=NULL, late=NULL, next_at=NULL, finished_at=?
                      WHERE tenant_id=? AND open_key IS NOT NULL", [$endedAt, $tenantId]],
                    // One that is being sent now may still arrive. It is never sent again, also when the tenant comes back.
                    ["UPDATE westy_threat_diagnoses SET mail_state=CASE mail_state WHEN 'pending' THEN '' ELSE 'unknown' END
                      WHERE tenant_id=? AND mail_state IN ('pending','sending')", [$tenantId]],
                ] as $which => [$sql, $values]) {
                    $threats = $pdo->prepare($sql);
                    if (!$threats instanceof PDOStatement || $threats->execute($values) !== true) {
                        throw new TenantLifecycleInvalid('tenant threat-investigation shutdown failed');
                    }
                    if ($which === 1) $counts['westy_threats_stopped'] = $threats->rowCount();
                }
            }

            // The same job follows the memory tests. A test that is set runs at the next restart, and nobody reads its result.
            if (mp_lifecycle_optional_tables_present($pdo,
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='westy_memory_tests'",
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='westy_memory_tests'", 1)) {
                $endedAt = gmdate('Y-m-d H:i:s');
                $memory = $pdo->prepare("UPDATE westy_memory_tests SET step='ended', outcome='left', open_key=NULL, ended_at=?, told_at=?, next_at=NULL WHERE tenant_id=? AND step<>'ended'");
                if (!$memory instanceof PDOStatement || $memory->execute([$endedAt, $endedAt, $tenantId]) !== true) throw new TenantLifecycleInvalid('tenant memory-test shutdown failed');
                $counts['westy_memory_tests_ended'] = $memory->rowCount();
                // One that is being sent now may still arrive. It is never sent again, also when the tenant comes back.
                $mails = $pdo->prepare("UPDATE westy_memory_tests SET mail_state=CASE mail_state WHEN 'pending' THEN '' ELSE 'unknown' END, next_at=NULL WHERE tenant_id=? AND mail_state IN ('pending','sending')");
                if (!$mails instanceof PDOStatement || $mails->execute([$tenantId]) !== true) throw new TenantLifecycleInvalid('tenant memory-test shutdown failed');
            }

            $tools = $pdo->prepare(
                "UPDATE tool_invocations ti
                   JOIN agents a ON a.id = ti.agent_id
                    SET ti.status = 'expired',
                        ti.reason = 'Expired by tenant lifecycle transition',
                        ti.decided_at = COALESCE(ti.decided_at, UTC_TIMESTAMP())
                  WHERE a.tenant_id = ? AND a.is_archived = 0
                    AND ti.status IN ('pending','approved','dispatched')"
            );
            if (!$tools instanceof PDOStatement || $tools->execute([$tenantId]) !== true) {
                throw new TenantLifecycleInvalid('tenant tool-work shutdown failed');
            }
            $counts['tool_invocations_expired'] = $tools->rowCount();

            $patchTargets = $pdo->prepare(
                "UPDATE patch_rollout_targets pt
                   JOIN agents a ON a.id = pt.agent_id
                    SET pt.state = 'failed',
                        pt.last_error = 'Stopped by tenant lifecycle transition'
                  WHERE a.tenant_id = ? AND a.is_archived = 0
                    AND pt.state IN ('pending','installing','installed')"
            );
            if (!$patchTargets instanceof PDOStatement || $patchTargets->execute([$tenantId]) !== true) {
                throw new TenantLifecycleInvalid('tenant patch-work shutdown failed');
            }
            $counts['patch_targets_failed'] = $patchTargets->rowCount();

            $patchRollouts = $pdo->prepare(
                "UPDATE patch_rollouts
                    SET status = 'halted'
                  WHERE tenant_id = ? AND status IN ('running','paused')"
            );
            if (!$patchRollouts instanceof PDOStatement || $patchRollouts->execute([$tenantId]) !== true) {
                throw new TenantLifecycleInvalid('tenant patch-rollout shutdown failed');
            }
            $counts['patch_rollouts_halted'] = $patchRollouts->rowCount();

            $patchSchedules = $pdo->prepare(
                'UPDATE patch_rollout_schedules SET is_enabled=0 WHERE tenant_id=? AND is_enabled=1'
            );
            if (!$patchSchedules instanceof PDOStatement || $patchSchedules->execute([$tenantId]) !== true) {
                throw new TenantLifecycleInvalid('tenant patch-schedule shutdown failed');
            }
            $counts['patch_schedules_disabled'] = $patchSchedules->rowCount();

            // Stage 2: agents are held. Expire active legacy work in one statement
            // before linked jobs/repairs; never lock each computer's historical jobs.
            $jobs = $pdo->prepare(
                script_runs_legacy_sql($pdo, "UPDATE jobs j
                   JOIN agents a ON a.id = j.agent_id
                    SET j.status = 'expired',
                        j.finished_at = COALESCE(j.finished_at, UTC_TIMESTAMP())
                  WHERE a.tenant_id = ? AND a.is_archived = 0
                    AND j.status IN ('queued','running')/*script_run_legacy*/", 'j')
            );
            if (!$jobs instanceof PDOStatement || $jobs->execute([$tenantId]) !== true) {
                throw new TenantLifecycleInvalid('tenant job shutdown failed');
            }
            $counts['jobs_expired'] = $jobs->rowCount();

            $counts['script_run_targets_closed'] = mp_script_run_lifecycle_scope($tenantId,
                static fn(): int => mp_script_run_lifecycle_close($pdo, $tenantId, $runSets));

            $agents = $pdo->prepare(
                'UPDATE agents a
                   JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
                    SET a.origin_tenant_id = IF(a.reclaimed_at IS NULL, a.tenant_id, a.origin_tenant_id),
                        a.origin_client_id = IF(a.reclaimed_at IS NULL, a.client_id, a.origin_client_id),
                        a.origin_client_name = IF(a.reclaimed_at IS NULL, c.name, a.origin_client_name),
                        a.reclaimed_at = COALESCE(a.reclaimed_at, UTC_TIMESTAMP()),
                        a.tenant_id = ?, a.client_id = ?, a.site = \'\',
                        a.site_id = NULL, a.group_id = NULL, a.target_version = \'\'
                  WHERE a.tenant_id = ? AND a.is_archived = 0'
            );
            if (!$agents instanceof PDOStatement
                || $agents->execute([$tenantId, MP_SINGLE_TENANT_ID, $houseClientId, $tenantId]) !== true) {
                throw new TenantLifecycleInvalid('tenant endpoint reclaim failed');
            }
            $counts['agents_reclaimed'] = $agents->rowCount();
            if ($counts['agents_reclaimed'] !== count($agentRows)) {
                throw new TenantLifecycleInvalid('tenant endpoint reclaim was incomplete');
            }
        }

        $newStatus = match ($action) {
            'suspend' => 'suspended',
            'reactivate' => 'active',
            'close' => 'closed',
        };
        $statusSt = $pdo->prepare('UPDATE tenants SET status = ? WHERE id = ? AND status = ?');
        if (!$statusSt instanceof PDOStatement
            || $statusSt->execute([$newStatus, $tenantId, $status]) !== true
            || $statusSt->rowCount() !== 1) {
            throw new TenantLifecycleInvalid('tenant status transition failed');
        }

        $writeAudit($tenant, $action, $counts, $pdo);
        return array_merge($counts, [
            'tenant_id' => $tenantId,
            'status' => $newStatus,
            'house_client_id' => $houseClientId,
        ]);
    });
}

/**
 * Closed owner-table vocabulary for the CLI-only activation safety audit.
 *
 * These are directly tenant-stamped tables, including agents and audit_log (which deliberately
 * inherit rather than participate in tenant_query()). No caller can add a table name at runtime.
 */
function mp_tenant_preflight_owner_tables(): array
{
    return array_merge(tenant_scoped_tables(), ['agents', 'audit_log']);
}

/**
 * The one sanctioned cross-tenant count: a CLI-only, closed, read-only activation audit. (The only
 * other cross-tenant aggregate is first-run setup's yes/no gate, mp_setup_any_user_exists().)
 *
 * Normal product code must never ask for “all tenants” and must use tenant_query(). Stage-A safety
 * is different: it must prove that NO foreign owner exists before pool activation or single-mode
 * rollback. Keeping the SQL inside the seam makes that exception explicit and source-pinnable.
 */
function mp_tenant_preflight_global_counts(PDO $pdo): array
{
    if (PHP_SAPI !== 'cli') {
        throw new LogicException('tenant preflight global audit is CLI-only');
    }

    $ownerTables = mp_tenant_preflight_owner_tables();
    $placeholders = implode(',', array_fill(0, count($ownerTables), '?'));
    $present = $pdo->prepare("SELECT table_name FROM information_schema.tables
        WHERE table_schema = DATABASE() AND table_name IN ($placeholders)");
    $present->execute($ownerTables);
    $presentTables = array_fill_keys(array_map('strtolower', $present->fetchAll(PDO::FETCH_COLUMN)), true);
    $foreignOwnerRows = 0;
    $ownerTablesChecked = 0;
    foreach ($ownerTables as $table) {
        // Additive migrations can intentionally lag a code deploy. Missing owner tables make the
        // preflight incomplete (and therefore NO-GO) without turning the read-only audit into a fatal.
        if (!isset($presentTables[$table])) continue;
        $ownerTablesChecked++;
        // $table comes only from the closed constant-returning function above.
        $foreignOwnerRows += (int)$pdo->query(
            "SELECT COUNT(*) FROM $table WHERE tenant_id IS NOT NULL AND tenant_id <> 1"
        )->fetchColumn();
    }

    return [
        'owner_tables_checked' => $ownerTablesChecked,
        'foreign_owner_rows' => $foreignOwnerRows,
        'agent_client_mismatches' => (int)$pdo->query(
            'SELECT COUNT(*) FROM agents a LEFT JOIN clients c ON c.id = a.client_id
              WHERE a.client_id IS NOT NULL AND (c.id IS NULL OR a.tenant_id <> c.tenant_id)'
        )->fetchColumn(),
        'clientless_active_agents' => (int)$pdo->query(
            'SELECT COUNT(*) FROM agents WHERE is_archived = 0 AND client_id IS NULL'
        )->fetchColumn(),
        'reclaimed_nonhouse_agents' => (int)$pdo->query(
            'SELECT COUNT(*) FROM agents
              WHERE (origin_tenant_id IS NOT NULL AND origin_tenant_id <> 1)
                 OR reclaimed_at IS NOT NULL'
        )->fetchColumn(),
        'bad_active_enrollment_keys' => (int)$pdo->query(
            "SELECT COUNT(*) FROM enrollment_keys k
               LEFT JOIN clients c ON c.id = k.client_id
               LEFT JOIN tenants t ON t.id = c.tenant_id
              WHERE k.is_active = 1
                AND (k.client_id IS NULL OR c.id IS NULL OR c.tenant_id <> 1
                     OR t.id IS NULL OR t.status <> 'active')"
        )->fetchColumn(),
    ];
}

/**
 * Does this database carry the T-2 tenancy schema? (Probed once per request, tolerantly — the
 * column-existence-probe precedent from the earlier migrations.) Production has carried it since
 * 2026-08-09; this exists for pre-T-2 development databases, where single mode keeps working and
 * pool mode must refuse loudly rather than resolve anyone to tenant 1.
 */
function mp_tenant_registry_exists(?PDO $pdo = null): bool
{
    static $exists = null;
    if ($exists === null) {
        try {
            ($pdo ?? db())->query('SELECT 1 FROM tenants LIMIT 0');
            $exists = true;
        } catch (Throwable $e) {
            $exists = false;
        }
    }
    return $exists;
}

/**
 * Resolve a tenant SLUG to its registry row (id, slug, name, status), or null.
 *
 * THE SLUG IS THE CONTRACT (CLAIMS_CONTRACT_V1 §2: `8west:tenant` = the tenant slug, verbatim).
 * Never match on ids — Milepost tenants.id and 8 West ID's tenant ids are independent sequences
 * that happen to agree at 1 today, and matching on them would be a coincidence wearing a join key.
 * The CALLER decides what a non-active status means; this function only reports it.
 */
function tenant_registry_lookup(string $slug, ?PDO $pdo = null): ?array
{
    $st = ($pdo ?? db())->prepare('SELECT id, slug, name, status FROM tenants WHERE slug = ?');
    $st->execute([$slug]);
    $row = $st->fetch();
    return $row === false ? null : $row;
}

/* ══ Phase 7 / Slice B: the cron fan-out list + per-tenant alert recipients ═══════════════════════ */

/**
 * The ACTIVE tenants, in id order — the per-tenant cron loop's fan-out list.
 *
 * SUSPENSION SEMANTICS, pinned here because this list is what enforces them (endgame plan, Slice B):
 * a tenant whose status is not `active` gets NO cron work at all — no offline sweep or alert
 * evaluation, no reminders, no baseline sweep, no delivery drain, no event automation, no
 * scheduled-script dispatch, no patch-rollout progress, no svc emission, and no isolation probe.
 * The lifecycle transition separately terminalizes already-queued notification/service rows so
 * reactivation cannot release stale messages after endpoint ownership has moved.
 *
 * A development database without the T-2 registry: single mode answers the one tenant — today's
 * behaviour — and pool mode answers NOTHING, because a pool without a registry is a
 * misconfiguration that must fail closed, never resolve to tenant 1.
 */
function mp_active_tenants(?PDO $pdo = null): array
{
    if (!mp_tenant_registry_exists($pdo)) {
        return tenant_mode() === 'single' ? [MP_SINGLE_TENANT_ID] : [];
    }
    $st = ($pdo ?? db())->query("SELECT id FROM tenants WHERE status = 'active' ORDER BY id");
    return array_map('intval', $st->fetchAll(PDO::FETCH_COLUMN));
}

/**
 * Run one bounded cron callback for every ACTIVE tenant without letting one tenant starve another.
 *
 * The active-tenant list itself is a global prerequisite and may still throw to the driver. Once the
 * list exists, every tenant-local Throwable is contained and counted; its message, type, tenant id,
 * and stack are deliberately discarded. tenant_scope() owns structural cleanup, so the next callback
 * starts unbound even when the prior callback threw.
 *
 * A job that shares one time limit between its tenants may say who goes first: $order gets the active
 * tenants' ids and returns them in its own order, without those it has nothing to do for.
 *
 * @return array{attempted:int,succeeded:int,failed:int,exit_code:int}
 */
function mp_run_active_tenants(PDO $pdo, callable $callback, ?callable $order = null): array
{
    $result = ['attempted' => 0, 'succeeded' => 0, 'failed' => 0, 'exit_code' => 0];
    $active = mp_active_tenants($pdo);
    foreach ($order === null ? $active : array_intersect($order($active), $active) as $tenantId) {
        $result['attempted']++;
        try {
            tenant_scope((int)$tenantId, $callback);
            $result['succeeded']++;
        } catch (Throwable $e) {
            $result['failed']++;
        }
    }
    if ($result['failed'] > 0) $result['exit_code'] = 1;
    return $result;
}

/**
 * Alert recipients for ONE tenant: ['email_to' => string[], 'webhooks' => array[]].
 *
 * THE HOUSE TENANT (tenant 1) resolves from `cfg('alerts')` exactly as alert_enqueue() always has —
 * same keys, same trim/filter, same webhook config shape — until an administrator explicitly
 * saves a versioned house override. Legacy arrays/NULL never opt the house in. Any OTHER tenant
 * resolves from its own `tenant_settings` row and is IN-APP-ONLY
 * (empty lists) until the T-6 UI stores addresses for it: the config recipients belong to 8 West,
 * and mailing another MSP's alerts to them would be the cross-tenant disclosure this program
 * exists to prevent. Config webhooks are house-only for the same reason.
 *
 * Tolerant of the storage not existing yet (this ships one migration ahead of T-6): a missing
 * `tenant_settings` table means in-app-only for non-house tenants, never an engine failure. The
 * $tenantId is the ALERT's lineage tenant (alert → agents.tenant_id), passed by the caller — never
 * resolved ambiently here, for the same reason the outbox stamps are lineage-derived.
 */
function mp_alert_recipients(PDO $pdo, int $tenantId): array
{
    if ($tenantId === MP_SINGLE_TENANT_ID) {
        $a  = cfg('alerts', []);
        $to = (isset($a['email_to']) && is_array($a['email_to']))
            ? array_values(array_filter(array_map('trim', $a['email_to']), 'strlen')) : [];
        $webhooks = (isset($a['webhooks']) && is_array($a['webhooks'])) ? $a['webhooks'] : [];
        try {
            $st = tenant_query($pdo, 'SELECT alert_email_to FROM tenant_settings WHERE tenant_id = ?', [$tenantId], $tenantId);
            $row = $st->fetch();
            $saved = json_decode((string)($row['alert_email_to'] ?? ''), true);
            if (is_array($saved) && count($saved) === 2 && ($saved['contract'] ?? null) === 'msp-alert-recipients-v1'
                && isset($saved['email_to']) && is_array($saved['email_to']) && array_is_list($saved['email_to'])
                && count($saved['email_to']) <= 40) {
                $valid = true;
                foreach ($saved['email_to'] as $email) {
                    if (!is_string($email) || trim($email) !== $email || strlen($email) > 190
                        || filter_var($email, FILTER_VALIDATE_EMAIL) === false) { $valid = false; break; }
                }
                if ($valid) $to = array_values(array_unique($saved['email_to']));
            }
        } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
        catch (Throwable $e) { /* Missing/unreadable storage preserves the existing house config. */ }
        return ['email_to' => $to, 'webhooks' => $webhooks];
    }
    $none = ['email_to' => [], 'webhooks' => []];
    if ($tenantId <= 0) return $none;
    try {
        $st = tenant_query($pdo, 'SELECT alert_email_to FROM tenant_settings WHERE tenant_id = ?',
                           [$tenantId], $tenantId);
        $row = $st->fetch();
        if ($row === false) return $none;
        $list = json_decode((string)($row['alert_email_to'] ?? ''), true);
        if (!is_array($list)) return $none;
        $to = [];
        foreach ($list as $addr) {
            if (!is_string($addr)) continue;
            $addr = trim($addr);
            if ($addr === '' || strlen($addr) > 190) continue;
            if (filter_var($addr, FILTER_VALIDATE_EMAIL) === false) continue;
            if (!in_array($addr, $to, true)) $to[] = $addr;
        }
        return ['email_to' => $to, 'webhooks' => []];
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        throw $e;   // a seam refusal is a caller bug, never "no recipients"
    } catch (Throwable $e) {
        return $none;   // storage absent (pre-T-6) or unreadable: in-app only, never a wrong send
    }
}
