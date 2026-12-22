<?php
/**
 * Every SQL statement in the Phase 2D ledger store is checked against the tenancy seam WITHOUT a
 * database.
 *
 * This test exists because of a defect an adversarial review found on 2026-09-13: a statement
 * that read only `agents` was routed through tenant_prepare(), which refuses any statement that
 * touches no registered tenant-scoped table — so every reconcile would have thrown, the endpoint
 * page would have silently dropped the Bitdefender card, and the confirmation POST would have
 * 500'd. The hermetic suite never executes the store, so nothing caught it.
 *
 * The rule here is the one the seam enforces at runtime, evaluated at test time over the source:
 *  - a statement handed to tenant_prepare() must touch a registered scoped table AND carry an
 *    explicit tenant predicate for every scoped table it touches;
 *  - a statement prepared directly must still carry `tenant_id = :tenant` (the pattern the rest
 *    of the tree uses for agents-only reads), so a raw prepare can never widen a read.
 */
declare(strict_types=1);

// tenancy.php pulls bootstrap.php, which needs a config.php. Bootstrap's own owner-preflight hook
// turns the missing-config exit into a catchable exception, and PHP declares a file's top-level
// functions at compile time, so the seam's pure functions are usable with no config and no DB.
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try {
    require_once __DIR__ . '/../lib/tenancy.php';
} catch (RuntimeException $e) {
    // expected without a config.php; the seam functions are already declared
}
if (!function_exists('tenant_sql_scoped_tables') || !function_exists('tenant_sql_predicate_gaps')) {
    fwrite(STDERR, "the tenancy seam functions did not load\n");
    exit(2);
}
// One top-level `const` the predicate verifier reads is defined by executing tenancy.php, which
// stopped at the bootstrap require. It is a plain list of uppercase SQL words; rebuild it from
// the source by matching exactly those words — no evaluation of source text.
if (!defined('MP_SQL_NOT_AN_ALIAS')) {
    $tenancySource = str_replace(["\r\n", "\r"], "\n", (string)file_get_contents(__DIR__ . '/../lib/tenancy.php'));
    if (preg_match('/^const MP_SQL_NOT_AN_ALIAS = \[(.*?)\];/ms', $tenancySource, $constMatch) !== 1
        || preg_match("/^[\\s,]*(?:'[A-Z_]+'[\\s,]*)+$/", $constMatch[1]) !== 1) {
        fwrite(STDERR, "MP_SQL_NOT_AN_ALIAS could not be rebuilt from tenancy.php\n");
        exit(2);
    }
    preg_match_all("/'([A-Z_]+)'/", $constMatch[1], $words);
    define('MP_SQL_NOT_AN_ALIAS', $words[1]);
}

$PASS = 0;
$FAIL = 0;
function seam_t(string $name, bool $ok): void
{
    global $PASS, $FAIL;
    if ($ok) { $PASS++; echo "PASS  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

// The store under test. The override exists so the suite can be pointed at an older revision to
// prove it actually fails on the defect it was written for; CI always runs it on the tree.
$storePath = getenv('MP_SEAM_TEST_STORE_PATH') ?: __DIR__ . '/../lib/bitdefender_deploy_store.php';
$source = (string)file_get_contents($storePath);
$source = str_replace(["\r\n", "\r"], "\n", $source);
// The reader statements splice the column list in through a constant. Scope does not depend on
// the column list, so fold that one concatenation back into the literal before extraction.
$source = str_replace("' . MP_BD_DEPLOY_COLUMNS . '", ' id ', $source);

/* ── statements handed to the seam ─────────────────────────────────────────────────────────── */
preg_match_all("/tenant_prepare\\(\\\$pdo,\\s*'((?:[^'\\\\]|\\\\.)*)'/s", $source, $seamMatches);
$seamStatements = $seamMatches[1];
seam_t('S1 the store hands statements to the seam', count($seamStatements) >= 8);

$unscoped = [];
$gapped = [];
foreach ($seamStatements as $sql) {
    // A concatenated suffix (the unlinked-only guard) is not part of the literal; the predicate
    // the seam checks is in the literal already.
    if (tenant_sql_scoped_tables($sql) === []) $unscoped[] = trim(preg_replace('/\s+/', ' ', $sql));
    if (tenant_sql_predicate_gaps($sql) !== []) $gapped[] = trim(preg_replace('/\s+/', ' ', $sql));
}
seam_t('S2 every statement handed to the seam touches a registered tenant-scoped table'
    . ($unscoped === [] ? '' : ' — refused: ' . implode(' | ', $unscoped)), $unscoped === []);
seam_t('S3 every statement handed to the seam carries its explicit tenant predicate'
    . ($gapped === [] ? '' : ' — gaps: ' . implode(' | ', $gapped)), $gapped === []);

/* ── statements prepared directly ───────────────────────────────────────────────────────────── */
preg_match_all("/\\\$pdo->prepare\\(\\s*'((?:[^'\\\\]|\\\\.)*)'/s", $source, $rawMatches);
$rawStatements = $rawMatches[1];
$rawWithoutPredicate = [];
$rawOnScopedTable = [];
foreach ($rawStatements as $sql) {
    $flat = trim(preg_replace('/\s+/', ' ', $sql));
    // The tenant registry itself is keyed by the tenant's own id; that lookup IS the predicate.
    $registryLookup = preg_match('/^SELECT [a-z_, ]+ FROM tenants WHERE id = \?/', $flat) === 1;
    if (!$registryLookup && !str_contains($sql, 'tenant_id = :tenant')) $rawWithoutPredicate[] = $flat;
    // A statement that DOES touch a registered scoped table must go through the seam, not around it.
    if (tenant_sql_scoped_tables($sql) !== []) $rawOnScopedTable[] = trim(preg_replace('/\s+/', ' ', $sql));
}
seam_t('S4 every directly prepared statement still carries tenant_id = :tenant'
    . ($rawWithoutPredicate === [] ? '' : ' — missing: ' . implode(' | ', $rawWithoutPredicate)), $rawWithoutPredicate === []);
seam_t('S5 no statement on a registered scoped table bypasses the seam'
    . ($rawOnScopedTable === [] ? '' : ' — bypassed: ' . implode(' | ', $rawOnScopedTable)), $rawOnScopedTable === []);

/* ── the two ledger tables are registered, so the seam can protect them ────────────────────── */
seam_t('S6 both ledger tables are registered with the tenancy seam',
    in_array('bitdefender_deployments', tenant_scoped_tables(), true)
    && in_array('bitdefender_deployment_events', tenant_scoped_tables(), true));

/* ── nothing in the store is built by string interpolation of a caller value ───────────────── */
seam_t('S7 no SQL in the store interpolates a variable into the statement text',
    preg_match("/tenant_prepare\\(\\\$pdo,\\s*\"/", $source) !== 1
    && preg_match("/\\\$pdo->prepare\\(\\s*\"/", $source) !== 1);

require_once __DIR__ . '/../lib/bitdefender_deploy.php';
require_once __DIR__ . '/../lib/security_gateway.php';
seam_t('only a non-null customer evidence reason blocks the packages branch',
    preg_match('/\$(\w+)\s*=\s*bd_customer_evidence_reason\(\$owner, \$catalogue, \$inventory, \$clientBound\);\s*'
        . 'if\s*\(\$\1 !== null\)\s*\{\s*\$eligibility = \[\'ok\' => false, \'reason\' => \$\1\];\s*'
        . '\} else \{\s*\$packages = \$catalogue\[\'data\'\];/', $source) === 1);
$eligible = ['ok' => true, 'reason' => 'ok'];
$computer = ['id' => 11, 'hostname' => 'FRONT-DESK'];
$matches = bd_deploy_match_candidates($computer, []);
seam_t('an empty customer catalogue explains the missing package even for an eligible computer',
    bd_deploy_catalogue_eligibility($eligible, [], $matches) === ['ok' => false, 'reason' => 'no_package_available']);
$matches = bd_deploy_match_candidates($computer, [['name' => 'Front-Desk', 'endpoint_ref' => 'ep_' . str_repeat('a', 32)]]);
seam_t('a computer with the same name still takes precedence over an empty customer catalogue, and asks',
    bd_deploy_catalogue_eligibility($eligible, [], $matches) === ['ok' => false, 'reason' => 'match_needs_answer']);
seam_t('an empty legacy catalogue has the same reason and preserves an existing eligibility refusal',
    bd_deploy_catalogue_eligibility($eligible, []) === ['ok' => false, 'reason' => 'no_package_available']
    && bd_deploy_catalogue_eligibility(['ok' => false, 'reason' => 'deployment_in_flight'], [])['reason'] === 'deployment_in_flight');

preg_match('/^function bd_deploy_handle_request\(.*?^\}/ms', $source, $handlerMatch);
$handler = $handlerMatch[0] ?? '';
seam_t('the installation handler has no unaudited error return',
    $handler !== '' && preg_match('/return\s*\[\s*[\'"]err[\'"]/', $handler) === 0);
foreach ([
    "'role_not_allowed'", "'confirmation_mismatch'", "'package_ref_invalid'", "'tenant_not_enabled'",
    '$context[\'eligibility\'][\'reason\']', "'package_not_offered'", 'bd_customer_review_refusal(',
    "'deployment_in_flight'", "'replacement_requires_preparation'", "'replacement_not_included'",
    '$e->getMessage()', "'create_failed'",
] as $reason) {
    seam_t("a refusal with $reason goes through the audit helper",
        preg_match('/return\s+bd_deploy_refuse\(\s*\$user,\s*\$agentRow,\s*' . preg_quote($reason, '/') . '/', $handler) === 1);
}
seam_t('both the refused benefit context and the benefit or replacement response without an intent are audited',
    preg_match_all('/return\s+bd_deploy_refuse\(\s*\$user,\s*\$agentRow,\s*\'benefit_refused\'/', $handler) === 2
    && preg_match('/if\s*\(\$level === \'err\' && \$intentId === null\)\s*\{\s*return bd_deploy_refuse/', $handler) === 1);
seam_t('confirmation accepts surrounding whitespace and keeps its case-sensitive comparison',
    preg_match('/!is_string\(\$post\[\'confirm\'\] \?\? null\) \|\| !hash_equals\(bd_deploy_confirmation\(\), trim\(\$post\[\'confirm\'\]\)\)/', $handler) === 1);

echo "\n" . ($FAIL === 0 ? 'BITDEFENDER DEPLOY STORE SEAM TESTS PASSED' : 'BITDEFENDER DEPLOY STORE SEAM TESTS FAILED')
    . " ($PASS pass, $FAIL fail)\n";
exit($FAIL === 0 ? 0 : 1);
