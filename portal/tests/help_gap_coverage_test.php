<?php
/** Check gap coverage against the released catalog without a database or runbooks. */
declare(strict_types=1);
require_once __DIR__.'/../lib/help_westy.php';
require_once __DIR__.'/../lib/help_gap_questions.php';

function tenant_require(): int
{
    throw new RuntimeException('Runbooks are unavailable in this catalog test.');
}

$failures = [];
function coverage_check(bool $ok, string $message): void
{
    global $failures;
    if (!$ok) $failures[] = $message;
}

/** The pre-coverage matcher removed stop words after taking the first eight distinct tokens. */
function coverage_query_tokens(string $question): array
{
    $stop = ['a', 'an', 'and', 'are', 'at', 'can', 'do', 'does', 'for', 'get', 'how', 'i', 'in',
        'is', 'it', 'me', 'my', 'of', 'on', 'or', 'the', 'this', 'to', 'what', 'when', 'where',
        'which', 'who', 'why', 'with', 'you', 'your'];
    return array_diff(help_catalog_search_tokens(help_catalog_search_query($question), 8), $stop);
}

/** On a mismatch, show the hit/total for each attached row using the catalog's prefix matcher. */
function coverage_scores(array $matches, array $set, array $tokens): string
{
    $hits = array_fill_keys(array_column($matches, 'id'), 0);
    $total = 0;
    foreach (array_diff($tokens, MP_HELP_WESTY_FILLER) as $token) {
        $hasToken = static fn(array $row): bool => mp_help_westy_title_hit($row['title'], $row['keywords'], [$token]);
        $weight = intdiv(1000, 1 + max(1, count(array_filter($set, $hasToken))));
        $total += $weight;
        foreach (array_filter($matches, $hasToken) as $row) $hits[$row['id']] += $weight;
    }
    $scores = [];
    foreach ($hits as $id => $hit) $scores[] = "$id $hit/$total";
    return $scores ? implode(', ', $scores) : "no matches 0/$total";
}

foreach ([0 => 500, 1 => 500, 5 => 166] as $df => $weight) {
    coverage_check(mp_help_westy_coverage_weight($df) === $weight, "Expected weight $weight for df=$df.");
}
$three = [
    ['id' => 'calibrate', 'title' => 'Calibrate', 'keywords' => ['calibration']],
    ['id' => 'setup', 'title' => 'Setup', 'keywords' => ['please', 'our']],
    ['id' => 'runbook-1', 'section' => 'runbook', 'title' => 'Setup', 'keywords' => []],
];
$flags = static fn(array $tokens): array => array_column(mp_help_westy_mark_covers($three, $three, $tokens), 'covers');
coverage_check($flags(['calib', 'absent']) === [false, false, false], 'Exactly 500/1000 must leave a gap.');
coverage_check($flags(['calib', 'set']) === [true, false, false], 'A prefix counts once per row, including runbooks.');
coverage_check($flags(['please', 'our']) === [false, false, false], 'Filler alone has zero total weight.');
coverage_check($flags(['calib', 'please', 'our']) === [true, false, false], 'Filler must be excluded from the total.');

// Five visible rows share three tokens. Together those tokens weigh 498, just below one unique token.
$commonSet = [$three[0]];
for ($i = 1; $i <= 5; $i++) $commonSet[] = ['id' => 'common-'.$i, 'title' => 'Alpha beta gamma', 'keywords' => []];
$marked = mp_help_westy_mark_covers(array_slice($commonSet, 0, 2), $commonSet, ['calib', 'alpha', 'beta', 'gamma']);
coverage_check(array_column($marked, 'covers') === [true, false], 'Three prefixes at df=5 must weigh 498 against a unique prefix at 500.');
coverage_check(mp_help_gap_covered([['covers' => false], ['id' => 'legacy']]), 'A legacy row still covers the question.');
coverage_check(mp_help_gap_covered([['covers' => false], ['covers' => true]]), 'Any covering row is enough.');
coverage_check(!mp_help_gap_covered([]), 'An empty match list cannot cover the question.');

$setup = [
    ['how do I map UniFi sites to Milepost clients?', 'mp-unifi-sites'],
    ["how do I connect a client's UniFi network", 'mp-unifi-connection'],
    ['who gets alert emails', 'mp-alert-emails'],
    ['how do I add our company logo', 'mp-company-branding'],
    ['how do I set up SNMP for a switch', 'mp-snmp-setup'],
];
$keep = [
    'admin' => array_merge($setup, [
        ['how do I set up Bitdefender for a client', 'mp-bitdefender-install'],
        ['how do I install Bitdefender on several computers', 'mp-bitdefender-install'],
        ['how do I replace a computer that has included Bitdefender protection', 'mp-bitdefender-replacement'],
        ['how do I approve a script', 'mp-approvals'],
        ['how do I roll back an update plan', 'mp-update-plans'],
        ['how do I export the audit log', 'mp-audit-trail'],
    ]),
    'tech' => [
        ['how do I add a computer', 'mp-add-computer'],
        ['how do I rename a computer', 'mp-computer-page'],
        ['how do I mute an alert', 'mp-work-alert'],
        ['how do I log time on a ticket', 'desk-time'],
        ['how does a client reset their password', 'id-reset-password'],
        ['how do I clear the print spooler', 'mp-alert-printing'],
        ['how does a customer add a passkey', 'id-passkey-add'],
        ['what does last seen mean', 'mp-computer-page'],
        ['how do I set up Bitdefender for a client', 'mp-bitdefender-install'],
        ['how do I install Bitdefender on several computers', 'mp-bitdefender-install'],
        ['what does needs attention mean', 'mp-needs-attention'],
    ],
];
$gaps = [
    ['how do I change the backup retention period', null],
    ['how do I export computer warranty dates', null],
    ['how do I set up a VPN for a client', null],
    ['how do I connect QuickBooks to Milepost', null],
    ['how do I uninstall the agent from a computer', null],
    ['how do I add a printer to a computer', null],
    ['how do I patch a Mac', null],
];

foreach ($keep as $role => $questions) {
    $user = ['role' => $role, 'tenant_id' => 1];
    $set = mp_help_set($user);
    foreach (array_merge($questions, $gaps) as [$question, $expectedId]) {
        $tokens = coverage_query_tokens($question);
        $matches = mp_help_westy_matches($user, $question);
        $ranked = help_catalog_search($set, $question, count($set));
        $eligible = array_filter($ranked, static fn(array $row): bool => $row['title_or_keyword_hit']
            && mp_help_westy_title_hit($row['title'], $row['keywords'], $tokens));
        $ids = array_column($matches, 'id');
        $oldIds = array_column(array_slice($eligible, 0, 3), 'id');
        $covered = mp_help_gap_covered($matches);
        $flagsById = array_column($matches, 'covers', 'id');
        $correctCoverage = $expectedId === null ? !$covered : $covered && ($flagsById[$expectedId] ?? null) === true;
        if (!$matches || $ids !== $oldIds || !$correctCoverage) {
            $expected = $expectedId ?? 'GAP with an incidental match';
            coverage_check(false, "$role '$question' expected $expected and guide order ".implode(', ', $oldIds)
                .'. Actual hit/total '.coverage_scores($matches, $set, $tokens));
        }
    }
}

$adminSet = mp_help_set(['role' => 'admin', 'tenant_id' => 1]);
$setupIds = array_column($setup, 1);
foreach ($setup as [$question, $id]) {
    $dropLists = $id === 'mp-unifi-sites' ? [[$id], $setupIds] : [$setupIds];
    foreach ($dropLists as $drop) {
        if ($id === 'mp-snmp-setup') $drop[] = 'mp-device-scan';
        $set = array_diff_key($adminSet, array_flip($drop));
        $tokens = coverage_query_tokens($question);
        $matches = mp_help_westy_pick($set, $question, $tokens);
        if (mp_help_gap_covered($matches) || ($id === 'mp-unifi-sites' && ($matches[0]['id'] ?? null) !== 'mp-westy-chat')) {
            coverage_check(false, "'$question' after removing ".implode(', ', $drop).' returned hit/total '.coverage_scores($matches, $set, $tokens));
        }
    }
}

if ($failures) {
    fwrite(STDERR, implode("\n", $failures)."\n");
    exit(1);
}
echo "Help gap coverage checks passed\n";
