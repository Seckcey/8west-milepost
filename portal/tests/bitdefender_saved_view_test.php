<?php
/** The Computers tab drawn from saved status. With --html it prints the synthetic page for the browser test. */
declare(strict_types=1);
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
require_once __DIR__ . '/../lib/bitdefender_saved_view.php';
$passed = 0;
function sv_check(bool $ok, string $what): void
{
    global $passed;
    if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); }
    $passed++;
}
$now = gmmktime(14, 31, 0, 12, 22, 2026);
$row = static fn(int $id, string $key, string $name, array $state = [], array $next = []): array => [
    'agent' => ['id' => $id, 'client_id' => 21, 'hostname' => $name, 'os_name' => 'Windows 11', 'agent_version' => '1.40.2', 'last_seen_at' => '2026-12-22 14:20:00', 'capabilities_json' => '["powershell_jobs"]'],
    'state' => $state + ['key' => $key, 'label' => MP_BD_COMPUTER_STATES[$key], 'why' => 'Because.', 'since' => null, 'av_status' => null, 'notes' => []],
    'client' => 'Dune & Co', 'name' => $name,
    'next' => $next + ['text' => 'Review protection', 'href' => 'agent.php?id=' . $id . '&tab=actions#bitdefender-deploy']];
$list = ['rows' => [
        $row(1, 'unprotected', '<b>front</b>', ['av_status' => 'none_seen', 'notes' => ['A "note" <i>here</i>']], ['text' => 'Install protection', 'href' => 'bitdefender.php?tab=computers&client_id=21&agent_id=1#client-installation']),
        $row(2, 'protected', 'back-office')],
    'counts' => ['unprotected' => 1, 'look' => 0, 'protected' => 200, 'unknown' => 9], 'total' => 210, 'covered' => 205, 'no_av' => 1, 'matches' => 210, 'page' => 2, 'pages' => 3,
    'oldest' => $now - 360, 'newest' => $now - 360, 'late' => 0, 'failed' => [], 'unlinked' => null, 'reported' => null, 'active_licenses' => null];
$names = [21 => 'Dune & Co', 22 => 'Harbor', 23 => 'alpha', 24 => 'Bay', 25 => 'Cove', 26 => 'Dock', 27 => 'Echo'];
$plain = ['state' => '', 'q' => '', 'page' => 1];
$draw = static function (array $change = [], array $view = [], int $client = 21, bool $whole = true) use ($list, $names, $plain, $now): string {
    ob_start();
    $whole ? mp_bd_saved_render($change + $list, $view + $plain, $client, $names, 'token"x', $now) : mp_bd_saved_render_results($change + $list, $view + $plain, $client, $names, $now);
    return (string)ob_get_clean();
};
if (in_array('--html', $argv, true)) {
    echo json_encode(['page' => $draw(), 'fresh' => $draw(['oldest' => $now, 'newest' => $now, 'matches' => 211, 'total' => 211], whole: false), 'all' => $draw(client: 0)], JSON_THROW_ON_ERROR);
    exit;
}

/* ── The address ── */
sv_check(mp_bd_saved_list_query([]) === $plain, 'nothing chosen');
sv_check(mp_bd_saved_list_query(['state' => 'look', 'q' => '  50%_"x ', 'page' => '7']) === ['state' => 'look', 'q' => '50%_"x', 'page' => 7], 'state, search and page');
sv_check(mb_strlen(mp_bd_saved_list_query(['q' => str_repeat('é', 500)])['q']) === MP_BD_SAVED_SEARCH_MAX, 'a long search is cut between characters');
foreach ([['state' => 'other'], ['state' => ['look']], ['q' => ['a']], ['q' => "\xff"], ['page' => '0'], ['page' => '-1'], ['page' => '01'], ['page' => ['1']], ['page' => '9999999']] as $bad) {
    sv_check(mp_bd_saved_list_query($bad) === null, 'refused: ' . json_encode($bad, JSON_PARTIAL_OUTPUT_ON_ERROR));
}
sv_check(mp_bd_saved_list_url(21, ['state' => 'look', 'q' => 'a&b #1', 'page' => 3], true) === 'bitdefender.php?tab=computers&client_id=21&state=look&q=a%26b+%231&page=3&fragment=computers', 'the address of a fragment');
sv_check(mp_bd_saved_list_url(0, $plain) === 'bitdefender.php?tab=computers&client_id=0', 'the plain address');

/* ── When it was checked ── */
foreach ([[0, 'less than a minute ago (14:31 UTC)'], [60, '1 minute ago (14:30 UTC)'], [360, '6 minutes ago (14:25 UTC)'], [3600, '1 hour ago (13:31 UTC)'],
    [72000, '20 hours ago (Dec 21, 18:31 UTC)'], [-30, 'less than a minute ago (14:31 UTC)']] as [$age, $text]) sv_check(mp_bd_saved_when($now - $age, $now) === $text, $text);
$html = $draw();
sv_check(str_contains($html, 'Checked 6 minutes ago (14:25 UTC).') && !str_contains($html, 'data-bd-failed') && !str_contains($html, 'older than usual'), 'a client: one time, no warning');
sv_check(str_contains($draw(['oldest' => $now - 7200, 'late' => 3], [], 0), 'Oldest check 2 hours ago (12:31 UTC), newest 6 minutes ago (14:25 UTC).'), 'all clients: the oldest first, because it is the one that matters');
$same = $draw(['oldest' => $now - 400, 'newest' => $now - 380], [], 0);
sv_check(str_contains($same, 'Checked 6 minutes ago (14:24 UTC).') && !str_contains($same, 'Oldest check'), 'one time when both would read the same');
sv_check(str_contains($draw(['late' => 3], [], 0), 'The checks of 3 clients are older than usual.'), 'late checks are counted');
$none = $draw(['oldest' => null, 'newest' => null, 'covered' => 0]);
sv_check(str_contains($draw(['oldest' => null, 'newest' => null, 'covered' => 0, 'expired' => $now - 93600]), 'Last checked 26 hours ago (Dec 21, 12:31 UTC). That is too long ago to show.'), 'the time of the last check stays when it is too old to show');
sv_check(str_contains($draw(['oldest' => null, 'newest' => null, 'covered' => 0, 'expired' => $now - 93600], [], 0), 'Newest check 26 hours ago (Dec 21, 12:31 UTC). That is too long ago to show.'), 'for all clients it is the newest of them');
sv_check(str_contains($none, 'There is no current check to show.') && str_contains($none, '<small>no current check</small>') && !str_contains($none, 'of 0 checked') && !str_contains($none, 'data-bd-unchecked'), 'no check is said, once for all computers');
sv_check(!str_contains($draw(['oldest' => null, 'newest' => null, 'covered' => 0, 'total' => 0, 'matches' => 0, 'rows' => []]), 'no current check'), 'a client without computers misses no check');
$failed = $draw(['failed' => [21 => ['at' => $now - 60, 'code' => 'busy', 'shown' => true]]]);
sv_check(str_contains($failed, 'Checked 6 minutes ago') && str_contains($failed, 'The last try, 1 minute ago (14:30 UTC), failed: Bitdefender was busy. The earlier answer is shown.'), 'a failure stands apart from the answer');
sv_check(!str_contains($draw(['failed' => [21 => ['at' => $now, 'code' => 'slow', 'shown' => false]]]), 'earlier answer'), 'no earlier answer is claimed when there is none');
$many = $draw(['failed' => array_fill_keys(array_keys($names), ['at' => $now, 'code' => 'slow', 'shown' => true])], [], 0);
sv_check(str_contains($many, 'failed for 7 clients: alpha, Bay, Cove, Dock, Dune &amp; Co and 2 more.'), 'failed clients are named, five at most');

/* ── The list ── */
sv_check(!str_contains($html, '<b>front') && str_contains($html, '&lt;b&gt;front&lt;/b&gt;') && !str_contains($html, '<i>here') && str_contains($html, 'data-bd-csrf="token&quot;x"'), 'every text is escaped');
sv_check(substr_count($html, 'data-bd-computer-row') === 2 && str_contains($html, MP_BD_NO_AV) && str_contains($html, 'of 205 checked'), 'rows and totals');
sv_check(str_contains($html, 'data-bd-unchecked>5 computers have no current check. For those, Milepost shows only what it knows itself.</p>') && str_contains($html, 'not enough evidence to decide'), 'computers without a check are said for the whole list, not under one count');
sv_check(str_contains($draw(['covered' => 209]), 'data-bd-unchecked>1 computer has no current check. For it, Milepost shows only what it knows itself.</p>') && !str_contains($draw(['covered' => 210]), 'data-bd-unchecked'), 'one of them, and none');
sv_check(str_contains($html, 'class="btn-ghost btn-sm" href="bitdefender.php?tab=computers&amp;client_id=21&amp;agent_id=1#client-installation">Install protection'), 'the next step');
sv_check(preg_match('/<form(?![^>]*method="get")/', $html) === 0, 'the list can submit nothing but a search');
$view = ['state' => 'protected', 'q' => 'a&"b', 'page' => 2];
$filtered = $draw(['matches' => 130], $view);
sv_check(str_contains($filtered, '130 of 210 computers match.') && str_contains($filtered, 'value="a&amp;&quot;b"') && str_contains($filtered, '<input type="hidden" name="state" value="protected">'), 'the search keeps the state');
sv_check(str_contains($filtered, 'rel="next" href="bitdefender.php?tab=computers&amp;client_id=21&amp;state=protected&amp;q=a%26%22b&amp;page=3#client-computers"'), 'the next page keeps state and search');
sv_check(str_contains($filtered, 'rel="prev" href="bitdefender.php?tab=computers&amp;client_id=21&amp;state=protected&amp;q=a%26%22b#client-computers"'), 'the first page has no number');
sv_check(preg_match('/href="([^"]+)"[^>]*>Cannot tell/', $filtered, $m) === 1 && !str_contains($m[1], 'page=') && str_contains($m[1], 'q=a'), 'another state starts at its first page');
sv_check(substr_count($filtered, 'aria-current="true"') === 1, 'one state is marked');
sv_check(!str_contains($draw(['page' => 1, 'pages' => 1]), 'Pages of computers'), 'no pager for one page');
foreach ([[['q' => 'zzz'], 'No computers match your search.'], [['state' => 'look'], 'No computers match this filter.'], [['state' => 'look', 'q' => 'zzz'], 'No computers match this filter and search.']] as [$asked, $said]) {
    sv_check(str_contains($draw(['rows' => [], 'matches' => 0], $asked), '<p class="bd-empty">' . $said . '</p>'), 'nothing found: ' . $said);
}
$zero = $draw(['rows' => [], 'matches' => 0, 'total' => 0, 'covered' => 0, 'oldest' => null, 'newest' => null, 'counts' => array_fill_keys(array_keys(MP_BD_COMPUTER_STATES), 0)]);
sv_check(str_contains($zero, 'No managed computers in this view.') && !str_contains($zero, 'type="search"'), 'a client without computers');
$other = $draw(['unlinked' => [['name' => '<u>spare</u>', 'mapping_state' => 'needs_review', 'protection_state' => 'agent_current', 'detail_state' => 'complete', 'license_state' => 'active']], 'reported' => 3, 'active_licenses' => 2]);
sv_check(str_contains($other, '1 computer in Bitdefender is') && str_contains($other, '&lt;u&gt;spare') && str_contains($other, 'Two links disagree') && str_contains($other, 'License: Active'), 'computers only Bitdefender knows');

/* ── The client's connection and the account ── */
$unconnected = $draw(['report' => 'not_connected']);
sv_check(str_contains($unconnected, 'is not connected to a Bitdefender company yet.') && str_contains($unconnected, '<a href="bitdefender.php?tab=setup&amp;client_id=21">Open Client setup</a>'), 'a client that is not connected: where to connect it');
$looked = 'Until then, Milepost looks for its computers in the list of your whole Bitdefender account.';
sv_check(strpos($unconnected, 'is not connected to a Bitdefender company yet.') < strpos($unconnected, 'data-bd-checked') && str_contains($unconnected, $looked), 'that comes first, with the list its check is about');
sv_check(!str_contains($draw(['report' => 'not_connected', 'oldest' => null, 'newest' => null, 'covered' => 0]), $looked), 'and no list is named when none counts');
sv_check(!str_contains($html, 'Client setup') && !str_contains($html, 'Account report'), 'nothing of it otherwise');
$account = static fn(array $payload, array $more = []): array => ['account' => $more + ['state' => 'ok', 'level' => 'current', 'checked_at' => $now - 60, 'failed_at' => null, 'failure_code' => '',
    'payload' => $payload + ['configured' => true, 'enabled' => true, 'last_source_mode' => 'live', 'sync_health' => ['last_success_at' => '2026-12-22T14:00:00Z']]]];
$known = $draw($account([]));
sv_check(str_contains($known, 'Account report: Connected account · Last account refresh Dec 22, 2026 14:00 UTC') && !str_contains($known, 'Test evidence'), 'the account report and its time');
sv_check(strpos($known, 'data-bd-checked') < strpos($known, 'bd-tiles') && strpos($known, 'bd-tiles') < strpos($known, 'Account report:'), 'only the time of the list stands above the counts');
sv_check(str_contains($draw($account([]) + ['rows' => [], 'matches' => 0, 'total' => 0, 'covered' => 0]), 'Account report: Connected account'), 'a client without computers has it too');
$mock = $draw($account(['last_source_mode' => 'mock']));
sv_check(str_contains($mock, '<strong>Test evidence</strong>') && strpos($mock, 'Test evidence') < strpos($mock, 'bd-tiles'), 'test data says so before the counts');
sv_check(str_contains($draw($account([], ['level' => 'expired', 'checked_at' => $now - 90000])), 'Account report: Last checked Dec 21, 13:31 UTC. That is too long ago to show.'), 'an account report that is too old is not shown');
sv_check(str_contains($draw($account([], ['level' => 'none', 'checked_at' => null, 'failed_at' => $now, 'failure_code' => 'busy'])), 'Account report: Bitdefender could not be read for this yet.'), 'nor one that was never read');

/* ── A few answers shown together ── */
$one = static fn(string $level, ?int $checked, ?int $failed = null): array => ['level' => $level, 'checked_at' => $checked, 'failed_at' => $failed, 'failure_code' => 'slow'];
sv_check(mp_bd_saved_answer_words([$one('current', $now - 60), null, $one('late', $now - 7200)], $now) === ['checked' => 'Checked 2 hours ago (12:31 UTC).', 'late' => 'This check is older than usual.', 'failed' => ''],
    'the oldest time speaks for all of them');
sv_check(mp_bd_saved_answer_words([$one('expired', $now - 90000), $one('none', null, $now - 60)], $now) === ['checked' => '', 'late' => '',
    'failed' => 'The last try, 1 minute ago (14:30 UTC), failed: Bitdefender took too long to answer. Milepost keeps trying.'], 'an answer nobody sees gives no time, and is not called shown');
sv_check(str_contains(mp_bd_saved_answer_words([$one('current', $now, $now)], $now)['failed'], 'The earlier answer is shown.'), 'one that is shown is');
$setup = static fn(array $companies, array $plan, array $made): string => mp_bd_saved_answer_words(['the company list' => $companies, 'the plan' => $plan, 'the creation results' => $made], $now)['failed'];
$fine = $one('current', $now);
sv_check($setup($fine, ['failure_code' => 'unavailable'] + $one('none', null, $now - 60), $fine) === 'The last try to read the plan, 1 minute ago (14:30 UTC), failed: Bitdefender gave no usable answer. Milepost keeps trying.',
    'one of several is missing: the line names it, and does not say that nobody could reach Bitdefender');
sv_check($setup($fine, ['failure_code' => 'unavailable'] + $one('current', $now - 90, $now - 60), $one('current', $now - 90, $now)) === 'The last try to read the plan and the creation results, less than a minute ago (14:31 UTC), failed: Bitdefender gave no usable answer. The earlier answer is shown. Milepost keeps trying.',
    'two share one line, with the newer time, and only what is true for both');
sv_check($setup(...array_fill(0, 3, $one('current', $now - 90, $now - 60))) === 'The last try, 1 minute ago (14:30 UTC), failed: Bitdefender took too long to answer. The earlier answer is shown. Milepost keeps trying.', 'when all of them failed, none is named');
sv_check(mp_bd_saved_missing($one('late', $now)) === null && mp_bd_saved_missing(null) === 'Not checked yet. Milepost checks this in the background.', 'what to say instead of an answer');

/* ── What the script gets ── */
$all = $draw([], [], 0);
sv_check(str_contains($html, 'data-bd-tab="computers" data-bd-client="21"') && str_contains($html, 'data-bd-check-now hidden') && !str_contains($all, 'data-bd-check-now') && str_contains($all, 'Open a client to check it now.'), 'one client can be checked now, all clients cannot');
sv_check(str_contains($draw([], $view), 'data-bd-src="bitdefender.php?tab=computers&amp;client_id=21&amp;state=protected&amp;q=a%26%22b&amp;page=2&amp;fragment=computers"'), 'newer results come from the same address');
$part = trim($draw(whole: false));
sv_check(str_starts_with($part, '<div data-bd-saved-results>') && str_ends_with($part, '</div>') && !str_contains($part, 'token') && !str_contains($part, '<script'), 'a fragment is the results alone');
$script = (string)file_get_contents(__DIR__ . '/../public/assets/js/bitdefender-saved.js');
sv_check(preg_match('/innerHTML|outerHTML|insertAdjacentHTML/', $script) === 0, 'the script injects no text as markup');
echo "BITDEFENDER SAVED VIEW TESTS PASSED ($passed checks)\n";
