<?php
/** The Detections tab as it is drawn: what was found, what is not known, and text an attacker wrote. */
declare(strict_types=1);
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
require_once __DIR__ . '/../lib/bitdefender_detections.php';
require_once __DIR__ . '/bitdefender_detection_fixture.php';
$passed = 0;
function dv_check(bool $ok, string $what): void
{
    global $passed;
    if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); }
    $passed++;
}
$now = gmmktime(14, 31, 0, 12, 22, 2026);
$hostile = '"><img src=x onerror=alert(1)> \' https://bad.example.invalid/?a=1&b=2';
$safe = str_replace('.', '.<wbr>', e($hostile));

/* ── The address ── */
dv_check(mp_bd_detections_query([]) === ['kind' => '', 'q' => '', 'page' => 1], 'every kind first');
dv_check(mp_bd_detections_query(['kind' => 'phishing', 'q' => ' pc ', 'page' => '3']) === ['kind' => 'phishing', 'q' => 'pc', 'page' => 3], 'a filter, a search and a page');
foreach ([['kind' => 'incident'], ['kind' => ['malware']], ['q' => ['x']], ['q' => "\xff"], ['page' => '0']] as $bad) dv_check(mp_bd_detections_query($bad) === null, 'an address that is not ours');
$one = ['tab' => 'detections', 'client_id' => '21'];
dv_check(mp_bd_workspace_query($one + ['kind' => 'malware', 'q' => 'a', 'page' => '2', 'agent_id' => '5', 'fragment' => 'detections']) === ['tab' => 'detections', 'client_id' => 21, 'agent_id' => 5, 'fragment' => 'detections'],
    'the tab, one computer\'s detections and the results alone');
dv_check(mp_bd_workspace_query(['tab' => 'detections', 'agent_id' => '5']) === null && mp_bd_workspace_query($one + ['state' => 'all']) === null
    && mp_bd_workspace_query(['tab' => 'threats', 'kind' => 'malware']) === null, 'a computer needs its client, and no tab takes another one\'s filter');
dv_check(mp_bd_detections_url(21) === 'bitdefender.php?tab=detections&client_id=21'
    && mp_bd_detections_url(21, ['kind' => 'malware', 'q' => 'a b', 'page' => 2], 5, true) === 'bitdefender.php?tab=detections&client_id=21&agent_id=5&kind=malware&q=a+b&page=2&fragment=detections', 'the addresses the tab uses');

/* ── The list ── */
$row = static fn(array $detection, ?array $agent = null, int $client = 21): array => ['detection' => $detection, 'client_id' => $client, 'client' => 'Dune & Co', 'agent' => $agent];
$linked = ['id' => 5, 'client_id' => 21, 'hostname' => 'PC-5', 'display_name' => 'Front <desk>'];
$list = ['rows' => [$row(bd_test_detection(1, ['at' => '2026-12-22T09:30:00Z']), $linked),
        $row(bd_test_detection(2, ['name' => $hostile, 'object' => $hostile, 'computer' => ['name' => $hostile, 'endpoint_refs' => []], 'outcome' => 'present'])),
        $row(bd_test_detection(3, ['kind' => 'phishing', 'name' => 'phishing', 'object' => 'login.bad.example', 'outcome' => 'blocked', 'amount' => 3])),
        $row(bd_test_detection(4, ['kind' => 'ransomware', 'name' => 'remote', 'object' => '', 'outcome' => 'reported', 'amount' => 1200]))],
    'counts' => ['' => 4, 'malware' => 2, 'phishing' => 1, 'ransomware' => 1], 'matches' => 4, 'look' => 2, 'page' => 1, 'pages' => 1, 'answered' => 1, 'total' => 1, 'covered' => 1, 'oldest' => $now - 360, 'newest' => $now - 360,
    'expired' => null, 'late' => 0, 'failed' => [], 'unknown' => ['not_connected' => [], 'unread' => [], 'expired' => []], 'cut' => [], 'aged' => false, 'review' => [], 'unsure' => [], 'agent' => null, 'placed' => true, 'since' => null, 'matched_at' => null,
    'delivery' => ['state' => 'on', 'checked_at' => '2026-12-22T14:20:00Z', 'since' => '2026-12-20T08:15:00Z', 'current' => true]];
$names = [21 => 'Dune & Co', 22 => 'Harbor <b>', 23 => 'Alder', 24 => 'Bay', 25 => 'Cove', 26 => 'Dock', 27 => 'Echo'];
$draw = static function (array $change = [], array $view = [], int $client = 21, bool $threats = true) use ($list, $names, $now): string {
    ob_start();
    mp_bd_detections_render_results($change + $list, $view + ['kind' => '', 'q' => '', 'page' => 1], $client, $names, $now, $threats);
    return (string)ob_get_clean();
};
$html = $draw();
dv_check(substr_count($html, 'data-bd-detection-row') === 4 && str_contains($html, 'Checked 6 minutes ago ('), 'every detection with the age of the answer');
dv_check(str_contains($html, '<td>Dec 22, 2026 09:30&nbsp;UTC</td>') && str_contains($html, '<bdi>Sample.<wbr>Malware.<wbr>1</bdi></span><small>Malware</small>') && str_contains($html, '<bdi>sample1.<wbr>exe</bdi>'), 'when, what and where');
dv_check(str_contains($html, 'href="agent.php?id=5">Front &lt;desk&gt;</a>') && substr_count($html, 'agent.php') === 1 && substr_count($html, '<small>No matching computer known in Milepost</small>') === 3, 'a computer Milepost knows is a link, another one is not');
dv_check(str_contains($html, '<bdi>Phishing page</bdi>') && str_contains($html, '<bdi>login.<wbr>bad.<wbr>example</bdi> <small>seen 3 times</small>'), 'a web page that was opened more than once');
dv_check(str_contains($html, '<bdi>Ransomware attack from another computer</bdi></span></td>') && str_contains($html, '<td data-label="File or site">1,200 files</td>'), 'ransomware with its number of files, and the kind only once');
foreach ([[['kind' => 'phishing', 'amount' => 1, 'object' => 'a'], '<bdi>a</bdi>'], [['kind' => 'ransomware', 'amount' => 1, 'object' => ''], '1 file'], [['object' => '', 'amount' => 7], 'Not reported']] as [$over, $said]) {
    dv_check(mp_bd_detection_where(bd_test_detection(9, $over)) === $said, "where: $said");
}
dv_check(array_map(static fn(string $name): string => mp_bd_detection_title(bd_test_detection(9, ['kind' => 'phishing', 'name' => $name])), ['fraud', 'Untrusted', 'Something else', ' ']) === ['Fraud page', 'Untrusted page', 'Something else', 'Phishing'], 'a kind of page in plain words, and none');
dv_check(str_contains($draw(['rows' => [$row(bd_test_detection(9, ['name' => '']))]]), '<bdi>Malware</bdi></span></td>'), 'without a name the kind stands there once');
dv_check(str_contains($draw(['rows' => [$row(bd_test_detection(9, ['computer' => ['name' => '', 'endpoint_refs' => []]]))]]), '>Bitdefender does not name the computer</td>'), 'one whose computer Bitdefender does not name');
$tag = static fn(string $class, string $word, string $todo = ''): string => '<span class="tag ' . $class . '">' . $word . '</span>' . ($todo === '' ? '' : "<small>$todo</small>");
$tags = array_map('mp_bd_detection_result_tag', ['blocked', 'deleted', 'quarantined', 'cleaned', 'restored', 'ignored', 'present', 'reported', 'unknown']);
dv_check($tags === [$tag('tag-st-resolved', 'Blocked'), $tag('tag-st-resolved', 'Deleted'), $tag('tag-st-resolved', 'Moved to quarantine'), $tag('tag-st-resolved', 'Cleaned'),
    $tag('tag-sev-warning', 'Restored', 'It was put back. Check that this was meant.'), $tag('tag-sev-warning', 'Ignored', 'Bitdefender left it alone. Check this computer.'),
    $tag('tag-st-open', 'Still there', 'Bitdefender did not remove it. Check this computer.'), $tag('tag-sev-warning', 'Only reported', 'Bitdefender did not block it. Check this computer.'),
    $tag('tag-sev-warning', 'Not known', 'Bitdefender did not say what it did. Check in GravityZone.')], 'every result in plain words, what is left to do, and the worst one in red');
dv_check(str_contains($html, 'data-bd-computer-count>4 detections · 2 to check</p>') && str_contains($draw(view: ['q' => 'pc']), '>4 detections found · 2 to check. <a ')
    && str_contains($draw(['look' => 0]), 'data-bd-computer-count>4 detections</p>') && str_contains($draw(['look' => 0], ['q' => 'pc']), '>4 detections found. <a '), 'how many someone should look at, and nothing that sounds like all is well');
$threatsLink = 'Attacks it put together from many signs are under <a href="bitdefender.php?tab=threats&amp;client_id=21#bd-saved-title">Threats</a>.';
dv_check(str_contains($html, 'that Bitdefender stopped or saw. ' . $threatsLink) && str_contains($draw(threats: false), 'that Bitdefender stopped or saw.</p>'), 'what a detection is, and where the threats are when there is such a tab');
dv_check(!str_contains($html, 'Dune') && str_contains($draw(client: 0), 'data-label="Client">Dune &amp; Co'), 'the client only where there are several');
dv_check(str_contains($html, 'All <small>4</small>') && str_contains($html, 'Malware <small>2</small>') && str_contains($html, 'Phishing <small>1</small>') && str_contains($html, 'Ransomware <small>1</small>'), 'every filter with its count');
dv_check(preg_match('/customer/i', $html) === 0, 'staff pages say client');

/* ── What an attacker wrote is only text ── */
$safeName = e($hostile);
dv_check(substr_count($html, "<bdi>$safe</bdi>") === 2 && str_contains($html, "data-label=\"Computer\">$safeName ") && !str_contains($html, '<img') && !str_contains($html, "\"><img"), 'tags and quotes are escaped');
$tricks = $draw(['rows' => [$row(bd_test_detection(9, ['name' => "abc\u{202E}fdp.exe", 'object' => 'javascript:alert(1)'])), $row(bd_test_detection(10, ['kind' => 'phishing', 'object' => 'https://bad.example/']))]], ['q' => $hostile]);
dv_check(str_contains($tricks, "<bdi>abc\u{202E}fdp.<wbr>exe</bdi>") && str_contains($tricks, '<bdi>javascript:alert(1)</bdi>'), 'text that is written from right to left ends in its own place');
foreach ([$html, $tricks, $draw(client: 0)] as $page) {
    preg_match_all('/\b(?:href|src|action)="([^"]*)"/', $page, $links);
    dv_check($links[1] !== [] && array_filter($links[1], static fn(string $to): bool => preg_match('~^(?:agent\.php\?id=\d+|bitdefender\.php(?:\?tab=detections&amp;[^:/<>]*|\?tab=threats(?:&amp;client_id=\d+)?)?#bd-saved-title)$~D', $to) !== 1) === [], 'the only links are Milepost\'s own');
    dv_check(preg_match('/<[^>]*\s(?:title|on[a-z]+)=/', preg_replace('/"[^"]*"/', '""', $page)) === 0, 'and none of it is in a title');
}
dv_check(str_contains($tricks, 'value="' . e($hostile) . '"'), 'nor does a search get out of its field');

/* ── "None" is said only when it is true ── */
$none = ['rows' => [], 'counts' => ['' => 0, 'malware' => 0, 'phishing' => 0, 'ransomware' => 0], 'matches' => 0];
$delivery = static fn(array $over): array => ['delivery' => $over + $list['delivery']];
$unknown = static fn(array $which): array => ['unknown' => $which + $list['unknown']];
$said = static function (string $html): string {
    return preg_match('~<p class="bd-empty" data-bd-computer-count>(.*?)</p>~s', $html, $m) === 1 ? html_entity_decode(trim(strip_tags($m[1])), ENT_QUOTES) : '';
};
$html = $draw($none);
dv_check(str_contains($html, '<p class="bd-help" data-bd-delivery>Detections are kept for 30 days. Bitdefender has been set up to send them since Dec 20, 2026 08:15 UTC.</p>') && $said($html) === 'No detections received since Dec 20, 2026 08:15 UTC.', 'none since Bitdefender sends');
dv_check($said($draw($none + $delivery(['since' => '2026-10-01T00:00:00Z']))) === 'No detections received in the last 30 days.', 'it has been sending for longer than detections are kept');
dv_check($said($draw($none, ['kind' => 'phishing'])) === 'No phishing detections received since Dec 20, 2026 08:15 UTC.', 'none of one kind');
foreach (['off' => 'Bitdefender isn&#039;t set up to send everything this page shows. Some detections may be missing. Ask 8 West IT to check it.', 'unknown' => 'Milepost can&#039;t tell whether Bitdefender is still sending detections.'] as $state => $sentence) {
    $html = $draw($none + $delivery(['state' => $state, 'since' => null]));
    dv_check(str_contains($html, '<p class="bd-notice" data-bd-delivery>' . $sentence) && !str_contains($html, 'has been set up'), "delivery $state is said");
    dv_check($said($html) === "No detections are listed here. That doesn't mean that Bitdefender found nothing.", "and nothing is no good news then: $state");
    dv_check($said($draw($none + $delivery(['state' => $state, 'since' => null]), ['q' => 'pc'])) === 'Nothing found among the detections listed here. Clear the search', "nor in a search: $state");
    dv_check(str_contains($draw($delivery(['state' => $state, 'since' => null])), $sentence), "also beside those that did arrive: $state");
}
$silent = $none + ['answered' => 0, 'covered' => 0, 'oldest' => null, 'newest' => null, 'delivery' => null];
foreach (['not_connected' => 'This client is not connected to a Bitdefender company yet.', 'unread' => 'This client&#039;s detections have not been read yet.'] as $why => $sentence) {
    $html = $draw($unknown([$why => [21]]) + $silent);
    dv_check(str_contains($html, $sentence) && !str_contains($html, 'No detections') && !str_contains($html, 'data-bd-delivery') && !str_contains($html, '<small>0</small>'), "one client: $why");
}
$html = $draw($unknown(['expired' => [21]]) + ['expired' => $now - 90000] + $silent);
dv_check(str_contains($html, 'That is too long ago to show.') && !str_contains($html, 'No detections'), 'one client: too old');
$html = $draw($unknown(['not_connected' => [22, 23, 24, 25, 26, 27], 'unread' => [24], 'expired' => [25]]) + $none, client: 0);
dv_check(str_contains($html, 'Not connected to Bitdefender: Alder, Bay, Cove, Dock, Echo and 1 more.') && str_contains($html, 'Not read yet: Bay.') && str_contains($html, 'Read too long ago to show: Cove.'), 'all clients: each reason with its clients');
dv_check($said($html) === 'No detections for the clients that could be read.', 'and the rest is said to be the rest');
dv_check(str_contains($draw($unknown(['unread' => [22]]) + $none, client: 0), 'Not read yet: Harbor &lt;b&gt;.'), 'client names are escaped');
$late = ['since' => $now - 7200, 'late' => 1] + $delivery(['current' => false]);
$html = $draw($late + $none);
dv_check($said($html) === 'No detections at the last check that worked, 2 hours ago (12:31 UTC).' && str_contains($html, 'At the last check that worked, Bitdefender had been set up to send them since Dec 20, 2026 08:15 UTC.') && str_contains($html, 'This check is older than usual.')
    && !str_contains($html, 'Bitdefender has been'), 'one client, not read lately');
dv_check($said($draw($late + $none, client: 0)) === 'No detections in the lists shown here. Not every list is up to date.', 'all clients, and one of them was not read lately');
dv_check($said($draw(['aged' => true] + $late + $none)) === 'No detections from the last 30 days are saved here. Newer ones may be missing.' && $said($draw(['aged' => true] + $none)) === 'No detections received since Dec 20, 2026 08:15 UTC.',
    'what it had is too old by now, which only matters while newer ones may be missing');
dv_check($said($draw($late + $none, ['q' => 'pc'])) === 'Nothing found among the detections listed here. Clear the search', 'a search in an older list');
dv_check($said($draw($none, ['q' => 'pc'])) === 'No detections match your search. Clear the search' && $said($draw($none, ['q' => 'pc', 'kind' => 'malware'])) === 'No malware detections match your search. Clear the search', 'a search in a list that is known');
foreach (['busy' => 'was busy', 'slow' => 'took too long to answer', 'unavailable' => 'gave no usable answer'] as $code => $sentence) {
    $html = $draw(['failed' => [21 => ['at' => $now - 60, 'code' => $code, 'shown' => true]]]);
    dv_check(str_contains($html, "data-bd-failed>The last try, 1 minute ago (14:30 UTC), failed: Milepost&#039;s link to Bitdefender $sentence. The earlier answer is shown. Milepost keeps trying.</p>"), "a failure is not Bitdefender's: $code");
}
$html = $draw(['review' => [21]]);
dv_check(str_contains($html, '<p class="bd-notice">New detections don&#039;t reach Milepost for this client. Its Bitdefender company is not available right now. <a href="bitdefender.php?tab=setup&amp;client_id=21">Open Client setup</a></p>')
    && str_contains($html, 'data-bd-delivery>Detections are kept for 30 days.</p>') && !str_contains($html, 'set up to send') && substr_count($html, 'data-bd-detection-row') === 4, 'one client whose company is not available, and nothing that says otherwise');
$html = $draw(['review' => [22, 23, 24, 25, 26, 27]] + $unknown(['not_connected' => [21]]) + $none, client: 0);
dv_check(str_contains($html, '<strong>Detections are missing or incomplete for some clients.</strong><p>Not connected to Bitdefender: Dune &amp; Co.</p><p>No new detections, Bitdefender company not available: Alder, Bay, Cove, Dock, Echo and 1 more.</p></div>') && substr_count($html, 'class="bd-notice"') === 1
    && $said($html) === "No detections are listed here. That doesn't mean that Bitdefender found nothing.", 'all clients, some of them so');

/* ── No clients at all ── */
$empty = $silent + ['total' => 0] + $list;
ob_start();
mp_bd_saved_section('detections', 0, 'Detections', 'x', 'token', static fn() => mp_bd_detections_render_results($empty, ['kind' => '', 'q' => '', 'page' => 1], 0, [], $now), clients: false);
$nobody = (string)ob_get_clean();
dv_check(str_contains($nobody, '<p class="bd-empty">There are no clients to show yet.</p>') && !str_contains($nobody, 'Open a client') && !str_contains($nobody, 'bd-computer-tools'), 'that is said, and nobody is told to open one');
dv_check(!str_contains($draw($unknown(['not_connected' => [22]]) + $silent, client: 0), 'There are no clients'), 'not when there is one');
$cut = ['cut' => [21 => [3412, 200]]];
dv_check(str_contains($draw($cut), '<p class="bd-notice">The newest 200 of 3,412 detections are here. Look in GravityZone for older ones.</p>') && str_contains($draw($cut, client: 0), 'Dune &amp; Co: The newest 200 of 3,412 detections are here.'), 'a list that was cut says so');
foreach ([['q' => 'pc'], ['kind' => 'ransomware']] as $view) dv_check(str_starts_with($said($draw($cut + $none, $view)), 'Nothing found among the detections listed here. Milepost has received more than are listed.'), 'nothing in a list that was cut is not "none"');
dv_check(str_contains($html, 'Detections are kept for 30 days.') && str_contains($html, 'To act on one, or to see full paths and web addresses, open GravityZone. Nothing from before a client was connected is here.'), 'what is not here');

/* ── One computer ── */
$html = $draw(['agent' => $linked, 'placed' => false] + $none);
dv_check(str_contains($html, 'can&#039;t match Front &lt;desk&gt; to a computer in Bitdefender, so it can&#039;t show its detections.') && str_contains($html, '<a href="bitdefender.php?tab=detections&amp;client_id=21#bd-saved-title">Show all detections for this client</a>')
    && !str_contains($html, 'No detections') && !str_contains($html, 'bd-computer-tools'), 'a computer whose record is not known gets no list and no zero');
$html = $draw(['agent' => $linked]);
dv_check(str_contains($html, 'Only detections on <strong>Front &lt;desk&gt;</strong>.') && str_contains($html, 'agent_id=5&amp;kind=malware') && str_contains($html, '<input type="hidden" name="agent_id" value="5">'), 'one computer\'s detections stay that computer\'s');
dv_check($said($draw(['agent' => $linked] + $none)) === 'No detections are listed for this computer.', 'a computer that is known and has none');
dv_check(str_contains($said($draw(['agent' => $linked, 'matched_at' => $now - 7200] + $none)), "Milepost last read this client's computers 2 hours ago (12:31 UTC), so a detection may be missing here."), 'whose records may have changed since');

/* ── Filter, search and page keep each other ── */
$html = $draw(['pages' => 3, 'page' => 2, 'matches' => 120, 'agent' => $linked], ['kind' => 'malware', 'q' => 'a&b', 'page' => 2]);
$at = static fn(string $rest): string => 'href="bitdefender.php?tab=detections&amp;client_id=21&amp;agent_id=5&amp;' . $rest . '#bd-saved-title"';
dv_check(str_contains($html, 'Page 2 of 3') && str_contains($html, 'rel="next" ' . $at('kind=malware&amp;q=a%26b&amp;page=3')) && str_contains($html, 'rel="prev" ' . $at('kind=malware&amp;q=a%26b')), 'a page keeps the filter and the search');
dv_check(str_contains($html, $at('kind=ransomware&amp;q=a%26b')) && str_contains($html, $at('q=a%26b')) && str_contains($html, $at('kind=malware')), 'a filter keeps the search, clearing the search keeps the filter, and both begin at page 1');
dv_check(str_contains($html, '<input type="hidden" name="kind" value="malware">') && str_contains($html, 'name="q" value="a&amp;b"'), 'a search keeps the filter');
echo "ok - $passed detection view checks passed\n";
