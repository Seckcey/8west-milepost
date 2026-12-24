<?php
declare(strict_types=1);
/**
 * Detections on the Protection pages: malware, dangerous web pages and ransomware activity that Bitdefender sent to us as
 * events, for all clients, one client or one computer. The tab draws saved answers and asks nobody.
 *
 * Names, files and web sites come from an attacker. They are shown escaped, never as a link, and never leave the page:
 * not into a title, an address of ours, a log, an alert or a message.
 */
require_once __DIR__ . '/bitdefender_events.php';
require_once __DIR__ . '/bitdefender_threats.php';

const MP_BD_DETECTIONS_PER_PAGE = 50;
const MP_BD_DETECTION_LABELS = ['malware' => 'Malware', 'phishing' => 'Phishing', 'ransomware' => 'Ransomware'];
/** What Bitdefender did, in plain words, and whether someone should look at it. */
const MP_BD_DETECTION_RESULTS = [
    'blocked' => ['Blocked', false], 'deleted' => ['Deleted', false], 'quarantined' => ['Moved to quarantine', false], 'cleaned' => ['Cleaned', false],
    'restored' => ['Restored', true], 'ignored' => ['Ignored', true], 'present' => ['Still there', true], 'reported' => ['Only reported', true], 'unknown' => ['Not known', true],
];

/** The tab's own part of the address: one kind, a search text and a page. Null when it is not one of ours. */
function mp_bd_detections_query(array $query): ?array
{
    $kind = $query['kind'] ?? '';
    if (!is_string($kind) || ($kind !== '' && !isset(MP_BD_DETECTION_LABELS[$kind]))) return null;
    $view = mp_bd_saved_list_query(array_diff_key($query, ['state' => true]));
    return $view === null ? null : ['kind' => $kind, 'q' => $view['q'], 'page' => $view['page']];
}

function mp_bd_detections_url(int $clientId, array $view = [], int $agentId = 0, bool $fragment = false): string
{
    $extra = array_filter(['agent_id' => $agentId, 'kind' => $view['kind'] ?? '', 'q' => $view['q'] ?? '', 'page' => ($view['page'] ?? 1) > 1 ? $view['page'] : 0,
        'fragment' => $fragment ? 'detections' : ''], static fn(int|string $value): bool => $value !== 0 && $value !== '');
    return mp_bd_workspace_url('detections', $clientId) . ($extra === [] ? '' : '&' . http_build_query($extra));
}

/**
 * The saved detections of all clients, or of one, or of one computer of it, the newest first. Everything that says how good the
 * answers are means the same as in mp_bd_threats(). Beside it:
 *
 * delivery: whether Bitdefender sends, by the newest answer shown, and current: whether that answer still is.
 * aged: a list had detections that are too old by now.
 * review: the clients whose company is not available, by the saved company list. The Gateway takes no new events for them.
 * unsure: the answered clients of whom that list doesn't say it, or is too old to.
 * cut: [in the last 30 days, of these in the list] for each client that has more than its answer holds.
 *
 * @param array{kind:string,q:string,page:int} $view what mp_bd_detections_query() returned
 * @param ?array $agent only the detections on this computer
 */
function mp_bd_detections(PDO $pdo, string $source, array $clients, int $clientId, array $view, ?array $agent = null, ?int $now = null): array
{
    $now ??= time();
    $answers = mp_bd_saved_read($pdo, $source, $clientId > 0 ? [$clientId] : null, ['detections', 'computers'], $now);
    $computers = mp_bd_threat_computers($pdo, array_filter($answers, static fn(array $answer): bool => $agent !== null || ($answer['detections']['payload']['items'] ?? []) !== []), $clientId);
    $out = ['counts' => array_fill_keys(['', ...array_keys(MP_BD_DETECTION_LABELS)], 0), 'answered' => 0, 'total' => 0, 'covered' => 0, 'oldest' => null, 'newest' => null, 'expired' => null,
        'late' => 0, 'failed' => [], 'unknown' => ['not_connected' => [], 'unread' => [], 'expired' => []], 'cut' => [], 'aged' => false, 'review' => [], 'unsure' => [], 'delivery' => null, 'agent' => $agent,
        'placed' => $agent === null || in_array((int)$agent['id'], array_map('intval', array_column($computers[$clientId] ?? [], 'id')), true), 'since' => null, 'matched_at' => null];
    $companies = $answers[0]['companies'] ?? null;
    $companies = mp_bd_saved_usable($companies) ? $companies['payload'] : [];
    $rows = [];
    foreach ($clients as $client) {
        $id = (int)$client['id'];
        if ($clientId > 0 && $id !== $clientId) continue;
        $answer = $answers[$id]['detections'] ?? null;
        $shown = mp_bd_saved_usable($answer) && $answer['state'] === 'ok';
        $why = match (true) {
            $shown => null,
            !mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null), mp_bd_saved_usable($answer) && $answer['state'] === 'not_connected' => 'not_connected',
            ($answer['level'] ?? '') === 'expired' => 'expired',
            default => 'unread',
        };
        $company = $companies['bindings'][$client['suite_customer_id'] ?? '']['company_ref'] ?? '';
        $available = $companies['companies'][$company]['available'] ?? null;
        if ($why !== 'not_connected' && $available === false) $out['review'][] = $id;
        if ($shown && $available === null) $out['unsure'][] = $id;
        // Also of a client that was not connected at the last answer: it may be by now. Without a customer identity nothing saved counts.
        if (($answer['failed_at'] ?? null) !== null) $out['failed'][$id] = ['at' => $answer['failed_at'], 'code' => $answer['failure_code'], 'shown' => $shown];
        if ($why !== null) {
            $out['unknown'][$why][] = $id;
            if ($why === 'expired') {
                $out['total']++;
                $out['expired'] = max($out['expired'] ?? 0, $answer['checked_at']);
            }
            continue;
        }
        foreach (['answered', 'total', 'covered'] as $key) $out[$key]++;
        $since = mp_bd_saved_since($answer);
        if ($answer['checked_at'] > ($out['newest'] ?? 0)) {
            $out['delivery'] = $answer['payload']['delivery'] + ['current' => $since === null];
            if ((int)strtotime((string)$out['delivery']['checked_at']) < $now - MP_BD_DELIVERY_SECONDS) $out['delivery']['state'] = 'unknown';
        }
        $out['oldest'] = min($out['oldest'] ?? PHP_INT_MAX, $answer['checked_at']);
        $out['newest'] = max($out['newest'] ?? 0, $answer['checked_at']);
        if ($answer['level'] === 'late') $out['late']++;
        if ($since !== null) $out['since'] = min($out['since'] ?? PHP_INT_MAX, $since);
        if ($agent !== null && $out['placed']) $out['matched_at'] = mp_bd_saved_since($answers[$id]['computers']);
        [$items, $cut] = mp_bd_detections_recent($answer['payload'], $now);
        if ($cut !== null) $out['cut'][$id] = $cut;
        if (count($items) < count($answer['payload']['items'])) $out['aged'] = true;
        foreach ($items as $detection) {
            $linked = mp_bd_detection_agent($detection, $computers[$id] ?? []);
            if ($agent !== null && (int)($linked['id'] ?? 0) !== (int)$agent['id']) continue;
            $out['counts']['']++;
            $out['counts'][$detection['kind']]++;
            $rows[] = ['detection' => $detection, 'client_id' => $id, 'client' => (string)$client['name'], 'agent' => $linked];
        }
    }
    $search = mb_strtolower($view['q']);
    $rows = array_values(array_filter($rows, static fn(array $row): bool => ($view['kind'] === '' || $row['detection']['kind'] === $view['kind'])
        && ($search === '' || str_contains(mb_strtolower(implode("\n", [$row['client'], $row['detection']['computer']['name'], $row['agent']['hostname'] ?? '', $row['agent']['display_name'] ?? '',
            mp_bd_detection_title($row['detection']), MP_BD_DETECTION_LABELS[$row['detection']['kind']], $row['detection']['object'], MP_BD_DETECTION_RESULTS[$row['detection']['outcome']][0]])), $search))));
    $order = static fn(array $row): array => [-(int)strtotime($row['detection']['at']), $row['detection']['detection_ref'], $row['client_id']];
    usort($rows, static fn(array $a, array $b): int => $order($a) <=> $order($b));
    $pages = max(1, (int)ceil(count($rows) / MP_BD_DETECTIONS_PER_PAGE));
    $page = min($pages, $view['page']);
    return ['rows' => array_slice($rows, ($page - 1) * MP_BD_DETECTIONS_PER_PAGE, MP_BD_DETECTIONS_PER_PAGE), 'matches' => count($rows), 'page' => $page, 'pages' => $pages] + $out;
}

function mp_bd_detections_heading(int $clientId, array $clientNames): string
{
    return 'Detections' . ($clientId > 0 ? ' for ' . (string)($clientNames[$clientId] ?? 'this client') : '');
}

/** What it was. Mostly Bitdefender's own text: escape it, and never put it into a page title, an address, a log or a message. */
function mp_bd_detection_title(array $detection): string
{
    $name = trim($detection['name']);
    return match ([$detection['kind'], strtolower($name)]) {
        ['phishing', 'phishing'] => 'Phishing page', ['phishing', 'fraud'] => 'Fraud page', ['phishing', 'untrusted'] => 'Untrusted page',
        ['ransomware', 'remote'] => 'Attack from another computer', ['ransomware', 'local'] => 'Attack on the computer itself',
        default => $name !== '' ? $name : MP_BD_DETECTION_LABELS[$detection['kind']],
    };
}

/** An attacker's text. Its direction of writing ends with it, and a long one may break after a dot. */
function mp_bd_detection_text(string $text): string
{
    return '<bdi>' . str_replace('.', '.<wbr>', e($text)) . '</bdi>';
}

/** The file or the web site, and how many files or how often. */
function mp_bd_detection_where(array $detection): string
{
    $amount = $detection['amount'] ?? 0;
    $many = match (true) {
        $detection['kind'] === 'ransomware' && $amount > 0 => number_format($amount) . ($amount === 1 ? ' file' : ' files'),
        $detection['kind'] === 'phishing' && $amount > 1 => number_format($amount) . ' times',
        default => '',
    };
    $object = trim($detection['object']);
    if ($object === '') return $many !== '' ? $many : 'Not reported';
    return mp_bd_detection_text($object) . ($many === '' ? '' : ' <small>' . $many . '</small>');
}

function mp_bd_detection_result_tag(string $outcome): string
{
    [$word, $look] = MP_BD_DETECTION_RESULTS[$outcome];
    return '<span class="tag ' . ($look ? 'tag-sev-warning' : 'tag-st-resolved') . '">' . e($word) . '</span>';
}

/** A few clients by name. */
function mp_bd_detections_clients(array $ids, array $clientNames): string
{
    $names = array_map(static fn(int $id): string => (string)($clientNames[$id] ?? 'A client'), $ids);
    sort($names, SORT_NATURAL | SORT_FLAG_CASE);
    $more = count($names) - MP_BD_THREAT_NAMES;
    return implode(', ', array_slice($names, 0, MP_BD_THREAT_NAMES)) . ($more > 0 ? " and $more more" : '') . '.';
}

/** Who gets no new detections, in the words of Client setup. What was saved before is still listed. */
function mp_bd_detections_render_review(array $review, int $clientId, array $clientNames): void
{
    if ($review === []) return;
    echo '<p class="bd-notice">Connection needs review: ', $clientId > 0
        ? 'this client&#039;s Bitdefender company is not available right now, so new detections don&#039;t reach Milepost. <a href="' . e(mp_bd_workspace_url('setup', $clientId)) . '">Open Client setup</a>'
        : e(mp_bd_detections_clients($review, $clientNames)) . ' New detections don&#039;t reach Milepost while a client&#039;s Bitdefender company is not available.', "</p>\n";
}

/** Whose detections are not known, and why. Without this an empty list would look like good news. */
function mp_bd_detections_render_unknown(array $unknown, int $clientId, array $clientNames): void
{
    if ($clientId > 0) {
        // Too old: the line with the time says so.
        if ($unknown['not_connected'] !== []) echo '<p class="bd-notice">This client is not connected to a Bitdefender company yet. <a href="', e(mp_bd_workspace_url('setup', $clientId)), '">Open Client setup</a></p>', "\n";
        elseif ($unknown['unread'] !== []) echo '<p class="bd-notice">This client&#039;s detections have not been read yet. Milepost checks every client in the background.</p>', "\n";
        return;
    }
    $lines = [];
    foreach (['unread' => 'Not read yet: ', 'expired' => 'Read too long ago to show: ', 'not_connected' => 'Not connected to Bitdefender: '] as $why => $said) {
        if ($unknown[$why] !== []) $lines[] = $said . mp_bd_detections_clients($unknown[$why], $clientNames);
    }
    if ($lines === []) return;
    echo '<div class="bd-notice"><strong>Detections are not known for every client.</strong>';
    foreach ($lines as $line) echo '<p>', e($line), '</p>';
    echo "</div>\n";
}

/** Whether Bitdefender sends at all, and what this tab never has. */
function mp_bd_detections_render_delivery(array $delivery): void
{
    $said = match (true) {
        $delivery['state'] === 'off' => "Bitdefender isn't set up to send everything this page shows. Some detections may be missing.",
        $delivery['state'] !== 'on' => "Milepost can't tell whether Bitdefender is still sending detections. New ones may be missing here.",
        !$delivery['current'] => 'At the last check that worked, Bitdefender had been set up to send detections since ' . mp_bd_workspace_time($delivery['since']) . '.',
        default => 'Bitdefender has been set up to send detections since ' . mp_bd_workspace_time($delivery['since']) . '.',
    };
    echo $delivery['state'] === 'on' ? '<p class="bd-help" data-bd-delivery>' . e($said) . ' ' : '<p class="bd-notice" data-bd-delivery>' . e($said) . "</p>\n<p class=\"bd-help\">",
        "Detections are kept for 30 days. What was found before a client was connected is not here. Full paths and web addresses are in GravityZone.</p>\n";
}

/** Why the list is empty. "None" is said only of lists that are whole and current, and only for the time Bitdefender has been sending. */
function mp_bd_detections_nothing(array $list, array $view, int $clientId, int $now): string
{
    $none = 'No ' . ($view['kind'] === '' ? '' : strtolower(MP_BD_DETECTION_LABELS[$view['kind']]) . ' ') . 'detections';
    $unknown = array_filter($list['unknown']) !== [];
    $sending = $list['delivery']['state'] === 'on' && $list['review'] === [] && $list['unsure'] === [];
    $since = $list['delivery']['since'];
    return match (true) {
        $list['cut'] !== [] => 'Nothing found among the detections listed here. Milepost has received more than are listed.',
        $view['q'] !== '' && ($unknown || !$sending || $list['since'] !== null || $list['matched_at'] !== null) => 'Nothing found among the detections listed here.',
        $view['q'] !== '' => "$none match your search.",
        !$sending => "$none are listed here. That doesn't mean that Bitdefender found nothing.",
        // Not a word about when there were none: this is not the time of a check for detections.
        $list['matched_at'] !== null => "$none are listed for this computer. Milepost last read this client's computers "
            . mp_bd_saved_when($list['matched_at'], $now) . ', so a detection may be missing here. To be sure, choose Show all of this client.',
        // The last check did find some, so it can't be said that there were none.
        $list['since'] !== null && $list['aged'] => "$none from the last 30 days are saved here. Newer ones may be missing.",
        $list['since'] !== null => $clientId > 0 ? "$none at the last check that worked, " . mp_bd_saved_when($list['since'], $now) . '.'
            : "$none in the lists shown here. Not every list is up to date.",
        $list['agent'] !== null => "$none are listed for this computer.",
        $unknown => "$none at the clients that could be read.",
        (int)strtotime($since) <= $now - MP_BD_DETECTIONS_SECONDS => "$none received in the last 30 days.",
        default => "$none received since " . mp_bd_workspace_time($since) . '.',
    };
}

/** Everything on the Detections tab that a newer answer can change. */
function mp_bd_detections_render_results(array $list, array $view, int $clientId, array $clientNames, int $now): void
{
    $agentId = (int)($list['agent']['id'] ?? 0);
    $agentName = (string)(($list['agent']['display_name'] ?? '') ?: ($list['agent']['hostname'] ?? ''));
    $to = static fn(array $change): string => e(mp_bd_detections_url($clientId, $change + ['page' => 1] + $view, $agentId) . '#bd-saved-title');
    $whole = e(mp_bd_detections_url($clientId)) . '#bd-saved-title';
    ?>
<div data-bd-saved-results>
<?php mp_bd_saved_render_words(mp_bd_saved_words($list, $clientId, $clientNames, $now, 'the Security Gateway')); ?>
<?php if ($clientId === 0 && $clientNames === []) echo '<p class="bd-empty">There are no clients to show yet.</p>', "\n"; ?>
<?php mp_bd_detections_render_unknown($list['unknown'], $clientId, $clientNames); ?>
<?php mp_bd_detections_render_review($list['review'], $clientId, $clientNames); ?>
<?php if ($list['unsure'] !== [] && $list['delivery']['state'] !== 'unknown') echo '<p class="bd-notice">Milepost can&#039;t tell right now whether Bitdefender still sends detections for ', $clientId > 0 ? 'this' : 'every', " client.</p>\n"; ?>
<?php if ($list['delivery'] !== null) mp_bd_detections_render_delivery($list['delivery']); ?>
    <?php if ($list['answered'] > 0 && !$list['placed']): ?>
      <p class="bd-notice">Milepost doesn&#039;t know which Bitdefender record belongs to <?= e($agentName) ?>, so it can&#039;t say what was detected on it. <a href="<?= $whole ?>">Show all detections of this client</a></p>
    <?php elseif ($list['answered'] > 0): ?>
    <?php foreach ($list['cut'] as $id => [$all, $here]): ?>
      <p class="bd-notice"><?= $clientId > 0 ? '' : e((string)($clientNames[$id] ?? 'A client') . ': ') ?>The newest <?= number_format($here) ?> of <?= number_format($all) ?> detections are here.</p>
    <?php endforeach; ?>
    <?php if ($list['agent'] !== null): ?>
      <p class="bd-help">Only detections on <strong><?= e($agentName) ?></strong>. <a href="<?= $whole ?>">Show all of this client</a></p>
    <?php endif; ?>
    <div class="bd-computer-tools">
      <nav class="seg" aria-label="Show detections">
        <?php foreach (['' => 'All'] + MP_BD_DETECTION_LABELS as $kind => $label): $on = $view['kind'] === $kind; ?>
          <a class="seg-btn<?= $on ? ' is-on' : '' ?>" href="<?= $to(['kind' => $kind]) ?>"<?= $on ? ' aria-current="true"' : '' ?>><?= $label ?> <small><?= (int)$list['counts'][$kind] ?></small></a>
        <?php endforeach; ?>
      </nav>
      <form class="bd-computer-search" method="get" action="bitdefender.php#bd-saved-title" role="search">
        <input type="hidden" name="tab" value="detections"><input type="hidden" name="client_id" value="<?= $clientId ?>">
        <?php if ($agentId > 0): ?><input type="hidden" name="agent_id" value="<?= $agentId ?>"><?php endif; ?>
        <?php if ($view['kind'] !== ''): ?><input type="hidden" name="kind" value="<?= e($view['kind']) ?>"><?php endif; ?>
        <label class="sr-only" for="bd-detection-search">Search detections</label>
        <input id="bd-detection-search" type="search" name="q" value="<?= e($view['q']) ?>" maxlength="<?= MP_BD_SAVED_SEARCH_MAX ?>" autocomplete="off" placeholder="<?= $clientId > 0 ? 'Search detections or computers' : 'Search detections, computers or clients' ?>">
        <button class="btn-ghost btn-sm" type="submit">Search</button>
      </form>
    </div>
    <?php if ($list['rows'] === []): ?>
      <p class="bd-empty" data-bd-computer-count><?= e(mp_bd_detections_nothing($list, $view, $clientId, $now)) ?><?php if ($view['q'] !== ''): ?> <a href="<?= $to(['q' => '']) ?>">Clear the search</a><?php endif; ?></p>
    <?php else: ?>
    <p class="bd-help" data-bd-computer-count><?= (int)$list['matches'] ?> <?= $list['matches'] === 1 ? 'detection' : 'detections' ?><?php if ($view['q'] !== ''): ?> found. <a href="<?= $to(['q' => '']) ?>">Clear the search</a><?php endif; ?></p>
    <div class="bd-table-scroll bd-computer-directory bd-threats"><table><caption class="sr-only">Detections, the newest first</caption><thead><tr><th scope="col">When</th><th scope="col">What</th><?php if ($clientId === 0): ?><th scope="col">Client</th><?php endif; ?><th scope="col">Computer</th><th scope="col">Where</th><th scope="col">Result</th></tr></thead><tbody>
      <?php foreach ($list['rows'] as $row): $detection = $row['detection']; $title = mp_bd_detection_title($detection); $label = MP_BD_DETECTION_LABELS[$detection['kind']]; ?>
        <tr data-bd-detection-row>
          <td><?= str_replace(' UTC', '&nbsp;UTC', e(mp_bd_workspace_time($detection['at']))) ?></td>
          <td><span class="bd-device-name"><?= mp_bd_detection_text($title) ?></span><?php if ($title !== $label): ?><small><?= $label ?></small><?php endif; ?></td>
          <?php if ($clientId === 0): ?><td data-label="Client"><?= e($row['client']) ?></td><?php endif; ?>
          <td data-label="Computer"><?= mp_bd_threat_place(['kind' => 'endpoint', 'computer' => trim($detection['computer']['name']) === '' ? null : $detection['computer']], $row['agent']) ?></td>
          <td data-label="Where"><?= mp_bd_detection_where($detection) ?></td>
          <td data-label="Result"><?= mp_bd_detection_result_tag($detection['outcome']) ?></td></tr>
      <?php endforeach; ?>
    </tbody></table></div>
    <?php if ($list['pages'] > 1): ?>
      <nav class="bd-section-head" aria-label="Pages of detections">
        <span><?php if ($list['page'] > 1): ?><a class="btn-ghost btn-sm" rel="prev" href="<?= $to(['page' => $list['page'] - 1]) ?>">Previous</a><?php endif; ?></span>
        <span>Page <?= (int)$list['page'] ?> of <?= (int)$list['pages'] ?></span>
        <span><?php if ($list['page'] < $list['pages']): ?><a class="btn-ghost btn-sm" rel="next" href="<?= $to(['page' => $list['page'] + 1]) ?>">Next</a><?php endif; ?></span>
      </nav>
    <?php endif; ?>
    <?php endif; ?>
    <?php endif; ?>
</div>
<?php
}
