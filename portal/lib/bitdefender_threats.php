<?php
declare(strict_types=1);
/**
 * Threats on the Protection pages: the saved list of what Bitdefender's EDR found, for all clients or one, and the page
 * of one threat. The list and the page draw saved answers and ask nobody. The details of one threat come from a live
 * read (public/bitdefender_threat.php) and are only drawn: never saved, cached or logged.
 *
 * Names, commands, paths and addresses come from an attacker. They are shown escaped, never as a link, and never
 * leave the page: not into a title, an address of ours, a log, an alert or a message.
 */
require_once __DIR__ . '/bitdefender_workspace.php';
require_once __DIR__ . '/bitdefender_saved_status.php';
require_once __DIR__ . '/bitdefender_saved_view.php';
require_once __DIR__ . '/bitdefender_saved_computers.php';
require_once __DIR__ . '/bitdefender_incidents.php';

const MP_BD_THREATS_PER_PAGE = 50;
/** How many clients one line names. */
const MP_BD_THREAT_NAMES = 5;
/** Further steps are not moved further to the right: the page has only so much room. */
const MP_BD_THREAT_DEPTH = 6;

/** The tab's own part of the address: the open ones or all, a search text and a page. Null when it is not one of ours. */
function mp_bd_threats_query(array $query): ?array
{
    $state = $query['state'] ?? '';
    if ($state !== '' && $state !== 'all') return null;
    $view = mp_bd_saved_list_query(array_diff_key($query, ['state' => true]));
    return $view === null ? null : ['state' => $state] + $view;
}

function mp_bd_threats_url(int $clientId, array $view = [], int $agentId = 0, bool $fragment = false): string
{
    $extra = array_filter(['agent_id' => $agentId, 'state' => $view['state'] ?? '', 'q' => $view['q'] ?? '', 'page' => ($view['page'] ?? 1) > 1 ? $view['page'] : 0,
        'fragment' => $fragment ? 'threats' : ''], static fn(int|string $value): bool => $value !== 0 && $value !== '');
    return mp_bd_workspace_url('threats', $clientId) . ($extra === [] ? '' : '&' . http_build_query($extra));
}

function mp_bd_threat_url(int $clientId, string $ref): string
{
    return 'bitdefender_threat.php?' . http_build_query(['client_id' => $clientId, 'incident' => $ref]);
}

/**
 * Which computer each of these clients' records at Bitdefender belongs to, by the saved lists: [client][endpoint_ref] => the computer.
 * None while the answers from staff can't be read: one of them may say that a record is not this computer.
 */
function mp_bd_threat_computers(PDO $pdo, array $answers, int $clientId): array
{
    $st = $pdo->prepare('SELECT id, tenant_id, client_id, is_archived, hostname, display_name FROM agents
        WHERE tenant_id = :tenant AND is_archived = 0' . ($clientId > 0 ? ' AND client_id = :client' : ''));
    $st->execute(['tenant' => tenant_require()] + ($clientId > 0 ? ['client' => $clientId] : []));
    $agents = [];
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $agent) $agents[(int)$agent['client_id']][(int)$agent['id']] = $agent;
    $links = bd_deploy_linked_installations($pdo);
    try { $decisions = bd_match_decision_rows($pdo); }
    catch (BdMatchAnswersUnavailable) { return []; }
    $out = [];
    foreach ($answers as $client => $answer) {
        $computers = $answer['computers'] ?? null;
        if (!isset($agents[$client]) || !mp_bd_saved_usable($computers) || $computers['payload'] === null) continue;
        foreach (mp_bd_threat_links($computers['payload'], $links, $decisions, $agents[$client], tenant_require()) as $ref => $agent) $out[$client][$ref] = $agents[$client][$agent];
    }
    return $out;
}

/**
 * The saved incidents of all clients, or of one, or of one computer of it. A client counts as answered only while its list
 * may still be shown; unknown says which clients did not and why. counts are before the search, matches after it.
 *
 * since is null while every list shown is current. Otherwise it is the oldest time one of them stands for that may not be true
 * any more, and then nothing here means "none". placed: whether the record of $agent is known, without which nothing can be
 * said about it. matched_at: the time of the list of computers that says which records are $agent's, while it is not current.
 * refused_at: when Bitdefender last said that it doesn't let Milepost read them.
 *
 * oldest, newest, expired, late, failed, covered and total are what mp_bd_saved_words() takes, counted in clients.
 *
 * @param array{state:string,q:string,page:int} $view what mp_bd_threats_query() returned
 * @param ?array $agent only the threats on this computer
 * @return array{rows:list<array{incident:array,client_id:int,client:string,agent:?array}>,counts:array{open:int,all:int},matches:int,page:int,pages:int,
 *   answered:int,total:int,covered:int,oldest:?int,newest:?int,expired:?int,late:int,failed:array<int,array>,unknown:array<string,list<int>>,
 *   cut:array<int,array{0:int,1:int}>,more:bool,agent:?array,placed:bool,since:?int,matched_at:?int,refused_at:?int}
 */
function mp_bd_threats(PDO $pdo, string $source, array $clients, int $clientId, array $view, ?array $agent = null, ?int $now = null): array
{
    $answers = mp_bd_saved_read($pdo, $source, $clientId > 0 ? [$clientId] : null, ['incidents', 'computers'], $now);
    $computers = mp_bd_threat_computers($pdo, array_filter($answers, static fn(array $answer): bool => $agent !== null || ($answer['incidents']['payload']['items'] ?? []) !== []), $clientId);
    $out = ['counts' => ['open' => 0, 'all' => 0], 'answered' => 0, 'total' => 0, 'covered' => 0, 'oldest' => null, 'newest' => null, 'expired' => null, 'late' => 0,
        'failed' => [], 'unknown' => ['not_connected' => [], 'refused' => [], 'unread' => [], 'expired' => []], 'cut' => [], 'more' => false, 'agent' => $agent,
        'placed' => $agent === null || in_array((int)$agent['id'], array_map('intval', array_column($computers[$clientId] ?? [], 'id')), true), 'since' => null, 'matched_at' => null, 'refused_at' => null];
    $rows = [];
    foreach ($clients as $client) {
        $id = (int)$client['id'];
        if ($clientId > 0 && $id !== $clientId) continue;
        $answer = $answers[$id]['incidents'] ?? null;
        $shown = mp_bd_saved_usable($answer) && $answer['state'] === 'ok';
        $why = match (true) {
            $shown => null,
            !mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null) => 'not_connected',
            mp_bd_saved_usable($answer) => $answer['state'],
            ($answer['level'] ?? '') === 'expired' => 'expired',
            default => 'unread',
        };
        if ($why !== 'not_connected' && ($answer['failed_at'] ?? null) !== null) $out['failed'][$id] = ['at' => $answer['failed_at'], 'code' => $answer['failure_code'], 'shown' => $shown];
        if ($why !== null) {
            $out['unknown'][$why][] = $id;
            if ($why === 'refused') $out['refused_at'] = $answer['checked_at'];
            if ($why === 'expired') {
                $out['total']++;
                $out['expired'] = max($out['expired'] ?? 0, $answer['checked_at']);
            }
            continue;
        }
        foreach (['answered', 'total', 'covered'] as $key) $out[$key]++;
        $out['oldest'] = min($out['oldest'] ?? PHP_INT_MAX, $answer['checked_at']);
        $out['newest'] = max($out['newest'] ?? 0, $answer['checked_at']);
        if ($answer['level'] === 'late') $out['late']++;
        $since = mp_bd_saved_since($answer);
        if ($since !== null) $out['since'] = min($out['since'] ?? PHP_INT_MAX, $since);
        if ($agent !== null && $out['placed']) $out['matched_at'] = mp_bd_saved_since($answers[$id]['computers']);
        $items = $answer['payload']['items'];
        $cut = mp_bd_incidents_cut($answer['payload']);
        if ($cut !== null) $out['cut'][$id] = $cut;
        if ($answer['payload']['total'] - count($items) > ($cut === null ? 0 : $cut[0] - $cut[1])) $out['more'] = true;   // the closed ones that are missing
        foreach ($items as $incident) {
            $linked = $computers[$id][$incident['computer']['endpoint_ref'] ?? ''] ?? null;
            if ($agent !== null && (int)($linked['id'] ?? 0) !== (int)$agent['id']) continue;
            $open = mp_bd_incident_is_open($incident);
            $out['counts']['all']++;
            if ($open) $out['counts']['open']++;
            $rows[] = ['incident' => $incident, 'client_id' => $id, 'client' => (string)$client['name'], 'agent' => $linked,
                'sort' => [!$open, -($incident['score'] ?? 0), -(int)strtotime($incident['changed_at']), $incident['incident_ref']]];
        }
    }
    $search = mb_strtolower($view['q']);
    $rows = array_values(array_filter($rows, static fn(array $row): bool => ($view['state'] === 'all' || !$row['sort'][0])
        && ($search === '' || str_contains(mb_strtolower(implode("\n", [$row['client'], $row['incident']['computer']['name'] ?? '', $row['agent']['hostname'] ?? '', $row['agent']['display_name'] ?? '',
            $row['incident']['name'], $row['incident']['number'], ...$row['incident']['attack_types']])), $search))));
    usort($rows, static fn(array $a, array $b): int => $a['sort'] <=> $b['sort']);
    $pages = max(1, (int)ceil(count($rows) / MP_BD_THREATS_PER_PAGE));
    $page = min($pages, $view['page']);
    return ['rows' => array_map(static fn(array $row): array => array_diff_key($row, ['sort' => true]), array_slice($rows, ($page - 1) * MP_BD_THREATS_PER_PAGE, MP_BD_THREATS_PER_PAGE)),
        'matches' => count($rows), 'page' => $page, 'pages' => $pages] + $out;
}

function mp_bd_threats_heading(int $clientId, array $clientNames): string
{
    return 'Threats' . ($clientId > 0 ? ' for ' . (string)($clientNames[$clientId] ?? 'this client') : '');
}

function mp_bd_threat_severity_tag(?int $score): string
{
    $word = mp_bd_incident_severity($score);
    $class = ['High' => ' tag-sev-critical', 'Medium' => ' tag-sev-warning', 'Low' => ' tag-sev-info'][$word] ?? '';
    return '<span class="tag' . $class . '">' . e($word) . '</span>';
}

/** Where it stands, in the colors that the status of an alert has. */
function mp_bd_threat_status_tag(string $status): string
{
    $class = ['open' => ' tag-st-open', 'in_progress' => ' tag-st-acked', 'unknown' => ''][$status] ?? ' tag-st-resolved';
    return '<span class="tag' . $class . '">' . e(mp_bd_incident_status($status)) . '</span>';
}

/**
 * Where it was: a computer Milepost knows as a link, another one by Bitdefender's name for it, or how many there were.
 * Without a match the words must also be true while Milepost can't read whose record it is.
 */
function mp_bd_threat_place(array $incident, ?array $agent): string
{
    if ($agent !== null) return '<a href="agent.php?id=' . (int)$agent['id'] . '">' . e((string)($agent['display_name'] ?: $agent['hostname'])) . '</a>';
    if ($incident['computer'] !== null) return e(trim($incident['computer']['name']) ?: 'A computer without a name') . ' <small>No matching computer known in Milepost</small>';
    if ($incident['kind'] === 'endpoint') return 'Bitdefender does not name the computer';
    return $incident['computer_count'] === null ? 'Several computers' : ($incident['computer_count'] === 1 ? '1 computer' : (int)$incident['computer_count'] . ' computers');
}

/** Whose threats are not known, and why. Without this an empty list would look like good news. */
function mp_bd_threats_render_unknown(array $unknown, int $clientId, array $clientNames, ?int $refusedAt, int $now): void
{
    if ($clientId > 0) {
        $said = match (true) {
            $unknown['not_connected'] !== [] => 'This client is not connected to a Bitdefender company yet.',
            $unknown['refused'] !== [] => "Bitdefender doesn't let Milepost read this client's threats. Its Bitdefender plan may not include threat detection (EDR). Check the plan in GravityZone."
                . ($refusedAt === null ? '' : ' Last asked ' . mp_bd_saved_when($refusedAt, $now) . '.'),
            $unknown['unread'] !== [] => "This client's threats have not been read yet. Milepost checks every client in the background.",
            default => '',   // too old: the line with the time says so
        };
        if ($said !== '') echo '<p class="bd-notice">', e($said), $unknown['not_connected'] === [] ? '' : ' <a href="' . e(mp_bd_workspace_url('setup', $clientId)) . '">Open Client setup</a>', "</p>\n";
        return;
    }
    $lines = [];
    foreach (['refused' => "Bitdefender doesn't let Milepost read the threats of: ", 'unread' => 'Not read yet: ', 'expired' => 'Read too long ago to show: ', 'not_connected' => 'Not connected to Bitdefender: '] as $why => $said) {
        $names = array_map(static fn(int $id): string => (string)($clientNames[$id] ?? 'A client'), $unknown[$why]);
        if ($names === []) continue;
        sort($names, SORT_NATURAL | SORT_FLAG_CASE);
        $more = count($names) - MP_BD_THREAT_NAMES;
        $lines[] = $said . implode(', ', array_slice($names, 0, MP_BD_THREAT_NAMES)) . ($more > 0 ? " and $more more" : '') . '.';
    }
    if ($lines === []) return;
    echo '<div class="bd-notice"><strong>Threats are not known for every client.</strong>';
    foreach ($lines as $line) echo '<p>', e($line), '</p>';
    echo "</div>\n";
}

/** Why the list is empty. "None" is said only of lists that are whole and current. */
function mp_bd_threats_nothing(array $list, array $view, int $clientId, int $now): string
{
    $none = $view['state'] === '' ? 'No open threats' : 'No threats';
    $unknown = array_filter($list['unknown']) !== [];
    return match (true) {
        $list['cut'] !== [] => 'Nothing found among the threats listed here. Bitdefender has more open threats than are listed.',
        $view['state'] === 'all' && $list['more'],
        $view['q'] !== '' && ($unknown || $list['since'] !== null || $list['matched_at'] !== null) => 'Nothing found among the threats listed here.',
        $view['q'] !== '' => 'No threats match your search.',
        // Not a word about when there were none: this is not the time of a check for threats.
        $list['matched_at'] !== null => "$none are listed for this computer. Milepost last read this client's computers "
            . mp_bd_saved_when($list['matched_at'], $now) . ', so a threat may be missing here. To be sure, choose Show all of this client.',
        $list['since'] !== null => $clientId > 0 ? "$none at the last check that worked, " . mp_bd_saved_when($list['since'], $now) . '.'
            : "$none in the lists shown here. Not every list is up to date.",
        $list['agent'] !== null => "$none are listed for this computer.",
        $unknown => "$none at the clients that could be read.",
        default => "$none.",
    };
}

/** Everything on the Threats tab that a newer answer can change. $detections: there is a Detections tab to point to. */
function mp_bd_threats_render_results(array $list, array $view, int $clientId, array $clientNames, int $now, bool $detections = false): void
{
    $agentId = (int)($list['agent']['id'] ?? 0);
    $to = static fn(array $change): string => e(mp_bd_threats_url($clientId, $change + ['page' => 1] + $view, $agentId) . '#bd-saved-title');
    ?>
<div data-bd-saved-results>
<?php if ($detections && $clientNames !== []): ?><p class="bd-help">Attacks that Bitdefender put together from many signs. Single files and web pages are under <a href="<?= e(mp_bd_workspace_url('detections', $clientId)) ?>#bd-saved-title">Detections</a>.</p>
<?php endif; ?>
<?php mp_bd_saved_render_words(mp_bd_saved_words($list, $clientId, $clientNames, $now)); ?>
<?php mp_bd_threats_render_unknown($list['unknown'], $clientId, $clientNames, $list['refused_at'], $now); ?>
    <?php if ($list['answered'] > 0 && !$list['placed']): ?>
      <p class="bd-notice">Milepost doesn&#039;t know which Bitdefender record belongs to <?= e((string)($list['agent']['display_name'] ?: $list['agent']['hostname'])) ?>, so it can&#039;t say which threats are on it. <a href="<?= e(mp_bd_threats_url($clientId)) ?>#bd-saved-title">Show all threats of this client</a></p>
    <?php elseif ($list['answered'] > 0): ?>
    <?php foreach ($list['cut'] as $id => [$open, $here]): ?>
      <p class="bd-notice"><?= $clientId > 0 ? '' : e((string)($clientNames[$id] ?? 'A client') . ': ') ?>Bitdefender has <?= (int)$open ?> open threats. The <?= (int)$here ?> that changed last are here.</p>
    <?php endforeach; ?>
    <?php if ($list['agent'] !== null): ?>
      <p class="bd-help">Only threats on <strong><?= e((string)($list['agent']['display_name'] ?: $list['agent']['hostname'])) ?></strong>. <a href="<?= e(mp_bd_threats_url($clientId)) ?>#bd-saved-title">Show all of this client</a></p>
    <?php endif; ?>
    <div class="bd-computer-tools">
      <nav class="seg" aria-label="Show threats">
        <?php foreach (['' => ['Open', 'open'], 'all' => ['All', 'all']] as $state => [$label, $count]): $on = $view['state'] === $state; ?>
          <a class="seg-btn<?= $on ? ' is-on' : '' ?>" href="<?= $to(['state' => $state]) ?>"<?= $on ? ' aria-current="true"' : '' ?>><?= $label ?> <small><?= (int)$list['counts'][$count] ?></small></a>
        <?php endforeach; ?>
      </nav>
      <form class="bd-computer-search" method="get" action="bitdefender.php#bd-saved-title" role="search">
        <input type="hidden" name="tab" value="threats"><input type="hidden" name="client_id" value="<?= $clientId ?>">
        <?php if ($agentId > 0): ?><input type="hidden" name="agent_id" value="<?= $agentId ?>"><?php endif; ?>
        <?php if ($view['state'] !== ''): ?><input type="hidden" name="state" value="<?= e($view['state']) ?>"><?php endif; ?>
        <label class="sr-only" for="bd-threat-search">Search threats</label>
        <input id="bd-threat-search" type="search" name="q" value="<?= e($view['q']) ?>" maxlength="<?= MP_BD_SAVED_SEARCH_MAX ?>" autocomplete="off" placeholder="<?= $clientId > 0 ? 'Search threats or computers' : 'Search threats, computers or clients' ?>">
        <button class="btn-ghost btn-sm" type="submit">Search</button>
      </form>
    </div>
    <?php if ($view['state'] === 'all' && $list['more']): ?><p class="bd-help">Bitdefender has more closed ones than are listed here. Of each client, this list has the open ones and the 100 that changed last.</p><?php endif; ?>
    <?php if ($list['rows'] === []): ?>
      <p class="bd-empty" data-bd-computer-count><?= e(mp_bd_threats_nothing($list, $view, $clientId, $now)) ?><?php if ($view['q'] !== ''): ?> <a href="<?= $to(['q' => '']) ?>">Clear the search</a><?php endif; ?></p>
    <?php else: ?>
    <p class="bd-help" data-bd-computer-count><?= (int)$list['matches'] ?><?= $view['state'] === '' ? ' open' : '' ?> <?= $list['matches'] === 1 ? 'threat' : 'threats' ?><?php if ($view['q'] !== ''): ?> found. <a href="<?= $to(['q' => '']) ?>">Clear the search</a><?php endif; ?></p>
    <div class="bd-table-scroll bd-computer-directory bd-threats"><table><caption class="sr-only">Threats, the open and the worst first</caption><thead><tr><th scope="col">Severity</th><th scope="col">Threat</th><?php if ($clientId === 0): ?><th scope="col">Client</th><?php endif; ?><th scope="col">Computer</th><th scope="col">Blocked</th><th scope="col">Status</th><th scope="col">Last change</th></tr></thead><tbody>
      <?php foreach ($list['rows'] as $row): $incident = $row['incident']; ?>
        <tr data-bd-threat-row>
          <td><?= mp_bd_threat_severity_tag($incident['score']) ?><?php if ($incident['score'] !== null): ?><small>Score <?= (int)$incident['score'] ?> of 100</small><?php endif; ?></td>
          <td><a class="bd-device-name" href="<?= e(mp_bd_threat_url($row['client_id'], $incident['incident_ref'])) ?>"><?= str_replace('.', '.<wbr>', e(mp_bd_incident_title($incident))) ?></a><small>Incident <?= (int)$incident['number'] ?><?php
              if (trim($incident['name']) !== '' && $incident['attack_types'] !== []) echo ' · ', e(implode(', ', $incident['attack_types'])); ?></small></td>
          <?php if ($clientId === 0): ?><td data-label="Client"><?= e($row['client']) ?></td><?php endif; ?>
          <td data-label="Computer"><?= mp_bd_threat_place($incident, $row['agent']) ?></td>
          <td data-label="Blocked"><?= e(mp_bd_incident_action($incident['action'])) ?></td>
          <td data-label="Status"><?= mp_bd_threat_status_tag($incident['status']) ?></td>
          <td data-label="Last change"><?= str_replace(' UTC', '&nbsp;UTC', e(mp_bd_workspace_time($incident['changed_at']))) ?></td></tr>
      <?php endforeach; ?>
    </tbody></table></div>
    <?php if ($list['pages'] > 1): ?>
      <nav class="bd-section-head" aria-label="Pages of threats">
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

/**
 * The entries of an incident in the order they led to each other: [depth, id], each once. An entry with several parents
 * stands under the first one; a circle begins at the entry that started the incident. rest has no connection to another.
 *
 * @return array{tree:list<array{0:int,1:string}>,rest:list<string>}
 */
function mp_bd_threat_tree(array $nodes, array $links): array
{
    $byId = array_column($nodes, null, 'id');
    $children = $hasParent = [];
    foreach ($links as ['from' => $from, 'to' => $to]) {
        if (!isset($byId[$from], $byId[$to]) || $from === $to) continue;   // one end was cut
        $children[$from][$to] = true;
        $hasParent[$to] = true;
    }
    $ids = array_keys($byId);
    $starts = [...array_diff($ids, array_keys($hasParent)), ...array_keys(array_filter($byId, static fn(array $node): bool => $node['trigger'])), ...$ids];
    $tree = $seen = [];
    foreach ($starts as $start) {
        $next = isset($children[$start]) ? [[0, $start]] : [];
        while ($next !== []) {
            [$depth, $id] = array_pop($next);
            if (isset($seen[$id])) continue;
            $seen[$id] = true;
            $tree[] = [$depth, $id];
            foreach (array_reverse(array_keys($children[$id] ?? [])) as $child) $next[] = [$depth + 1, $child];
        }
    }
    return ['tree' => $tree, 'rest' => array_values(array_diff($ids, array_keys($seen)))];
}

function mp_bd_threat_time(?string $at): string
{
    return $at === null ? '' : gmdate('M j, Y H:i:s', (int)strtotime($at)) . ' UTC';
}

/** One program, file, address or other entry. */
function mp_bd_threat_render_node(array $node, int $depth): void
{
    $kinds = ['computer' => 'Computer', 'process' => 'Program', 'file' => 'File', 'address' => 'Address', 'registry' => 'Registry entry', 'user' => 'User', 'email' => 'Email', 'group' => 'Group'];
    $done = ['quarantined' => ['File quarantined', 'tag-st-resolved'], 'stopped' => ['Program stopped', 'tag-st-resolved'], 'stop_failed' => ['Program could not be stopped', 'tag-st-open']];
    $facts = array_filter(['Path' => $node['path'], 'User' => $node['user'], 'Started by' => $node['parent'], 'Address' => $node['address'], 'Port' => $node['port'],
        'Registry key' => $node['registry_path'], 'Registry value' => $node['registry_value'], 'Registry data' => $node['registry_data'], 'Process ID' => $node['pid'],
        'Size' => $node['size'] === null ? null : number_format($node['size']) . ' bytes', 'SHA-256' => $node['sha256']], static fn(int|string|null $value): bool => $value !== null && $value !== '');
    $id = 'bd-command-' . $node['id'];
    ?>
      <li class="bd-node bd-depth-<?= min($depth, MP_BD_THREAT_DEPTH) ?>">
        <?php if ($depth > 0): ?><span class="sr-only">Level <?= $depth + 1 ?>.</span><?php endif; ?>
        <p class="bd-node-head"><span class="bd-node-kind"><?= e($kinds[$node['kind']] ?? 'Entry') ?></span> <strong><?= e(trim($node['name']) ?: 'No name') ?></strong>
          <?php if ($node['trigger']): ?><span class="tag tag-st-acked">Raised the alarm</span><?php endif; ?>
          <?php foreach ($node['done'] as $what): ?><span class="tag <?= $done[$what][1] ?>"><?= e($done[$what][0]) ?></span><?php endforeach; ?>
          <?php if ($node['at'] !== null): ?><small><?= e(mp_bd_threat_time($node['at'])) ?></small><?php endif; ?></p>
        <?php if ($node['command'] !== ''): ?>
        <div class="bd-command-box"><pre class="bd-command"><code id="<?= e($id) ?>"><?= e($node['command']) ?></code></pre><button type="button" class="btn-ghost btn-sm" data-copy="<?= e($id) ?>" aria-label="Copy the command">Copy</button></div>
        <?php endif; ?>
        <?php if ($facts !== []): ?><dl><?php foreach ($facts as $label => $value): ?><div><dt><?= e($label) ?></dt><dd><?= e((string)$value) ?></dd></div><?php endforeach; ?></dl><?php endif; ?>
      </li>
<?php
}

/** How it unfolded, what Bitdefender detected and which techniques it saw. */
function mp_bd_threat_render_details(array $details): void
{
    $nodes = array_column($details['nodes'], null, 'id');
    $order = mp_bd_threat_tree($details['nodes'], $details['links']);
    $more = array_intersect_key(['nodes' => 'entries', 'links' => 'connections', 'detections' => 'detections', 'techniques' => 'techniques'], array_flip($details['cut']));
    foreach (['summary' => 'What happened', 'cause' => 'Why Bitdefender thinks so'] as $key => $heading) {
        $texts = array_filter($details[$key], static fn(string $text): bool => trim($text) !== '');
        if ($texts === []) continue;
        echo '<h3>', e($heading), '</h3>';
        foreach ($texts as $text) echo '<p class="bd-story">', e($text), '</p>';
    }
    ?>
    <?php if ($more !== []): ?><p class="bd-notice">Bitdefender has more <?= e(implode(' and ', array_filter([implode(', ', array_slice($more, 0, -1)), (string)end($more)]))) ?> than are shown here. Open incident <?= (int)$details['incident']['number'] ?> in GravityZone to see everything.</p><?php endif; ?>
    <?php if (in_array('text', $details['cut'], true)): ?><p class="bd-help">Long texts are shortened. A shortened text ends with “…”.</p><?php endif; ?>
    <?php if ($order['tree'] !== []): ?>
    <h3>How it unfolded</h3>
    <p class="bd-help">Read from top to bottom. Each entry is indented under the one that led to it.</p>
    <ol class="bd-unfold">
<?php foreach ($order['tree'] as [$depth, $id]) mp_bd_threat_render_node($nodes[$id], $depth); ?>
    </ol>
    <?php endif; ?>
    <?php if ($order['rest'] !== []): ?>
    <h3><?= $order['tree'] === [] ? 'What was involved' : 'Also part of this threat' ?></h3>
    <ol class="bd-unfold">
<?php foreach ($order['rest'] as $id) mp_bd_threat_render_node($nodes[$id], 0); ?>
    </ol>
    <?php endif; ?>
    <?php if ($details['detections'] !== []): ?>
    <h3>What Bitdefender detected</h3>
    <ul class="bd-found">
      <?php foreach ($details['detections'] as $found): $on = array_map(static fn(string $id): string => trim($nodes[$id]['name']) ?: 'No name', array_filter($found['nodes'], static fn(string $id): bool => isset($nodes[$id]))); ?>
      <li><strong><?= e(trim($found['name']) ?: 'Detection without a name') ?></strong><small><?= e(implode(' · ', array_filter([mp_bd_threat_time($found['at']), MP_BD_ANTIVIRUS[$found['by']] ?? $found['by'], $on === [] ? '' : 'on ' . implode(', ', array_unique($on))]))) ?></small></li>
      <?php endforeach; ?>
    </ul>
    <?php endif; ?>
    <?php if ($details['techniques'] !== []): ?>
    <h3>Techniques the attacker used</h3>
    <p class="bd-help">The codes are from MITRE ATT&amp;CK, a public list of attack methods.</p>
    <ul class="bd-found">
      <?php foreach ($details['techniques'] as $technique): ?><li><strong><?= e(trim($technique['name']) ?: 'Technique without a name') ?></strong><small><?= e(implode(' · ', array_filter([$technique['code'], $technique['tactic']]))) ?></small></li><?php endforeach; ?>
    </ul>
    <?php endif; ?>
<?php
}

/**
 * One threat. Without details and without a refusal the page's script asks for both and puts the answer in this place.
 *
 * actions is what an administrator can do from here (bitdefender_threat_actions.php), null or absent while nothing is switched on.
 *
 * @param array{clientId:int,clientName:string,ref:string,incident:?array,checkedAt:?int,agent:?array,details:?array,refusal:?string,now:int} $m incident is
 *   what the saved list knows, details the live answer, refusal why there is none
 */
function mp_bd_threat_render(array $m): void
{
    $details = $m['details'];
    $incident = $details['incident'] ?? $m['incident'];
    $url = mp_bd_threat_url($m['clientId'], $m['ref']);
    $asking = $details === null && $m['refusal'] === null;
    $several = $incident !== null && $incident['kind'] !== 'endpoint';
    $one = !$several || $incident['computer_count'] === 1;
    ?>
  <section id="bd-threat" class="bd-package"<?php if ($asking): ?> data-bd-panel-src="<?= e($url . '&fragment=1') ?>" data-bd-panel="bitdefender-threat" data-bd-failure="Milepost could not read the details from Bitdefender just now ({time} UTC)."<?php endif; ?>>
    <?php if ($m['refusal'] !== null): ?><p class="bd-notice" role="status"><?= e($m['refusal']) ?></p><?php endif; ?>
    <?php if ($incident !== null): ?>
    <h2><?= e(mp_bd_incident_title($incident)) ?></h2>
    <p class="bd-notice">This is incident <?= (int)$incident['number'] ?> in GravityZone. <?= empty($m['actions']['isolation']) ? 'To change its status, isolate a computer or stop a program, open it there. Milepost only shows it.' : 'To change its status or stop a program, open it there.' ?></p>
    <?php if ($details !== null): ?><p class="bd-help">Read from Bitdefender at <?= gmdate('H:i', $m['now']) ?> UTC:</p>
    <?php elseif ($m['checkedAt'] !== null): ?><p class="bd-help">From the last check, <?= e(mp_bd_saved_when($m['checkedAt'], $m['now'])) ?>:</p><?php endif; ?>
    <dl class="bd-facts">
      <div><dt>Severity</dt><dd><?= mp_bd_threat_severity_tag($incident['score']) ?><?= $incident['score'] === null ? '' : ' Score ' . (int)$incident['score'] . ' of 100' ?></dd></div>
      <div><dt>Status</dt><dd><?= mp_bd_threat_status_tag($incident['status']) ?></dd></div>
      <div><dt>Blocked</dt><dd><?= e(mp_bd_incident_action($incident['action'])) ?><?= $incident['action'] === 'reported' ? '. Bitdefender did not block it.' : '' ?></dd></div>
      <div><dt>Client</dt><dd><?= e($m['clientName']) ?></dd></div>
      <div><dt><?= $one ? 'Computer' : 'Computers' ?></dt><dd><?= mp_bd_threat_place($incident, $m['agent']) ?><?php if ($several): ?>. GravityZone names <?= $one ? 'it' : 'them' ?> under incident <?= (int)$incident['number'] ?>.<?php endif; ?></dd></div>
      <?php if ($incident['attack_types'] !== []): ?><div><dt>Kind of attack</dt><dd><?= e(implode(', ', $incident['attack_types'])) ?></dd></div><?php endif; ?>
      <?php if ($incident['priority'] !== 'unknown'): ?><div><dt>Priority in GravityZone</dt><dd><?= e(ucfirst($incident['priority'])) ?></dd></div><?php endif; ?>
      <div><dt>First seen</dt><dd><?= e(mp_bd_workspace_time($incident['created_at'])) ?></dd></div>
      <div><dt>Last change</dt><dd><?= e(mp_bd_workspace_time($incident['changed_at'])) ?></dd></div>
      <?php if ($incident['closed_at'] !== null): ?><div><dt>Closed</dt><dd><?= e(mp_bd_workspace_time($incident['closed_at'])) ?></dd></div><?php endif; ?>
      <?php foreach ($incident['part_of'] as $ref): ?><div><dt>Part of</dt><dd><a href="<?= e(mp_bd_threat_url($m['clientId'], $ref)) ?>">A threat on several computers</a></dd></div><?php endforeach; ?>
    </dl>
    <?php endif; ?>
    <?php if ($asking): ?>
    <p aria-live="polite" data-bd-checking="Asking Bitdefender how it unfolded…"></p>
    <noscript><a class="btn-primary" href="<?= e($url . '&live=1') ?>">Show the details</a></noscript>
    <?php endif; ?>
    <?php if (($m['actions'] ?? null) !== null) mp_bd_threat_actions_render($m); ?>
    <?php if ($details !== null) mp_bd_threat_render_details($details); ?>
  </section>
<?php
}
