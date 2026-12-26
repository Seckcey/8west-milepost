<?php
declare(strict_types=1);
/**
 * What the Protection tabs share to show saved status, and the list of computers. mp_bd_saved_section() draws a tab's
 * results with their controls; the page's script asks for newer status in the background and replaces only the results.
 */
require_once __DIR__ . '/asset_version.php';
require_once __DIR__ . '/bitdefender_protection_status.php';
require_once __DIR__ . '/bitdefender_computer_status.php';
require_once __DIR__ . '/capabilities.php';

const MP_BD_SAVED_SEARCH_MAX = 100;

/** The list's own part of the address: one status, a search text and a page. Null when it is not one of ours. */
function mp_bd_saved_list_query(array $query): ?array
{
    $state = $query['state'] ?? '';
    $search = $query['q'] ?? '';
    $page = $query['page'] ?? '1';
    if (!is_string($state) || ($state !== '' && !isset(MP_BD_COMPUTER_STATUSES[$state]))) return null;
    if (!is_string($search) || !mb_check_encoding($search, 'UTF-8')) return null;
    if (!is_string($page) || preg_match('/^[1-9][0-9]{0,5}$/D', $page) !== 1) return null;
    return ['state' => $state, 'q' => mb_substr(trim($search), 0, MP_BD_SAVED_SEARCH_MAX), 'page' => (int)$page];
}

function mp_bd_saved_list_url(int $clientId, array $view, bool $fragment = false): string
{
    $extra = array_filter(['state' => $view['state'] ?? '', 'q' => $view['q'] ?? ''], static fn(string $value): bool => $value !== '');
    if (($view['page'] ?? 1) > 1) $extra['page'] = $view['page'];
    if ($fragment) $extra['fragment'] = 'computers';
    return mp_bd_workspace_url('computers', $clientId) . ($extra === [] ? '' : '&' . http_build_query($extra));
}

/** "6 minutes ago (14:25 UTC)". The clock time stays true while the page is left open. */
function mp_bd_saved_when(int $at, int $now): string
{
    $minutes = intdiv(max(0, $now - $at), 60);
    $hours = intdiv($minutes, 60);
    $ago = match (true) {
        $minutes < 1 => 'less than a minute ago',
        $minutes < 60 => $minutes . ($minutes === 1 ? ' minute ago' : ' minutes ago'),
        default => $hours . ($hours === 1 ? ' hour ago' : ' hours ago'),
    };
    return $ago . ' (' . gmdate(gmdate('Y-m-d', $at) === gmdate('Y-m-d', $now) ? 'H:i' : 'M j, H:i', $at) . ' UTC)';
}

function mp_bd_saved_usable(?array $answer): bool
{
    return in_array($answer['level'] ?? '', ['current', 'late'], true);
}

/** What to say instead of an answer that cannot be shown. Null when it can. */
function mp_bd_saved_missing(?array $answer): ?string
{
    return match (true) {
        mp_bd_saved_usable($answer) => null,
        ($answer['level'] ?? '') === 'expired' => 'Last checked ' . gmdate('M j, H:i', $answer['checked_at']) . ' UTC. That is too long ago to show.',
        ($answer['failed_at'] ?? null) !== null => 'Bitdefender could not be read for this yet.',
        default => 'Not checked yet. Milepost checks this in the background.',
    };
}

/** $what names the part of a page that was asked for, like "the plan". Empty when there is nothing to tell apart. $who was asked. */
function mp_bd_saved_failure(int $at, string $code, bool $shown, int $now, string $what = '', string $who = 'Bitdefender'): string
{
    return 'The last try' . ($what === '' ? '' : ' to read ' . $what) . ', ' . mp_bd_saved_when($at, $now) . ', failed: ' . match ($code) {
        'busy' => $who . ' was busy',
        'slow' => $who . ' took too long to answer',
        'changed' => 'the connection changed during the check',
        default => $who . ' gave no usable answer',
    } . '.' . ($shown ? ' The earlier answer is shown.' : '') . ' Milepost keeps trying.';
}

/**
 * The three lines of mp_bd_saved_words() for a few answers shown together, by name when there are several. The oldest
 * time counts, so nothing is older than it says. When only some of them failed, the line names those.
 */
function mp_bd_saved_answer_words(array $answers, int $now): array
{
    $answers = array_filter($answers);
    $shown = array_filter($answers, 'mp_bd_saved_usable');
    $failed = array_filter($answers, static fn(array $answer): bool => $answer['failed_at'] !== null);
    $codes = array_unique(array_column($failed, 'failure_code'));
    $what = count($failed) === count($answers) ? '' : implode(' and ', array_filter(array_keys($failed), 'is_string'));
    return ['checked' => $shown === [] ? '' : 'Checked ' . mp_bd_saved_when(min(array_column($shown, 'checked_at')), $now) . '.',
        'late' => in_array('late', array_column($shown, 'level'), true) ? 'This check is older than usual.' : '',
        'failed' => $failed === [] ? '' : mp_bd_saved_failure(max(array_column($failed, 'failed_at')), count($codes) === 1 ? reset($codes) : '',
            array_diff_key($failed, $shown) === [], $now, $what)];
}

/** @return array{checked:string,late:string,failed:string} the time of the answers, and apart from it what went wrong since */
function mp_bd_saved_words(array $list, int $clientId, array $clientNames, int $now, string $who = 'Bitdefender'): array
{
    $out = ['checked' => '', 'late' => '', 'failed' => ''];
    if ($list['oldest'] !== null) {
        $oldest = mp_bd_saved_when($list['oldest'], $now);
        $newest = mp_bd_saved_when($list['newest'], $now);
        $out['checked'] = $clientId > 0 || $oldest === $newest ? "Checked $oldest." : "Oldest check $oldest, newest $newest.";
    } elseif ($list['covered'] < $list['total']) {
        $out['checked'] = ($list['expired'] ?? null) === null ? 'There is no current check to show.'
            : ($clientId > 0 ? 'Last checked ' : 'Newest check ') . mp_bd_saved_when($list['expired'], $now) . '. That is too long ago to show.';
    }
    if ($list['late'] > 0) {
        $out['late'] = $clientId > 0 ? 'This check is older than usual.'
            : ($list['late'] === 1 ? 'The check of 1 client is older than usual.' : 'The checks of ' . $list['late'] . ' clients are older than usual.');
    }
    if ($list['failed'] !== []) {
        if ($clientId > 0) {
            $failure = reset($list['failed']);
            $out['failed'] = mp_bd_saved_failure($failure['at'], $failure['code'], $failure['shown'], $now, who: $who);
        } else {
            $names = array_map(static fn(int $id): string => (string)($clientNames[$id] ?? 'Unassigned'), array_keys($list['failed']));
            sort($names, SORT_NATURAL | SORT_FLAG_CASE);
            $more = count($names) - 5;
            $out['failed'] = 'The last try failed for ' . (count($names) === 1 ? '1 client: ' : count($names) . ' clients: ')
                . implode(', ', array_slice($names, 0, 5)) . ($more > 0 ? " and $more more" : '') . '. Earlier answers are shown where there are any. Milepost keeps trying.';
        }
    }
    return $out;
}

/** @param array{checked:string,late:string,failed:string} $words */
function mp_bd_saved_render_words(array $words): void
{
    ?>
    <?php if ($words['checked'] !== ''): ?><p class="bd-help" data-bd-checked><?= e($words['checked']) ?></p><?php endif; ?>
    <?php if ($words['late'] !== ''): ?><p class="bd-notice"><?= e($words['late']) ?></p><?php endif; ?>
    <?php if ($words['failed'] !== ''): ?><p class="bd-notice" data-bd-failed><?= e($words['failed']) ?></p><?php endif; ?>
<?php
}

/** Where the connected account stands. Nothing before it was ever asked. */
function mp_bd_saved_render_account(?array $answer): void
{
    if ($answer === null) return;
    $missing = mp_bd_saved_missing($answer);
    $summary = $missing === null ? $answer['payload'] : null;
    ?>
    <p class="bd-connection">Account report: <?= e($missing ?? mp_bd_workspace_connection($summary) . ' · Last account refresh ' . mp_bd_workspace_time($summary['sync_health']['last_success_at'] ?? null)) ?></p>
<?php
}

/** Test data says so. */
function mp_bd_saved_render_test_notice(?array $answer): void
{
    if (!mp_bd_saved_usable($answer) || ($answer['payload']['last_source_mode'] ?? '') !== 'mock') return;
    ?>
    <div class="bd-notice"><strong>Test evidence</strong><p>This connection is returning mock data. It is not production protection or billing evidence.</p></div>
<?php
}

/**
 * A tab's saved results with their controls. Newer results come from the address $src.
 *
 * @param callable $results prints one element with data-bd-saved-results
 */
function mp_bd_saved_section(string $tab, int $clientId, string $heading, string $src, string $csrf, callable $results, bool $clients = true): void
{
    $id = $tab === 'computers' ? 'client-computers' : 'bd-saved-title';
    ?>
<section class="bd-saved" aria-labelledby="<?= $id ?>" data-bd-saved data-bd-tab="<?= e($tab) ?>" data-bd-client="<?= $clientId ?>" data-bd-csrf="<?= e($csrf) ?>"
    data-bd-src="<?= e($src) ?>">
    <div class="bd-section-head"><h2 id="<?= $id ?>"><?= e($heading) ?></h2>
      <?php /* Only one client's computers, threats or detections can be checked at once. Every other tab asks one or two questions. */ ?>
      <?php if (!in_array($tab, ['computers', 'threats', 'detections'], true) || $clientId > 0): ?><button type="button" class="btn-ghost btn-sm" data-bd-check-now hidden>Check now</button>
      <?php elseif ($clients): ?><span>Milepost checks every client in the background. Open a client to check it now.</span><?php endif; ?></div>
    <p class="bd-help" role="status" data-bd-saved-note></p>
    <button type="button" class="btn-ghost btn-sm" data-bd-show-new hidden>Show new results</button>
<?php $results(); ?>
</section>
<script src="assets/js/bitdefender-saved.js?v=<?= e(MP_ASSET_VER) ?>" defer></script>
<?php
}

/** The one button of a computer in the list. Progress has a window of its own, the same one as on the computer's page. */
function mp_bd_saved_render_button(string $button, array $agent): void
{
    $more = match ($button) {
        'watch_progress' => ' target="mp-bd-progress-' . (int)$agent['id'] . '" rel="noopener"',
        'check_now' => ' data-bd-check-row',
        default => '',
    };
    echo '<a class="btn-ghost btn-sm" href="' . e(mp_bd_computer_button_url($button, $agent)) . '"' . $more . '>' . e(MP_BD_COMPUTER_BUTTONS[$button]) . '</a>';
}

/**
 * Everything on the list of computers that newer status can change.
 *
 * @param array $list what mp_bd_saved_computers() returned
 * @param array{state:string,q:string,page:int} $view what mp_bd_saved_list_query() returned
 * @param bool $choosing whether several computers can be ticked here: that needs the list's script
 */
function mp_bd_saved_render_results(array $list, array $view, int $clientId, array $clientNames, ?int $now = null, bool $choosing = true): void
{
    $now ??= time();
    $total = $list['total'];
    $counts = $list['counts'];
    $unchecked = $total - $list['covered'];
    $to = static fn(array $change): string => e(mp_bd_saved_list_url($clientId, $change + ['page' => 1] + $view) . '#client-computers');
    $tiles = ['unprotected' => (int)$list['no_av'] . ' with no antivirus seen', 'look' => 'each one says what to do', 'installing' => 'started, not finished yet',
        'protected' => $list['covered'] > 0 ? 'of ' . (int)$list['covered'] . ' checked' : 'no current check', 'unknown' => 'not enough evidence to decide'];
    // Servers are installed one at a time, and one computer alone has its own button.
    $pick = static fn(array $row): bool => $choosing && $clientId > 0 && $row['status']['button'] === 'install' && mp_os_name_is_workstation((string)$row['agent']['os_name']);
    // One client that is not connected has the link to Client setup above the counts, so its rows do not repeat it.
    $connectAbove = ($list['report'] ?? null) === 'not_connected';
    $picking = count(array_filter($list['rows'], $pick)) > 1;
    ?>
<div data-bd-saved-results>
    <?php if ($connectAbove): ?>
      <p class="bd-notice">This client is not connected to a Bitdefender company yet. <?= $list['oldest'] === null ? '' : 'Until then, Milepost looks for its computers in the list of your whole Bitdefender account. ' ?><a href="<?= e(mp_bd_workspace_url('setup', $clientId)) ?>">Open Client setup</a></p>
    <?php endif; ?>
<?php mp_bd_saved_render_words(mp_bd_saved_words($list, $clientId, $clientNames, $now)); ?>
<?php mp_bd_saved_render_test_notice($list['account'] ?? null); ?>
    <?php if ($total === 0): ?>
      <div class="bd-empty"><strong>No managed computers in this view.</strong><p>Computers appear here once they are added to Milepost<?= $clientId > 0 ? ' for this client' : '' ?>.</p></div>
<?php mp_bd_saved_render_account($list['account'] ?? null); ?>
    <?php else: ?>
    <div class="mp-cards bd-tiles">
      <?php foreach (MP_BD_COMPUTER_STATUSES as $key => $label): ?>
      <div class="mp-stat"><span class="mp-stat-label"><?= e($label) ?></span>
        <span class="mp-stat-val"><a href="<?= $to(['state' => $key, 'q' => '']) ?>" aria-label="<?= e($label . ': ' . $counts[$key] . '. Show these computers') ?>"><?= (int)$counts[$key] ?></a></span>
        <span class="bd-tile-note"><?= e($tiles[$key]) ?></span></div>
      <?php endforeach; ?>
    </div>
    <p class="bd-help bd-caution">Protected means Bitdefender reports its software is current. It does not prove a computer is free of threats.</p>
    <?php /* When there is no check at all, the first line says so. */ ?>
    <?php if ($unchecked > 0 && $list['covered'] > 0): ?>
      <p class="bd-help bd-caution" data-bd-unchecked><?= $unchecked === 1 ? '1 computer has no current check. For it,' : (int)$unchecked . ' computers have no current check. For those,' ?> Milepost shows only what it knows itself.</p>
    <?php endif; ?>
    <?php if ($list['reported'] !== null): ?>
      <p class="bd-help bd-client-facts">Computers in Bitdefender: <strong><?= (int)$list['reported'] ?></strong> · Active licenses reported: <strong><?= (int)$list['active_licenses'] ?></strong></p>
    <?php endif; ?>
<?php mp_bd_saved_render_account($list['account'] ?? null); ?>
    <div class="bd-computer-tools">
      <nav class="seg" aria-label="Show computers">
        <a class="seg-btn<?= $view['state'] === '' ? ' is-on' : '' ?>" href="<?= $to(['state' => '']) ?>"<?= $view['state'] === '' ? ' aria-current="true"' : '' ?>>All <small><?= (int)$total ?></small></a>
        <?php foreach (MP_BD_COMPUTER_STATUSES as $key => $label): $on = $view['state'] === $key; ?>
          <a class="seg-btn<?= $on ? ' is-on' : '' ?>" href="<?= $to(['state' => $key]) ?>"<?= $on ? ' aria-current="true"' : '' ?>><?= e($label) ?> <small><?= (int)$counts[$key] ?></small></a>
        <?php endforeach; ?>
      </nav>
      <form class="bd-computer-search" method="get" action="bitdefender.php#client-computers" role="search">
        <input type="hidden" name="tab" value="computers"><input type="hidden" name="client_id" value="<?= $clientId ?>">
        <?php if ($view['state'] !== ''): ?><input type="hidden" name="state" value="<?= e($view['state']) ?>"><?php endif; ?>
        <label class="sr-only" for="bd-saved-search">Search computers</label>
        <input id="bd-saved-search" type="search" name="q" value="<?= e($view['q']) ?>" maxlength="<?= MP_BD_SAVED_SEARCH_MAX ?>" autocomplete="off" placeholder="<?= $clientId > 0 ? 'Search computers' : 'Search computers or clients' ?>">
        <button class="btn-ghost btn-sm" type="submit">Search</button>
      </form>
    </div>
    <p class="bd-help" data-bd-computer-count><?= $view['state'] !== '' || $view['q'] !== ''
        ? (int)$list['matches'] . ' of ' . (int)$total . ' computers match. <a href="' . $to(['state' => '', 'q' => '']) . '">Show all</a>'
        : (int)$total . ($total === 1 ? ' computer' : ' computers') ?></p>
    <?php if ($list['rows'] === []): ?><p class="bd-empty"><?= match (true) {
        $view['q'] === '' => 'No computers match this filter.',
        $view['state'] === '' => 'No computers match your search.',
        default => 'No computers match this filter and search.',
    } ?></p>
    <?php else: ?>
    <?php if ($picking): ?>
    <form id="bd-group" class="bd-group-bar" method="get" action="bitdefender_group.php" data-bd-max="<?= BD_GROUP_MAX_COMPUTERS ?>">
      <input type="hidden" name="client_id" value="<?= $clientId ?>">
      <span role="status" data-bd-picked>Tick up to <?= BD_GROUP_MAX_COMPUTERS ?> computers to install on all of them at once. Servers are installed one at a time.</span>
      <button class="btn-ghost btn-sm" type="submit">Review installation</button>
    </form>
    <?php endif; ?>
    <div class="bd-table-scroll bd-computer-directory"><table><caption class="sr-only">Managed computers, their protection and the next step</caption><thead><tr><?php if ($picking): ?><th scope="col" data-bd-pick><span class="sr-only">Choose</span></th><?php endif; ?><th scope="col">Computer</th><?php if ($clientId === 0): ?><th scope="col">Client</th><?php endif; ?><th scope="col">Protection</th><th scope="col">Last seen</th><th scope="col">Next step</th></tr></thead><tbody>
      <?php foreach ($list['rows'] as $row): $agent = $row['agent']; $status = $row['status']; ?>
        <tr data-bd-computer-row data-bd-state="<?= e($status['key']) ?>">
          <?php if ($picking): ?><td data-bd-pick><?php if ($pick($row)): ?><label><input type="checkbox" form="bd-group" name="agent_ids[]" value="<?= (int)$agent['id'] ?>" aria-label="Choose <?= e($row['name']) ?>"></label><?php endif; ?></td><?php endif; ?>
          <td><a class="bd-device-name" href="<?= e(mp_bd_computer_button_url('open_computer', $agent)) ?>"><?= e($row['name']) ?></a><small><?= e((string)$agent['os_name']) ?> · Agent <?= e((string)$agent['agent_version'] ?: 'not reported') ?></small></td>
          <?php if ($clientId === 0): ?><td data-label="Client"><?= e($row['client']) ?></td><?php endif; ?>
          <td data-bd-verdict><span class="<?= e(trim('tag ' . MP_BD_STATE_TAGS[$status['key']])) ?>"><?= e($status['label']) ?></span><small><?= e($status['sentence']) ?></small>
            <?php if ($row['no_av']): ?><strong class="tag tag-st-open"><?= e(MP_BD_NO_AV) ?></strong><?php endif; ?>
            <?php if (mp_bd_plain_policy($row['state']['record'] ?? null)): ?><strong class="tag tag-st-acked" data-bd-plain-policy><?= e(MP_BD_PLAIN_POLICY_LABEL) ?></strong><small><?= e(MP_BD_PLAIN_POLICY_TEXT) ?></small><?php endif; ?>
            <?php if (($row['threats'] ?? 0) > 0): ?><a class="bd-row-threats" href="<?= e(mp_bd_workspace_url('threats', (int)$agent['client_id']) . '&agent_id=' . (int)$agent['id']) ?>"><?= $row['threats_more'] ? 'at least ' : '' ?><?= (int)$row['threats'] ?> open <?= $row['threats'] === 1 ? 'threat' : 'threats' ?></a><?php if ($row['threats_at'] !== null): ?><small>as of <?= e(mp_bd_saved_when($row['threats_at'], $now)) ?></small><?php endif; ?><?php endif; ?>
            <?php if (($row['detections'] ?? 0) > 0): ?><div><a class="bd-row-threats" href="<?= e(mp_bd_workspace_url('detections', (int)$agent['client_id']) . '&agent_id=' . (int)$agent['id']) ?>"><?= $row['detections_more'] ? 'at least ' : '' ?><?= (int)$row['detections'] ?> <?= $row['detections'] === 1 ? 'detection' : 'detections' ?> in the last 30 days</a><?php if ($row['detections_at'] !== null): ?><small>as of <?= e(mp_bd_saved_when($row['detections_at'], $now)) ?></small><?php endif; ?></div><?php endif; ?>
            <?php foreach ($status['notes'] as $note): ?><small><?= e($note) ?></small><?php endforeach; ?>
            <?php if ($status['button'] === 'install' && mp_os_name_is_server((string)$agent['os_name'])): ?><small>Windows server. Installing on a server from Milepost has not been tested yet.</small><?php endif; ?></td>
          <td data-label="Last seen"><?= e(mp_bd_workspace_time($agent['last_seen_at'] ?? null)) ?></td>
          <td><?php if ($status['button'] !== null && !($connectAbove && $status['button'] === 'set_up_client')) mp_bd_saved_render_button($status['button'], $agent); ?></td></tr>
      <?php endforeach; ?>
    </tbody></table></div>
    <?php if ($list['pages'] > 1): ?>
      <nav class="bd-section-head" aria-label="Pages of computers">
        <span><?php if ($list['page'] > 1): ?><a class="btn-ghost btn-sm" rel="prev" href="<?= $to(['page' => $list['page'] - 1]) ?>">Previous</a><?php endif; ?></span>
        <span>Page <?= (int)$list['page'] ?> of <?= (int)$list['pages'] ?></span>
        <span><?php if ($list['page'] < $list['pages']): ?><a class="btn-ghost btn-sm" rel="next" href="<?= $to(['page' => $list['page'] + 1]) ?>">Next</a><?php endif; ?></span>
      </nav>
    <?php endif; ?>
    <?php endif; ?>
    <?php endif; ?>
    <?php if (($list['unlinked'] ?? []) !== []): $unlinked = count($list['unlinked']); ?>
      <details class="bd-unlinked" id="provider-unlinked">
        <summary><span><strong><?= $unlinked ?> <?= $unlinked === 1 ? 'computer in Bitdefender is' : 'computers in Bitdefender are' ?> not linked to a computer in Milepost.</strong>
          Check the existing installation before installing again.</span><span class="btn-ghost btn-sm">Review</span></summary>
        <div class="bd-table-scroll"><table><thead><tr><th scope="col">Computer in Bitdefender</th><th scope="col">Link</th><th scope="col">Report</th></tr></thead><tbody>
          <?php foreach ($list['unlinked'] as $endpoint): ?><tr><td><?= e((string)$endpoint['name']) ?></td><td><?= $endpoint['mapping_state'] === 'needs_review' ? 'Two links disagree. Review needed' : 'Not linked' ?></td><td><?= e(mp_bd_workspace_protection_text($endpoint)) ?> · License: <?= e(mp_bd_workspace_license($endpoint)) ?></td></tr><?php endforeach; ?>
        </tbody></table></div>
      </details>
    <?php endif; ?>
</div>
<?php
}

function mp_bd_saved_list_heading(int $clientId, array $clientNames): string
{
    return 'Computers' . ($clientId > 0 ? ' for ' . (string)($clientNames[$clientId] ?? 'this client') : '');
}

/** The list of computers with its controls. */
function mp_bd_saved_render(array $list, array $view, int $clientId, array $clientNames, string $csrf, ?int $now = null): void
{
    mp_bd_saved_section('computers', $clientId, mp_bd_saved_list_heading($clientId, $clientNames), mp_bd_saved_list_url($clientId, $view, true), $csrf,
        static fn() => mp_bd_saved_render_results($list, $view, $clientId, $clientNames, $now));
}
