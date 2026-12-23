<?php
declare(strict_types=1);
/**
 * The Computers tab drawn from saved status. mp_bd_saved_render() draws all of it; the page's script asks for
 * newer status in the background and replaces only what mp_bd_saved_render_results() draws.
 */
require_once __DIR__ . '/asset_version.php';
require_once __DIR__ . '/bitdefender_saved_computers.php';
require_once __DIR__ . '/bitdefender_workspace_view.php';   // mp_bd_workspace_protection_text()
require_once __DIR__ . '/capabilities.php';

const MP_BD_SAVED_SEARCH_MAX = 100;

/** The list's own part of the address: one state, a search text and a page. Null when it is not one of ours. */
function mp_bd_saved_list_query(array $query): ?array
{
    $state = $query['state'] ?? '';
    $search = $query['q'] ?? '';
    $page = $query['page'] ?? '1';
    if (!is_string($state) || ($state !== '' && !isset(MP_BD_COMPUTER_STATES[$state]))) return null;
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

/** @return array{checked:string,late:string,failed:string} the time of the answers, and apart from it what went wrong since */
function mp_bd_saved_words(array $list, int $clientId, array $clientNames, int $now): array
{
    $out = ['checked' => '', 'late' => '', 'failed' => ''];
    if ($list['oldest'] !== null) {
        $out['checked'] = $clientId > 0 || $list['oldest'] === $list['newest']
            ? 'Checked ' . mp_bd_saved_when($list['oldest'], $now) . '.'
            : 'Newest check ' . mp_bd_saved_when($list['newest'], $now) . ', oldest ' . mp_bd_saved_when($list['oldest'], $now) . '.';
    } elseif ($list['covered'] < $list['total']) {
        $out['checked'] = 'There is no current check to show.';
    }
    if ($list['late'] > 0) {
        $out['late'] = $clientId > 0 ? 'This check is older than usual.'
            : ($list['late'] === 1 ? 'The check of 1 client is older than usual.' : 'The checks of ' . $list['late'] . ' clients are older than usual.');
    }
    if ($list['failed'] !== []) {
        if ($clientId > 0) {
            $failure = $list['failed'][$clientId] ?? reset($list['failed']);
            $why = match ($failure['code']) {
                'busy' => 'Bitdefender was busy',
                'slow' => 'Bitdefender took too long to answer',
                'changed' => 'the connection changed during the check',
                default => 'Bitdefender could not be reached',
            };
            $out['failed'] = 'The last try, ' . mp_bd_saved_when($failure['at'], $now) . ', failed: ' . $why . '.'
                . ($list['oldest'] !== null ? ' The earlier answer is shown.' : '') . ' Milepost keeps trying.';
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

/**
 * Everything that newer status can change.
 *
 * @param array $list what mp_bd_saved_computers() returned
 * @param array{state:string,q:string,page:int} $view what mp_bd_saved_list_query() returned
 */
function mp_bd_saved_render_results(array $list, array $view, int $clientId, array $clientNames, ?int $now = null): void
{
    $now ??= time();
    $words = mp_bd_saved_words($list, $clientId, $clientNames, $now);
    $total = $list['total'];
    $counts = $list['counts'];
    $unchecked = $total - $list['covered'];
    $to = static fn(array $change): string => e(mp_bd_saved_list_url($clientId, $change + ['page' => 1] + $view) . '#client-computers');
    $tile = static fn(string $state): string => '<a href="' . $to(['state' => $state, 'q' => '']) . '" aria-label="' . e(MP_BD_COMPUTER_STATES[$state] . ': ' . $counts[$state] . '. Show these computers') . '">' . (int)$counts[$state] . '</a>';
    ?>
<div data-bd-saved-results>
    <?php if ($words['checked'] !== ''): ?><p class="bd-help" data-bd-checked><?= e($words['checked']) ?></p><?php endif; ?>
    <?php if ($words['late'] !== ''): ?><p class="bd-notice"><?= e($words['late']) ?></p><?php endif; ?>
    <?php if ($words['failed'] !== ''): ?><p class="bd-notice" data-bd-failed><?= e($words['failed']) ?></p><?php endif; ?>
    <?php if ($total === 0): ?>
      <div class="bd-empty"><strong>No managed computers in this view.</strong><p>Computers appear here once they are added to Milepost<?= $clientId > 0 ? ' for this client' : '' ?>.</p></div>
    <?php else: ?>
    <div class="mp-cards bd-tiles">
      <div class="mp-stat"><span class="mp-stat-label">Protected</span>
        <span class="mp-stat-val"><?= $tile('protected') ?> <small>of <?= (int)$list['covered'] ?> checked</small></span>
        <progress class="bd-meter" max="<?= max(1, $list['covered']) ?>" value="<?= (int)$counts['protected'] ?>" aria-hidden="true"></progress></div>
      <div class="mp-stat"><span class="mp-stat-label">Needs a look</span>
        <span class="mp-stat-val"><?= $tile('look') ?></span><span class="bd-tile-note">out of date, or the report needs a review</span></div>
      <div class="mp-stat"><span class="mp-stat-label">No managed Bitdefender</span>
        <span class="mp-stat-val"><?= $tile('unprotected') ?></span><span class="bd-tile-note"><?= (int)$list['no_av'] ?> with no antivirus seen</span></div>
      <div class="mp-stat"><span class="mp-stat-label">Cannot tell</span>
        <span class="mp-stat-val"><?= $tile('unknown') ?></span><span class="bd-tile-note"><?= $unchecked > 0 ? (int)$unchecked . ' without a current check' : 'not enough evidence to decide' ?></span></div>
    </div>
    <p class="bd-help bd-caution">Protected means Bitdefender reports its software is current. It does not prove a computer is free of threats.</p>
    <?php if ($list['reported'] !== null): ?>
      <p class="bd-help bd-client-facts">Computers in Bitdefender: <strong><?= (int)$list['reported'] ?></strong> · Active licenses reported: <strong><?= (int)$list['active_licenses'] ?></strong></p>
    <?php endif; ?>
    <div class="bd-computer-tools">
      <nav class="seg" aria-label="Show computers">
        <a class="seg-btn<?= $view['state'] === '' ? ' is-on' : '' ?>" href="<?= $to(['state' => '']) ?>"<?= $view['state'] === '' ? ' aria-current="true"' : '' ?>>All <small><?= (int)$total ?></small></a>
        <?php foreach (MP_BD_COMPUTER_STATES as $key => $label): $on = $view['state'] === $key; ?>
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
    <?php if ($list['rows'] === []): ?><p class="bd-empty">No computers match this filter and search.</p>
    <?php else: ?>
    <div class="bd-table-scroll bd-computer-directory"><table><caption class="sr-only">Managed computers, their protection and the next step</caption><thead><tr><th scope="col">Computer</th><th scope="col">Client</th><th scope="col">Protection</th><th scope="col">Last seen</th><th scope="col">Next step</th></tr></thead><tbody>
      <?php foreach ($list['rows'] as $row): $agent = $row['agent']; $state = $row['state']; $next = $row['next']; ?>
        <tr data-bd-computer-row data-bd-state="<?= e($state['key']) ?>">
          <td><a class="bd-device-name" href="agent.php?id=<?= (int)$agent['id'] ?><?= mp_agent_platform($agent) === 'windows' ? '&amp;tab=actions#bitdefender-deploy' : '' ?>"><?= e($row['name']) ?></a><small><?= e((string)$agent['os_name']) ?> · Agent <?= e((string)$agent['agent_version']) ?></small></td>
          <td><?= e($row['client']) ?></td>
          <td data-bd-verdict><span class="<?= e(trim('tag ' . MP_BD_STATE_TAGS[$state['key']])) ?>"><?= e($state['label']) ?></span><small><?= e($state['why']) ?></small>
            <?php if ($state['av_status'] === 'none_seen'): ?><strong class="tag tag-st-open"><?= e(MP_BD_NO_AV) ?></strong><?php endif; ?>
            <?php foreach ($state['notes'] as $note): ?><small><?= e($note) ?></small><?php endforeach; ?></td>
          <td><?= e(mp_bd_workspace_time($agent['last_seen_at'] ?? null)) ?></td>
          <td><a<?= $next['text'] === 'Install protection' ? ' class="btn-ghost btn-sm"' : '' ?> href="<?= e($next['href']) ?>"><?= e($next['text']) ?></a></td></tr>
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

/** The results with their controls. Only one client can be checked at once, so the list of all clients has no "Check now". */
function mp_bd_saved_render(array $list, array $view, int $clientId, array $clientNames, string $csrf, ?int $now = null): void
{
    ?>
<section class="bd-saved" aria-labelledby="client-computers" data-bd-saved data-bd-client="<?= $clientId ?>" data-bd-csrf="<?= e($csrf) ?>"
    data-bd-src="<?= e(mp_bd_saved_list_url($clientId, $view, true)) ?>">
    <div class="bd-section-head"><h2 id="client-computers">Computers<?= $clientId > 0 ? ' for ' . e((string)($clientNames[$clientId] ?? 'this client')) : '' ?></h2>
      <?php if ($clientId > 0): ?><button type="button" class="btn-ghost btn-sm" data-bd-check-now hidden>Check now</button>
      <?php else: ?><span>Milepost checks every client in the background. Open a client to check it now.</span><?php endif; ?></div>
    <p class="bd-help" role="status" data-bd-saved-note></p>
    <button type="button" class="btn-ghost btn-sm" data-bd-show-new hidden>Show new results</button>
<?php mp_bd_saved_render_results($list, $view, $clientId, $clientNames, $now); ?>
</section>
<script src="assets/js/bitdefender-saved.js?v=<?= e(MP_ASSET_VER) ?>" defer></script>
<?php
}
