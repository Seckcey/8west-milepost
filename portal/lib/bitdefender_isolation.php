<?php
declare(strict_types=1);
/**
 * Cutting a computer off the network through Bitdefender, and reconnecting it: which record at Bitdefender it is, and what
 * the page says. Whether it is cut off is always Bitdefender's answer of just now, never what was asked for.
 */
require_once __DIR__ . '/bitdefender_threats.php';
require_once __DIR__ . '/bitdefender_actions.php';
require_once __DIR__ . '/bitdefender_cut_off.php';

const MP_BD_ISOLATION_KINDS = ['isolate', 'reconnect'];
/** Bitdefender can go on calling a computer online this many seconds after its program is gone. */
const MP_BD_STILL_ONLINE = 3600;
const MP_BD_ISOLATION_MOVED = 'By now Milepost links this computer to another record at Bitdefender. Look at it again before you do this.';

function mp_bd_isolation_url(int $agentId): string
{
    return 'bitdefender_isolate.php?id=' . $agentId;
}

/** One computer of this tenant with its client, or null. */
function mp_bd_isolation_computer(PDO $pdo, mixed $id): ?array
{
    if (!is_string($id) || preg_match('/^[1-9][0-9]{0,9}$/D', $id) !== 1) return null;
    $st = tenant_prepare($pdo, 'SELECT a.id, a.tenant_id, a.client_id, a.hostname, a.display_name, a.os_name, c.name AS client_name, c.suite_customer_id
        FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = :client_tenant
        WHERE a.id = :agent AND a.tenant_id = :tenant AND a.is_archived = 0');
    $st->execute(['client_tenant' => tenant_require(), 'agent' => (int)$id, 'tenant' => tenant_require()]);
    return $st->fetch(PDO::FETCH_ASSOC) ?: null;
}

function mp_bd_isolation_name(array $agent): string
{
    return (string)(($agent['display_name'] ?? '') ?: $agent['hostname']);
}

/** With its name at Bitdefender when that is another one: a person has to see that both are the same computer. */
function mp_bd_isolation_both(array $agent, string $name): string
{
    $ours = mp_bd_isolation_name($agent);
    return strcasecmp($ours, $name) === 0 ? $name : "$ours ($name)";
}

/**
 * The computer's record at Bitdefender, or why there is none. It comes from the saved list, by a finished installation or an
 * answer from staff, never by name alone. That only finds the record: the page then shows what Bitdefender says about it now,
 * and the Gateway refuses when it is not this client's or has another name than the person saw.
 *
 * @return array{ref:?string,why:string,linked:?list<string>,current?:bool,records?:list<array>,named?:list<array>} linked: every record that is this computer by now, null when Milepost has no list to tell from;
 *   current: the list is not late, and the last look did not fail; records: those of linked, and named: those with this computer's name that nobody has linked to one, each for mp_bd_isolation_back()
 */
function mp_bd_isolation_record(PDO $pdo, string $slug, array $raw, array $agent): array
{
    $client = (int)$agent['client_id'];
    if (!mp_bd_customer_uuid_valid($agent['suite_customer_id'])) return ['ref' => null, 'why' => MP_BD_ACTION_REASONS['not_mapped'], 'linked' => null];
    $answers = mp_bd_saved_read($pdo, mp_bd_saved_source($slug, $raw), [$client], ['computers']);
    $saved = $answers[$client]['computers'] ?? null;
    if (mp_bd_saved_usable($saved) && $saved['state'] === 'not_connected') {
        return ['ref' => null, 'why' => 'This client is not connected to a Bitdefender company yet. An administrator connects it in Client setup, under Protection.', 'linked' => null];
    }
    if (!mp_bd_saved_usable($saved) || $saved['payload'] === null) {
        return ['ref' => null, 'why' => "Milepost has no current list of this client's computers at Bitdefender. It asks every few minutes. Until then, use GravityZone.", 'linked' => null];
    }
    $owners = mp_bd_threat_computers($pdo, $answers, $client)[$client] ?? [];
    $mine = array_keys(array_filter($owners, static fn(array $computer): bool => (int)$computer['id'] === (int)$agent['id']));
    $records = $named = [];
    $host = strtolower(trim((string)$agent['hostname']));
    foreach ($saved['payload'] as $record) {
        $ref = (string)$record['endpoint_ref'];
        $contact = ['ref' => $ref, 'seen' => (int)strtotime((string)($record['last_seen_at'] ?? '')),
            'online' => ($record['online_state'] ?? null) === 'online' ? (int)strtotime((string)mp_security_gateway_endpoint_contact($record)) : 0];
        // The same two names a new installation is looked for by.
        $same = $host !== '' && in_array($host, [strtolower(trim((string)$record['name'])), explode('.', strtolower(trim((string)($record['fqdn'] ?? ''))))[0]], true);
        if (in_array($ref, $mine, true)) $records[] = $contact;
        elseif ($same && !isset($owners[$ref])) $named[] = $contact;
    }
    $linked = array_column($records, 'ref');
    $ref = mp_bd_isolation_latest($records);
    return ['linked' => $linked, 'current' => mp_bd_saved_since($saved) === null, 'records' => $records, 'named' => $named] + match (true) {
        $records === [] => ['ref' => null, 'why' => 'Milepost does not know which record at Bitdefender is this computer. Link it on its page first, or use GravityZone.'],
        $ref === null => ['ref' => null, 'why' => 'Bitdefender has more than one record of this computer, and Milepost can not tell which one is current. Use GravityZone.'],
        default => ['ref' => $ref, 'why' => ''],
    };
}

/**
 * After a new installation Bitdefender keeps the earlier record, and can go on calling it online for a while after its program is gone.
 * Which of a computer's records is the one it has now, or null when that is not proven. It has to be proven against every other one:
 *   - Bitdefender says when it last saw the other one. Without that, nothing is proven.
 *   - It saw this one later, and the other one is not the only one it calls online.
 *   - Or it gives no time for this one, but calls only this one online, more than MP_BD_STILL_ONLINE after it last saw the other one.
 *
 * @param list<array{ref:string,seen:int,online:int}> $records
 */
function mp_bd_isolation_latest(array $records): ?string
{
    $later = static function (array $a, array $b): bool {
        if ($b['seen'] === 0) return false;
        if ($a['seen'] > 0) return $a['seen'] > $b['seen'] && ($a['online'] > 0 || $b['online'] === 0);
        return $b['online'] === 0 && $a['online'] > $b['seen'] + MP_BD_STILL_ONLINE;
    };
    foreach ($records as $one) if (array_filter($records, static fn(array $other): bool => $other['ref'] !== $one['ref'] && !$later($one, $other)) === []) return $one['ref'];
    return null;
}

/** mp_bd_isolation_record() for a computer by its number, or null when there is no such computer. Whether cutting off is switched on makes no difference. */
function mp_bd_isolation_now(PDO $pdo, int $agentId): ?array
{
    $agent = mp_bd_isolation_computer($pdo, (string)$agentId);
    $raw = cfg('security_gateway', []);
    return $agent === null ? null : mp_bd_isolation_record($pdo, (string)bd_deploy_tenant_slug($pdo, tenant_require()), is_array($raw) ? $raw : [], $agent);
}

/** The record it has right now, or null when Milepost can't tell. */
function mp_bd_isolation_ref(PDO $pdo, int $agentId): ?string
{
    return mp_bd_isolation_now($pdo, $agentId)['ref'] ?? null;
}

/**
 * Has Bitdefender heard from one of these records after $since, when our Agent or Bitdefender said that the program was gone from
 * the computer with the record $target? For that one, being called online counts only after MP_BD_STILL_ONLINE.
 *
 * @param list<array{ref:string,seen:int,online:int}> $records
 */
function mp_bd_isolation_back(array $records, string $target, int $since): bool
{
    foreach ($records as $record) if ($record['seen'] > $since || $record['online'] > $since + ($record['ref'] === $target ? MP_BD_STILL_ONLINE : 0)) return true;
    return false;
}

/**
 * The one decision whether what is known about a record at Bitdefender counts for a computer. Everything that tells from a saved
 * request whether a computer is cut off asks here:
 *   1. Staff called it an old record of this computer: never, whatever else is known or switched on.
 *   2. The client's list of computers can't be used right now: it counts. A real cut-off must not be forgotten over that.
 *   3. By that list: only the record that the computer has now, or, while it can't be told which one that is, any that is linked to it.
 */
function mp_bd_isolation_counts(PDO $pdo, int $agentId, string $target): bool
{
    if (mp_bd_isolation_old($pdo, $agentId, $target)) return false;
    $now = mp_bd_isolation_now($pdo, $agentId);
    return ($now['linked'] ?? null) === null || ($now['ref'] !== null ? $target === $now['ref'] : in_array($target, $now['linked'], true));
}

/** The first rule of mp_bd_isolation_counts(). While the answers can't be read, any record may be an old one. */
function mp_bd_isolation_old(PDO $pdo, int $agentId, string $target): bool
{
    try { return bd_match_called_old(bd_match_decision_rows($pdo), $agentId, $target); }
    catch (BdMatchAnswersUnavailable) { return true; }
}

/** The last request that counts for this computer, or null. */
function mp_bd_isolation_last(PDO $pdo, int $agentId): ?array
{
    try {
        $st = tenant_prepare($pdo, "SELECT target_ref FROM bitdefender_actions WHERE tenant_id = :tenant AND agent_id = :agent AND kind IN ('isolate','reconnect')
            GROUP BY target_ref ORDER BY MAX(id) DESC");
        $st->execute(['tenant' => tenant_require(), 'agent' => $agentId]);
        $targets = $st->fetchAll(PDO::FETCH_COLUMN);
    } catch (PDOException $e) {
        if (mp_bd_action_storage_missing($e)) return null;
        throw $e;
    }
    foreach ($targets as $target) if (mp_bd_isolation_counts($pdo, $agentId, (string)$target)) return mp_bd_action_latest($pdo, $agentId, MP_BD_ISOLATION_KINDS, (string)$target);
    return null;
}

/** Bitdefender has taken the last request and is not done with it. */
function mp_bd_isolation_waiting(?array $row): bool
{
    return $row !== null && mp_bd_action_open($row) && $row['state'] === 'running';
}

/** Why a submitted request is not sent, or null. $live is Bitdefender's answer of just now. */
function mp_bd_isolation_refusal(string $kind, array $live, array $agent, array $post): ?string
{
    $computer = $live['computer'];
    if ($post['record'] !== $computer['endpoint_ref']) return MP_BD_ISOLATION_MOVED;
    if (strcasecmp($computer['name'], $post['computer_name']) !== 0) return MP_BD_ACTION_REASONS['computer_changed'];
    // "Already connected" does not count while Bitdefender still works on cutting it off; the Gateway decides that.
    if (($live['can'][$kind] ?? '') !== '') return mp_bd_action_reason_text($live['can'][$kind]);
    if ($kind === 'isolate' && mp_bd_isolation_server($live, $agent) && strcasecmp(trim($post['typed_name'] ?? ''), $computer['name']) !== 0) {
        return "This is a server. Type its name, {$computer['name']}, to cut it off.";
    }
    return null;
}

/** A server by Bitdefender's word or by our own: either is enough to ask for its name. */
function mp_bd_isolation_server(array $live, array $agent): bool
{
    return $live['computer']['server'] || mp_os_name_is_server((string)$agent['os_name']);
}

/** The exact form, from this session. */
function mp_bd_isolation_form(array $post, array $session): ?string
{
    if (!mp_security_gateway_keys_exact($post, ['csrf', 'form', 'action', 'record', 'computer_name'], ['typed_name'])
        || !is_string($post['csrf']) || !is_string($session['csrf'] ?? null) || !hash_equals($session['csrf'], $post['csrf'])
        || !in_array($post['action'], MP_BD_ISOLATION_KINDS, true) || !mp_bd_action_form_valid($post['form'])
        || !is_string($post['record']) || !is_string($post['computer_name']) || !is_string($post['typed_name'] ?? '')) return null;
    return $post['action'];
}

function mp_bd_isolation_time(string $at): string
{
    return mp_bd_workspace_time(gmdate('Y-m-d\TH:i:s\Z', (int)strtotime($at . ' UTC')));
}

/** Since when, by Bitdefender's confirmation. When only Milepost's own time is there, it says that. No full stop. */
function mp_bd_isolation_since(string $at, bool $theirs): string
{
    return 'Cut off from the network' . ($theirs ? ' since ' . mp_bd_isolation_time($at) : ' (Milepost saw it at ' . mp_bd_isolation_time($at) . '; when Bitdefender confirmed it is not known)');
}

/** The line about the last request, for a computer's page and a threat. It is Milepost's own record, so it says when. */
function mp_bd_isolation_line(?array $row): string
{
    if ($row === null) return '';
    return match (true) {
        mp_bd_action_open($row) => mp_bd_action_text($row),
        $row['kind'] === 'isolate' && $row['state'] === 'done' => $row['ended_at'] === null ? mp_bd_isolation_since(...mp_bd_action_confirmed($row)) . ", by {$row['requested_name']}." : '',
        $row['state'] === 'done' => '',
        default => mp_bd_action_text($row) . ' Asked for at ' . mp_bd_isolation_time($row['created_at']) . '.',
    };
}

/** Milepost's own record of one computer: the last request, and whether it is cut off (mp_bd_cut_off_computers()). */
function mp_bd_isolation_known(PDO $pdo, int $agentId): array
{
    return ['row' => mp_bd_isolation_last($pdo, $agentId), 'cut' => mp_bd_cut_off_computers($pdo)[$agentId] ?? null];
}

/** A card with the way in. It asks nobody: the state itself is on the page behind the button. $known: mp_bd_isolation_known() */
function mp_bd_isolation_card(array $agent, array $known, bool $admin, string $heading = 'Network'): void
{
    ['row' => $row, 'cut' => $cut] = $known;
    $line = mp_bd_isolation_line($row);
    // The last request may be a reconnect that did not work: it is still cut off.
    if ($cut !== null && $cut['sure'] && ($row['kind'] ?? '') === 'reconnect') {
        $line = mp_bd_isolation_since($cut['since'], $cut['clock'] === 'confirmed') . '. ' . $line;
    }
    ?>
  <section class="card" id="bitdefender-network">
    <h3><?= e($heading) ?></h3>
    <?php if ($line !== ''): ?><p><?= e($line) ?></p><?php endif; ?>
    <?php if ($cut === null): ?><p<?= $heading === 'Network' ? ' class="muted small"' : '' ?>>In an attack, <?= $admin ? 'Bitdefender can cut' : 'an administrator can have Bitdefender cut' ?> this computer off from the network, so that nothing spreads.<?= $admin ? ' The next page first shows whether it is cut off now.' : '' ?></p><?php endif; ?>
    <p><a class="btn-ghost" href="<?= e(mp_bd_isolation_url((int)$agent['id'])) ?>"><?= !$admin ? 'Check whether it is cut off' : ($cut !== null ? 'Reconnect…' : 'Cut off from the network…') ?></a></p>
  </section>
<?php
}

/**
 * What the page shows. It comes at once without Bitdefender's answer, and the page's script asks for this section with it.
 *
 * @param array{agent:array,record:array{ref:?string,why:string},row:?array,live:?array,refusal:?string,admin:bool,csrf:string,now:int} $m row is the last
 *   request, live what Bitdefender says now, empty while it still works on that request, refusal why it could not be asked
 */
function mp_bd_isolation_render(array $m): void
{
    ['agent' => $agent, 'row' => $row, 'live' => $live] = $m;
    $url = mp_bd_isolation_url((int)$agent['id']);
    $open = $row !== null && mp_bd_action_open($row);
    $asking = $live === null && $m['refusal'] === null && $m['record']['ref'] !== null;
    $isolated = $live['computer']['isolated'] ?? null;
    ?>
  <section id="bd-isolation" class="bd-package"<?php if ($asking || $open): ?> data-bd-action-src="<?= e($url . '&fragment=1') ?>"<?php endif; ?><?php if ($open): ?> data-bd-again="<?= $row['state'] === 'running' ? 5 : 30 ?>"<?php endif; ?>>
    <?php if ($m['record']['ref'] === null): ?><p class="bd-notice"><?= e($m['record']['why']) ?></p>
    <?php elseif ($m['refusal'] !== null): ?><p class="bd-notice" role="alert"><?= e($m['refusal']) ?></p>
    <?php // A cut-off that is over says nothing any more. Everything else is all there is to tell while the computer can't be read.
    $said = match (true) {
        $row === null => '',
        $row['kind'] === 'isolate' && $row['state'] === 'done' => ($line = mp_bd_isolation_line($row)) === '' ? '' : "Milepost's own record: $line",
        default => 'The last request. ' . ($row['state'] === 'done' ? mp_bd_action_text($row) : mp_bd_isolation_line($row)),
    };
    if ($said !== ''): ?><p role="status"><?= e($said) ?></p><?php endif; ?>
    <p><a class="btn-ghost" id="bd-try-again" href="<?= e($url) ?>">Try again</a></p>
    <?php elseif ($asking): ?>
    <p data-bd-status>Asking Bitdefender whether this computer is cut off…</p>
    <noscript><style>#bd-isolation [data-bd-status]{display:none}</style><p>Press the button to ask Bitdefender whether this computer is cut off.</p><p><a class="btn-primary" href="<?= e($url . '&live=1') ?>">Show its state</a></p></noscript>
    <?php elseif ($live === []): ?>
    <h2><span class="tag tag-running"><?= $row['kind'] === 'isolate' ? 'Being cut off' : 'Being reconnected' ?></span></h2>
    <p class="bd-notice" role="status"><?= e(mp_bd_action_text($row)) ?><?php if ($row['reason'] !== 'no_lookup' && (json_decode((string)$row['result_json'], true)['progress'] ?? '') === 'queued'): ?><span data-bd-progress> The computer has not picked it up yet. It may be turned off or offline.</span><?php endif; ?></p>
    <?php if ($m['admin'] && $row['kind'] === 'isolate') mp_bd_isolation_reconnect($m, (string)json_decode($row['request_json'], true)['computer_name'], 'Changed your mind? '); ?>
    <?php else: $computer = $live['computer']; ?>
    <h2><?= $isolated === null ? '<span class="tag">Can\'t tell</span>' : ($isolated ? '<span class="tag tag-st-open">Cut off from the network</span>' : '<span class="tag tag-st-resolved">Not cut off</span>') ?></h2>
    <p class="bd-help">Bitdefender's answer at <?= gmdate('H:i', $m['now']) ?> UTC.<?= $isolated === null ? ' It does not say whether this computer is cut off. Look in GravityZone.' : '' ?></p>
    <?php if ($row !== null && ($open || in_array($row['state'], ['refused', 'failed', 'unknown'], true))): ?>
    <p class="bd-notice" role="status"><?= e(($open ? '' : 'The last request. ') . mp_bd_isolation_line($row)) ?></p>
    <?php elseif ($isolated && ($line = mp_bd_isolation_line($row)) !== ''): ?><p><?= e($line) ?></p><?php endif; ?>
    <dl class="bd-facts">
      <div><dt>Name at Bitdefender</dt><dd><?= e($computer['name']) ?></dd></div>
      <div><dt>System</dt><dd><?= e($computer['operating_system'] ?: 'Not known') ?></dd></div>
      <div><dt>Last seen by Bitdefender</dt><dd><?= e($computer['last_seen_at'] === null ? 'Not known' : mp_bd_workspace_time($computer['last_seen_at'])) ?></dd></div>
    </dl>
    <?php if ($m['admin']) mp_bd_isolation_forms($m); else echo '<p class="bd-help">Only an administrator can cut a computer off or reconnect it.</p>'; ?>
    <?php endif; ?>
  </section>
<?php
}

/** The beginning of a form: the request, and the record and name of the computer the person sees. */
function mp_bd_isolation_form_start(array $m, string $kind, string $name): void
{
    ?>
      <form method="post" action="<?= e(mp_bd_isolation_url((int)$m['agent']['id'])) ?>" data-bd-action-form>
        <input type="hidden" name="csrf" value="<?= e($m['csrf']) ?>">
        <input type="hidden" name="form" value="<?= e(mp_bd_action_form()) ?>">
        <input type="hidden" name="action" value="<?= e($kind) ?>">
        <input type="hidden" name="record" value="<?= e($m['record']['ref']) ?>">
        <input type="hidden" name="computer_name" value="<?= e($name) ?>">
<?php
}

function mp_bd_isolation_reconnect(array $m, string $name, string $before = ''): void
{
    ?>
    <div id="bd-reconnect">
      <h3><?= e($before . 'Reconnect ' . mp_bd_isolation_both($m['agent'], $name)) ?></h3>
      <p>After you reconnect it, the computer can use the network again. Milepost's Agent, Westy and the remote tools come back by themselves.</p>
<?php mp_bd_isolation_form_start($m, 'reconnect', $name); ?>
        <button class="btn-primary" type="submit" id="bd-do-reconnect">Reconnect</button>
      </form>
    </div>
<?php
}

/** The step that applies now: cut off, or reconnect. Both when Bitdefender allows both. */
function mp_bd_isolation_forms(array $m): void
{
    $live = $m['live'];
    $name = $live['computer']['name'];
    if ($live['can']['reconnect'] === '') mp_bd_isolation_reconnect($m, $name);
    if ($live['can']['isolate'] === ''): ?>
    <div id="bd-cut-off">
      <h3>Cut off <?= e(mp_bd_isolation_both($m['agent'], $name)) ?></h3>
      <p><strong>Ask Westy first, unless it is urgent.</strong> Westy can't look at a computer that is cut off.</p>
      <ul>
        <li>The computer can then only talk to Bitdefender. Whoever works on it loses the internet, shared folders and printers.</li>
        <li>Milepost's Agent goes offline too. Westy and the remote tools stop working on it.</li>
        <li>You can reconnect it on this page. That works because Bitdefender still reaches it.</li>
      </ul>
<?php mp_bd_isolation_form_start($m, 'isolate', $name); ?>
        <?php if (mp_bd_isolation_server($live, $m['agent'])): ?>
        <p class="bd-notice"><strong>This is a server.</strong> Everyone who uses it loses access to it.</p>
        <label for="bd-typed-name">Type its name at Bitdefender, <?= e($name) ?>, to confirm</label>
        <input class="bd-typed" id="bd-typed-name" name="typed_name" required autocomplete="off" spellcheck="false">
        <?php endif; ?>
        <button class="btn-danger" type="submit" id="bd-do-isolate">Cut off from the network</button>
      </form>
    </div>
    <?php endif;
    // Neither is possible: say why, once.
    if ($live['can']['isolate'] !== '' && $live['can']['reconnect'] !== '') {
        $why = $live['computer']['isolated'] === true ? 'reconnect' : 'isolate';
        echo '<p class="bd-notice">', e(mp_bd_action_reason_text($live['can'][$why])), '</p>';
    }
}
