<?php
declare(strict_types=1);
/**
 * Westy's diagnosis on the page of one threat. Everything it draws comes from Milepost's own tables: it never asks
 * Bitdefender, and nothing Bitdefender wrote about the threat is in it. What Westy wrote was made from an attacker's
 * text, so it is only ever escaped text: never markup, never a link.
 */
require_once __DIR__ . '/bitdefender_deploy_store.php';
require_once __DIR__ . '/westy_perm.php';
require_once __DIR__ . '/westy_threat_report.php';
require_once __DIR__ . '/westy_threat.php';

const WESTY_THREAT_CHECKS_MAX = 8;
/** How long after the end the card still looks for news of the email. A dead job must not keep a page asking. */
const WESTY_THREAT_MAIL_WATCH = 900;

/** The page of the threat. Written out here so that westy_threat.php need not load all that draws the Protection pages. */
function westy_threat_url(int $clientId, string $ref): string
{
    return 'bitdefender_threat.php?' . http_build_query(['client_id' => $clientId, 'incident' => $ref]);
}

/** Several threats can be open in several tabs, so a notice names its threat. */
function westy_threat_notice_save(int $clientId, string $ref, bool $ok, string $message): void
{
    $_SESSION['westy_threat_notice'] = ['tenant_id' => tenant_require(), 'client_id' => $clientId, 'incident' => $ref, 'ok' => $ok, 'message' => $message];
}

/** What the last click led to, told once. @return ?array{ok:bool,message:string} */
function westy_threat_notice_take(int $clientId, string $ref): ?array
{
    $notice = $_SESSION['westy_threat_notice'] ?? null;
    if (!is_array($notice) || [$notice['tenant_id'] ?? 0, $notice['client_id'] ?? 0, $notice['incident'] ?? ''] !== [tenant_require(), $clientId, $ref]) return null;
    unset($_SESSION['westy_threat_notice']);
    return ['ok' => ($notice['ok'] ?? false) === true, 'message' => (string)($notice['message'] ?? '')];
}

/** The live answer about a threat counts more than the saved one, for the card too, until it is ten minutes old. $closed as in westy_threat_model(). */
function westy_threat_live_save(int $clientId, string $ref, string $closed, int $now): void
{
    $key = tenant_require() . ':' . $clientId . ':' . $ref;
    $all = array_filter(is_array($_SESSION['westy_threat_live'] ?? null) ? $_SESSION['westy_threat_live'] : [], static fn(mixed $one): bool => is_array($one) && ($one[1] ?? 0) > $now - 600);
    unset($all[$key]);
    $_SESSION['westy_threat_live'] = array_slice($all, -19, null, true) + [$key => [$closed, $now]];
}

/** Null when nobody asked lately. */
function westy_threat_live(int $clientId, string $ref, int $now): ?string
{
    $one = $_SESSION['westy_threat_live'][tenant_require() . ':' . $clientId . ':' . $ref] ?? null;
    return is_array($one) && ($one[1] ?? 0) > $now - 600 ? (string)$one[0] : null;
}

/** What westy_threat_start() answered, in words. */
function westy_threat_start_words(string $code): string
{
    return match ($code) {
        '' => 'Westy is on it.',
        'already_open' => 'Westy is already looking at this threat.',
        'computer' => "Westy can't look at that computer for this threat. Check the computer below and try again.",
        'offline' => 'That computer is offline now. Westy needs it online. Try again when it is back.',
        'westy_off' => "Westy isn't available now. Check Westy settings, then try again.",
        'rate' => 'Westy was asked a lot in a short time. Try again in a few minutes.',
        default => 'Westy could not start. Try again in a minute.',
    };
}

/**
 * What the card shows, or null when this client has no such card: the switch is off, the table is missing or the client is
 * not connected to Bitdefender.
 *
 * @param ?array $incident what Milepost knows about the threat, and $agent the computer that belongs to it
 * @param string $closed threat_gone, threat_refused or not_connected when Milepost knows that Westy could not read the threat now, else ''
 */
function westy_threat_model(PDO $pdo, array $user, array $client, string $ref, ?array $incident, ?array $agent, int $now, string $closed = ''): ?array
{
    $raw = cfg('security_gateway', []);
    if (!westy_threat_enabled((string)bd_deploy_tenant_slug($pdo, tenant_require()), is_array($raw) ? $raw : [])
        || !mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null) || !westy_threat_installed($pdo)) return null;
    $clientId = (int)$client['id'];
    $rows = westy_threat_rows($pdo, $clientId, $ref);
    // Only the button to ask needs to know whether Westy is allowed, and that can take a question to 8 West ID. An open one has no such button.
    $open = in_array($rows[0]['state'] ?? '', ['waiting', 'working'], true);
    if ($open) $rows[0]['asks'] = westy_threat_asks($pdo, $clientId, (int)$rows[0]['user_id'],
        (int)$rows[0]['session_id'] > 0 ? westy_diag_session_get($pdo, tenant_require(), (int)$rows[0]['session_id']) : null);
    return westy_threat_card($clientId, $ref, $user, $rows, westy_threat_computers($pdo, $clientId), $incident, $agent,
        $open ? '' : westy_threat_asks($pdo, $clientId, (int)$user['id']), csrf_token(), $now, $open || westy_threat_allowed($pdo, $clientId, (int)$user['id']), $closed);
}

/** PURE. The same from what the tables said. */
function westy_threat_card(int $clientId, string $ref, array $user, array $rows, array $computers, ?array $incident, ?array $agent, string $asks, string $csrf, int $now, bool $allowed = true, string $closed = ''): array
{
    $computers = array_column($computers, null, 'id');
    $known = $agent === null ? null : ['id' => (int)$agent['id'], 'name' => (string)(($agent['display_name'] ?? '') ?: ($agent['hostname'] ?? ''))];
    foreach ($rows as &$row) {
        $row['open'] = in_array($row['state'], ['waiting', 'working'], true);
        $row['said'] = $row['state'] === 'done' ? westy_threat_report_parse($row['report'] ?? null) : null;
        // Only these two can open the checks of a session and answer them.
        $row['mine'] = ($user['role'] ?? '') === 'admin' || ((int)($row['user_id'] ?? 0) !== 0 && (int)$row['user_id'] === (int)$user['id']);
        $row['online'] = ($computers[(int)$row['agent_id']]['online'] ?? true) === true;
        $row['reviewed'] = ($computers[(int)$row['agent_id']]['reviewed'] ?? true) === true;
        $row['ended'] = in_array($row['session_status'] ?? '', ['done', 'error', 'aborted'], true);
    }
    unset($row);
    return ['clientId' => $clientId, 'ref' => $ref, 'row' => $rows[0] ?? null, 'older' => array_slice($rows, 1, 5), 'asks' => $asks, 'allowed' => $allowed, 'closed' => $closed, 'csrf' => $csrf, 'now' => $now, 'notice' => null,
        'reviewed' => $known === null || ($computers[$known['id']]['reviewed'] ?? true) === true, 'agent' => $known, 'agent_state' => match (true) {
            $known === null => '',
            !isset($computers[$known['id']]) => 'unsupported',
            default => $computers[$known['id']]['online'] ? 'online' : 'offline',
        },
        'choices' => $known !== null ? [] : array_values(array_filter($computers, static fn(array $one): bool => $one['online'])), 'any' => $computers !== [],
        'why' => match (true) {
            $incident === null => "Milepost doesn't know yet which computer this threat is about. Choose the one Westy should look at.",
            ($incident['kind'] ?? 'endpoint') !== 'endpoint' => 'This threat is about more than one computer. Choose the one Westy should look at.',
            $incident['computer'] === null => "Bitdefender didn't name the computer. Choose the one Westy should look at.",
            default => "Milepost can't match the computer Bitdefender named. Choose the one Westy should look at.",
        }];
}

/** A stored time: with its day only when that is not today. */
function westy_threat_at(?string $at, int $now): string
{
    $time = $at === null ? false : strtotime($at . ' UTC');
    return $time === false ? '' : gmdate(gmdate('Y-m-d', $time) === gmdate('Y-m-d', $now) ? 'H:i' : 'M j, Y H:i', $time) . ' UTC';
}

/** What a model wrote, as text for a person: without the characters that hide or turn text around. */
function westy_threat_text(string $text): string
{
    return e((string)preg_replace('/[\x{061C}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2069}\x{FEFF}]/u', '', mb_scrub($text, 'UTF-8')));
}

/** What an open investigation is doing now, in one line. */
function westy_threat_doing(array $row): string
{
    $name = (string)($row['agent_name'] ?? '') ?: 'The computer';
    $started = $row['state'] === 'working';
    $check = min((int)($row['probe_count'] ?? 0), WESTY_THREAT_CHECKS_MAX);
    return match (true) {
        ($row['session_status'] ?? '') === 'aborted' => 'Westy was stopped. Milepost is saving that.',
        $row['ended'] => 'Westy has finished. Milepost is saving the result.',
        $started && !empty($row['pending']) => $row['mine'] ? 'Westy needs your OK for its next check.'
            : 'Westy is waiting for ' . ((string)($row['user_name'] ?? '') ?: 'an administrator') . ' to allow its next check.',
        !$row['online'] => $name . ' is offline. Westy ' . ($started ? 'goes on' : 'starts') . ' when it is back online.',
        ($row['waiting_for'] ?? '') === 'busy' => 'Westy is waiting for other work to finish first.',
        !$started => 'Westy is starting. This can take a minute.',
        $check === 0 => 'Westy is choosing its first check.',
        default => "Westy is looking at $name: check $check of at most " . WESTY_THREAT_CHECKS_MAX . '.',
    };
}

/** Whether the person who asked is needed before it is done. */
function westy_threat_stay(array $row): string
{
    if ($row['ended']) return 'You can close this page.';
    if (!empty($row['pending'])) return '';
    if ($row['reviewed'] && ($row['asks'] ?? '') === '') return 'You can close this page.';
    return (!$row['reviewed'] ? 'This computer has an older Milepost Agent' : ($row['asks'] === 'person' ? 'The Westy permission is Ask first' : 'The Westy settings of this client are Ask first')) . ', so Westy waits for an OK before each check.'
        . ($row['mine'] ? ' Keep this page open or come back to it to give your OK.' : '');
}

/** Where the email about an ended investigation is. '' when there is none to speak of. */
function westy_threat_mail_words(array $row, int $now): string
{
    return match ($row['mail_state'] ?? '') {
        'pending' => (int)($row['mail_tries'] ?? 0) > 0 ? 'It could not be sent yet. Milepost will try again.' : 'Milepost is about to send it.',
        'sending' => 'Milepost is sending it.',
        'sent' => 'Sent at ' . westy_threat_at($row['mail_at'] ?? null, $now) . '.',
        'no_address' => 'Not sent: no alert address is set.',
        'failed' => 'It could not be sent.',
        'unknown' => "Milepost can't tell if it was sent.",
        default => '',
    };
}

/** Whether something can still change without anyone clicking. */
function westy_threat_moving(?array $row, int $now): bool
{
    if ($row === null) return false;
    return $row['open'] || (in_array($row['mail_state'] ?? '', ['pending', 'sending'], true)
        && $now - (int)strtotime(($row['finished_at'] ?? '1970-01-01 00:00:00') . ' UTC') < WESTY_THREAT_MAIL_WATCH);
}

/** Milepost found the command of the threat among its own jobs. */
function westy_threat_matched(array $row): bool
{
    return ($row['matched_job_id'] ?? null) !== null;
}

/** What it came to, as a tag. Green only when Milepost itself found the matching command: a model can be talked into the rest. */
function westy_threat_verdict_tag(array $row): string
{
    $class = match ($row['said']['verdict']) {
        'attack' => 'tag tag-sev-critical',
        'suspicious' => 'tag tag-sev-warning',
        'ours' => westy_threat_matched($row) ? 'tag tag-st-resolved' : 'tag tag-sev-warning',
        default => 'tag',
    };
    return '<strong class="' . $class . '">' . e(westy_threat_verdict_words($row['said']['verdict'], westy_threat_matched($row))) . '</strong>';
}

function westy_threat_fields(array $m, string $action): string
{
    $html = '';
    foreach (['csrf' => $m['csrf'], 'action' => $action, 'client_id' => (string)$m['clientId'], 'incident' => $m['ref']] as $name => $value) $html .= '<input type="hidden" name="' . $name . '" value="' . e($value) . '">';
    return $html;
}

/** The way to the checks. Somebody else's session does not open, so nobody else is sent there. */
function westy_threat_checks_link(array $row, string $words): string
{
    return $row['mine'] && ($row['session_id'] ?? null) !== null ? '<a href="westy_diag.php?session=' . (int)$row['session_id'] . '">' . e($words) . '</a>' : '';
}

/** Who asked, about which computer, how much was checked, and the email. */
function westy_threat_render_facts(array $row, int $now): void
{
    $by = (string)($row['user_name'] ?? '');
    $checks = westy_threat_checks_words($row);
    $mail = westy_threat_mail_words($row, $now);
    $link = westy_threat_checks_link($row, 'See the checks');
    ?>
    <dl class="bd-facts">
      <div><dt>Computer</dt><dd><a href="agent.php?id=<?= (int)$row['agent_id'] ?>"><?= e((string)($row['agent_name'] ?? '') ?: 'Open the computer') ?></a></dd></div>
      <div><dt>Asked by</dt><dd><?= e($by !== '' ? $by : 'Someone who no longer has an account') ?>, <?= e(westy_threat_at($row['created_at'], $now)) ?></dd></div>
      <?php if (($row['finished_at'] ?? null) !== null): ?><div><dt>Ended</dt><dd><?= e(westy_threat_at($row['finished_at'], $now)) ?></dd></div><?php endif; ?>
      <div><dt>Checks</dt><dd><?= $checks === '' ? ($row['open'] ? 'None done yet' : 'None done') : e($checks) ?><?= $link === '' ? '' : (westy_threat_blocked_note($row) === '' ? ' · ' : '<br>') . $link ?></dd></div>
      <?php if ($mail !== ''): ?><div><dt>Email</dt><dd><?= e($mail) ?></dd></div><?php endif; ?>
    </dl>
<?php
}

function westy_threat_render_blocked(array $row, bool $working = false): void
{
    $blocked = westy_threat_blocked_note($row, $working);
    if ($blocked !== '') echo '    <p class="alert alert-warning">', e($blocked), "</p>\n";
}

/** The question itself, or why it can't be asked now. */
function westy_threat_render_form(array $m): void
{
    $again = $m['row'] !== null;
    $name = $m['agent']['name'] ?? '';
    $no = match (true) {
        $m['closed'] !== '' => westy_threat_reason_words($m['closed']),
        !$m['allowed'] => "Westy isn't available for this client now. Check Westy settings.",
        $m['agent_state'] === 'unsupported' => "Westy can't look at $name. It needs a Windows computer with a current Milepost Agent.",
        $m['agent_state'] === 'offline' => "$name is offline now. Westy needs it online. Open this page again when it is back.",
        $m['agent'] === null && !$m['any'] => 'This client has no Windows computer that Westy can look at.',
        $m['agent'] === null && $m['choices'] === [] => "None of this client's Windows computers is online now. Westy needs the computer online.",
        default => '',
    };
    if ($no !== '') {
        echo '<p class="bd-notice">', e($no), "</p>\n";
        return;
    }
    ?>
    <?php if ($again): ?><h3>Ask again</h3><?php endif; ?>
    <form method="post" action="westy_threat.php" class="bd-company-form">
      <?= westy_threat_fields($m, 'start') ?>
      <?php if ($m['agent'] !== null): ?>
      <p>Computer: <strong><?= e($name) ?></strong></p>
      <input type="hidden" name="agent_id" value="<?= (int)$m['agent']['id'] ?>">
      <?php else: ?>
      <label for="westy-threat-computer">Computer</label>
      <select id="westy-threat-computer" name="agent_id" required aria-describedby="westy-threat-why">
        <option value="">Choose a computer</option>
        <?php foreach ($m['choices'] as $one): ?><option value="<?= (int)$one['id'] ?>"><?= e((string)$one['name'] . (($one['reviewed'] ?? true) ? '' : ' (asks for your OK before each check)')) ?></option><?php endforeach; ?>
      </select>
      <p class="bd-help" id="westy-threat-why"><?= e($m['why']) ?> Only computers that are online are listed.</p>
      <?php endif; ?>
      <?php if ($m['asks'] !== ''): ?><p class="bd-help"><?= $m['asks'] === 'person' ? 'Your Westy permission is' : 'The Westy settings of this client are' ?> Ask first, so Westy waits for your OK before each check. Keep this page open or come back to it: a "Review and answer the check" link shows here each time Westy waits.</p>
      <?php elseif (!$m['reviewed']): ?><p class="bd-help">This computer has an older Milepost Agent, so Westy waits for your OK before each check. Keep this page open or come back to it: a "Review and answer the check" link shows here each time Westy waits.</p><?php endif; ?>
      <button id="westy-threat-start" class="<?= $again ? 'btn-ghost' : 'btn-primary' ?>" type="submit"><?= $again ? 'Ask Westy again' : 'Ask Westy to investigate' ?></button>
    </form>
<?php
}

/** One that is over: what Westy found, or why it found nothing. */
function westy_threat_render_ended(array $row, int $now): void
{
    $said = $row['said'];
    if ($said === null) {
        echo '<p class="bd-notice">', e(westy_threat_reason_words((string)$row['reason'])), "</p>\n";
        westy_threat_render_facts($row, $now);
        westy_threat_render_blocked($row);
        return;
    }
    ?>
    <p><?= westy_threat_verdict_tag($row) ?></p>
    <?php $careful = $said['verdict'] === 'harmless' || ($said['verdict'] === 'ours' && !westy_threat_matched($row)); ?>
    <p class="<?= $careful ? 'alert alert-warning' : 'bd-notice' ?>"><?= e(westy_threat_verdict_note($said['verdict'], westy_threat_matched($row))) ?></p>
    <?php if ($said['verdict'] !== 'ours' && westy_threat_matched($row)): ?><p class="bd-notice">Milepost itself ran the command that Bitdefender flagged.</p><?php endif; ?>
    <?php westy_threat_render_blocked($row); ?>
    <?php foreach (['short' => 'In short', 'next' => 'Next step'] as $key => $heading): if (trim($said[$key]) === '') continue; ?>
    <h3><?= $heading ?></h3>
    <p class="bd-story"><?= westy_threat_text($said[$key]) ?></p>
    <?php endforeach; ?>
    <?php if (trim($said['text']) !== ''): ?>
    <details class="bd-install-details" id="westy-threat-report-<?= (int)$row['id'] ?>"<?= trim($said['short']) === '' ? ' open' : '' ?>><summary>Everything Westy wrote</summary><div class="bd-story westy-report"><?= westy_threat_text($said['text']) ?></div></details>
    <?php elseif (trim($said['short'] . $said['next']) === ''): ?><p>Westy ended without a report.</p><?php endif; ?>
    <?php westy_threat_render_facts($row, $now); ?>
    <p class="bd-help">Westy can be wrong. The threat stays open in GravityZone until someone closes it there.</p>
<?php
}

function westy_threat_render_inner(array $m): void
{
    $row = $m['row'];
    if ($row !== null && $row['open']) {
        ?>
    <p data-westy-now<?= empty($row['pending']) ? '' : ' class="alert alert-warning"' ?>><strong><?= e(westy_threat_doing($row)) ?></strong> <?= empty($row['pending']) ? '' : westy_threat_checks_link($row, 'Review and answer the check') ?></p>
    <?php if (($row['session_status'] ?? '') !== 'aborted'): ?><p class="bd-help"><?= e(westy_threat_stay($row)) ?> Westy emails the alert address when it is done. If it can't finish within 2 hours, it stops and says so.</p><?php endif; ?>
    <?php westy_threat_render_facts($row, $m['now']); westy_threat_render_blocked($row, !$row['ended']); ?>
    <?php if ($row['mine'] && !$row['ended']): ?><form method="post" action="westy_threat.php"><?= westy_threat_fields($m, 'stop') ?><input type="hidden" name="id" value="<?= (int)$row['id'] ?>"><button id="westy-threat-stop" class="btn-ghost" type="submit">Stop</button></form><?php endif; ?>
    <noscript><p><a href="<?= e(westy_threat_url($m['clientId'], $m['ref'])) ?>">Show how far it is</a></p></noscript>
<?php
    } else {
        if ($row === null) {
            echo '<p>Westy looks at the computer and tells you if this threat looks like a real attack and what to do next. It only looks: it changes nothing. It runs up to ', WESTY_THREAT_CHECKS_MAX,
                ' checks, which takes a few minutes, then emails the alert address.', $m['asks'] !== '' || !$m['reviewed'] || in_array(false, array_column($m['choices'], 'reviewed'), true) ? '' : ' You can close this page.', "</p>\n";
        } else {
            $mail = westy_threat_mail_words($row, $m['now']);
            // Heard, not seen: the tag or the reason below it says the same.
            echo '<p class="sr-only" data-westy-now>', e(($row['said'] === null ? 'Westy has ended without a diagnosis.' : 'Westy is done: ' . westy_threat_verdict_words($row['said']['verdict'], westy_threat_matched($row)) . '. '
                . westy_threat_verdict_note($row['said']['verdict'], westy_threat_matched($row))) . ($mail === '' ? '' : ' Email: ' . $mail)), "</p>\n";
            westy_threat_render_ended($row, $m['now']);
        }
        westy_threat_render_form($m);
    }
    if ($m['older'] !== []) {
        // The newest one can say something else, so an attack is not hidden down here.
        $attacks = count(array_filter($m['older'], static fn(array $old): bool => ($old['said']['verdict'] ?? '') === 'attack'));
        echo '<details class="bd-install-details" id="westy-threat-older"><summary>Earlier diagnoses (', count($m['older']), ')', $attacks > 0 ? " · $attacks said: " . e(westy_threat_verdict_words('attack', false)) : '', '</summary><ul class="bd-found">';
        // An email leads to this page, also when somebody has asked again since. So each one can be read in full.
        foreach ($m['older'] as $old) {
            echo '<li><details id="westy-threat-older-', (int)$old['id'], '"><summary>',
                e(implode(' · ', array_filter([westy_threat_at($old['created_at'], $m['now']), (string)($old['agent_name'] ?? ''), $old['said'] === null ? 'No diagnosis' : westy_threat_verdict_words($old['said']['verdict'], westy_threat_matched($old))]))), "</summary>\n";
            westy_threat_render_ended($old, $m['now']);
            echo "</details></li>\n";
        }
        echo "</ul></details>\n";
    }
}

/** The card. Its script compares the mark, and asks again while something can still change, and once when someone comes back to the page. */
function westy_threat_render(array $m): void
{
    ob_start();
    westy_threat_render_inner($m);
    $inner = (string)ob_get_clean();
    $poll = ' data-westy-src="' . e(westy_threat_url($m['clientId'], $m['ref']) . '&fragment=diagnosis') . '"' . (array_filter([$m['row'], ...$m['older']], static fn(?array $row): bool => westy_threat_moving($row, $m['now'])) === [] ? '' : ' data-westy-poll');
    echo '<section id="westy-threat" class="bd-package" aria-labelledby="westy-threat-title" data-westy-mark="', substr(hash('sha256', $inner . $poll), 0, 16), '"', $poll, '>',
        '<h2 id="westy-threat-title">Westy&#039;s diagnosis</h2>', "\n";
    if ($m['notice'] !== null) {
        echo '<p class="alert', $m['notice']['ok'] ? ' alert-ok" role="status">' : '" role="alert">', e($m['notice']['message']), "</p>\n";
    }
    echo $inner, "</section>\n";
}
