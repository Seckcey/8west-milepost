<?php
declare(strict_types=1);
/**
 * Alerts that Bitdefender no longer makes incidents from. Milepost makes one kind of rule only: one exact alert, when our
 * own Agent started the program, for chosen clients. The Gateway builds it. The list is Bitdefender's own, read live.
 */
require_once __DIR__ . '/bitdefender_workspace_store.php';
require_once __DIR__ . '/bitdefender_threats.php';
require_once __DIR__ . '/bitdefender_actions.php';

const MP_BD_EXCLUSION_KINDS = ['exclusion_add', 'exclusion_remove'];
/** The Gateway takes this many clients for one rule. */
const MP_BD_EXCLUSION_CLIENTS = 100;

/** Whether our own Agent started the program of this entry. Bitdefender gives the parent's whole path or, as a rule, only its file name in small letters. */
function mp_bd_exclusion_ours(array $node): bool
{
    // What started a file or an address is not what a rule looks at. With its own name as its parent it is what the Agent did itself.
    return $node['kind'] === 'process' && (strcasecmp($node['parent'], MP_BD_AGENT_PATH) === 0
        || (strcasecmp($node['parent'], MP_BD_AGENT_FILE) === 0 && strcasecmp($node['name'], MP_BD_AGENT_FILE) !== 0));
}

/** Where the programs with our Agent's file name run from, as far as this threat lists them. @return array{here:bool,elsewhere:bool} here: one is our Agent */
function mp_bd_exclusion_agents(array $details): array
{
    $out = ['here' => false, 'elsewhere' => false];
    foreach ($details['nodes'] as $node) {
        if ($node['kind'] !== 'process' || $node['path'] === '') continue;
        if (strcasecmp($node['path'], MP_BD_AGENT_PATH) === 0) $out['here'] = true;
        elseif (strcasecmp($node['name'], MP_BD_AGENT_FILE) === 0 || preg_match('~[\\\\/]' . preg_quote(MP_BD_AGENT_FILE, '~') . '$~iD', $node['path']) === 1) $out['elsewhere'] = true;
    }
    return $out;
}

/**
 * The alerts of one threat that a rule can be made for: found on a program that our Agent started. [hash => name]
 * The rule itself names our Agent's whole path, so a program that only has its name is never excluded by it. When this threat
 * lists one of that name in another folder, a parent without a folder proves nothing and counts for nothing.
 * $fit false: those that our Agent set off too, but whose name can't be used for a rule.
 */
function mp_bd_exclusion_alerts(array $details, bool $fit = true): array
{
    $nodes = array_column($details['nodes'], null, 'id');
    $elsewhere = mp_bd_exclusion_agents($details)['elsewhere'];
    $alerts = [];
    foreach ($details['detections'] as $found) {
        if (mp_bd_exclusion_alert_valid($found['name']) !== $fit) continue;
        foreach ($found['nodes'] as $id) {
            if (!isset($nodes[$id]) || !mp_bd_exclusion_ours($nodes[$id])) continue;
            if (!$elsewhere || strcasecmp($nodes[$id]['parent'], MP_BD_AGENT_PATH) === 0) $alerts[hash('sha256', $found['name'])] = $found['name'];
        }
    }
    return $alerts;
}

/** Whether an alert is offered only because of our Agent's file name: its folder is nowhere in this threat, as when Bitdefender's list is too long. */
function mp_bd_exclusion_unsure(array $details): bool
{
    if (mp_bd_exclusion_alerts($details) === [] || mp_bd_exclusion_agents($details)['here']) return false;
    foreach ($details['nodes'] as $node) if ($node['kind'] === 'process' && strcasecmp($node['parent'], MP_BD_AGENT_PATH) === 0) return false;
    return true;
}

/** What to know before an alert is excluded that mp_bd_exclusion_unsure() is about. */
const MP_BD_EXCLUSION_UNSURE = "Bitdefender names the program that started this only as EightWestAgent.exe, without its folder. If it was not Milepost's own Agent, an exclusion changes nothing, and you should treat this threat as a real one.";

/** Why nothing of a threat can be excluded here. */
function mp_bd_exclusion_none(array $details): string
{
    if (mp_bd_exclusion_alerts($details, false) !== []) {
        return "Milepost's own Agent set off an alert here, but Milepost can't exclude it: Bitdefender gives its name cut short, or with characters that a rule can't have. Use GravityZone for it.";
    }
    $nodes = array_column($details['nodes'], null, 'id');
    $missing = array_intersect(['nodes', 'detections'], $details['cut'] ?? []) !== [];
    foreach ($details['detections'] as $found) {
        $listed = array_intersect_key($nodes, array_flip($found['nodes']));
        // One of our Agent's name that counted for nothing: see mp_bd_exclusion_alerts().
        if (array_filter($listed, 'mp_bd_exclusion_ours') !== []) {
            return "A program named EightWestAgent.exe, like Milepost's own Agent, runs here from another folder. Treat this threat as a real one. Milepost excludes nothing here.";
        }
        if ($listed === [] || count($listed) < count($found['nodes'])) $missing = true;
    }
    return $missing
        ? "Milepost can't tell whether its own Agent started a program that set off an alert here: Bitdefender's list for this threat has parts missing. Look in GravityZone."
        : "Milepost's own Agent did not start a program that set off an alert here, as far as Bitdefender says. Milepost can exclude only alerts from programs that its Agent started. For anything else, use GravityZone.";
}

/**
 * The clients a rule can be made for: this one, and the others whose connection to Bitdefender is known. The Gateway proves
 * each of them again and refuses the whole rule when one fails.
 *
 * @return array<int,array{id:int,name:string,suite_customer_id:string}>
 */
function mp_bd_exclusion_clients(PDO $pdo, string $slug, array $raw, int $clientId): array
{
    $answers = mp_bd_saved_read($pdo, mp_bd_saved_source($slug, $raw), [], ['companies']);
    $connected = $answers[0]['companies']['payload']['bindings'] ?? [];
    $out = [];
    foreach (mp_bd_workspace_clients($pdo) as $client) {
        if (mp_bd_customer_uuid_valid($client['suite_customer_id']) && ((int)$client['id'] === $clientId || isset($connected[$client['suite_customer_id']]))) {
            $out[(int)$client['id']] = ['id' => (int)$client['id'], 'name' => (string)$client['name'], 'suite_customer_id' => $client['suite_customer_id']];
        }
    }
    return $out;
}

/** The chosen clients of a submitted form, or null when it is not the form that was drawn. */
function mp_bd_exclusion_form(array $post, array $clients): ?array
{
    if (!mp_security_gateway_keys_exact($post, ['csrf', 'form', 'alert'], ['clients']) || !mp_bd_action_form_valid($post['form']) || !is_string($post['alert'])) return null;
    $chosen = $post['clients'] ?? [];
    if (!is_array($chosen) || !array_is_list($chosen) || count($chosen) > 1000) return null;
    $out = [];
    foreach ($chosen as $id) {
        if (!is_string($id) || preg_match('/^[1-9][0-9]{0,9}$/D', $id) !== 1 || !isset($clients[(int)$id])) return null;
        $out[(int)$id] = $clients[(int)$id];
    }
    return $out;
}

function mp_bd_exclude_url(int $clientId, string $incident): string
{
    return 'bitdefender_exclude.php?' . http_build_query(['client_id' => $clientId, 'incident' => $incident]);
}

/** The step before an exclusion is made. $m: alerts [hash => name], clients, clientId, incident, chosen ids, csrf, unsure */
function mp_bd_exclude_render(array $m): void
{
    ?>
    <form method="post" action="<?= e(mp_bd_exclude_url($m['clientId'], $m['incident'])) ?>" class="bd-package bd-choose" data-bd-action-form>
      <input type="hidden" name="csrf" value="<?= e($m['csrf']) ?>">
      <input type="hidden" name="form" value="<?= e(mp_bd_action_form()) ?>">
      <?php if (count($m['alerts']) === 1): ?>
      <p>Alert: <strong><?= e((string)reset($m['alerts'])) ?></strong></p>
      <input type="hidden" name="alert" value="<?= e((string)array_key_first($m['alerts'])) ?>">
      <?php else: ?>
      <fieldset><legend>Which alert?</legend>
        <?php foreach ($m['alerts'] as $hash => $name): ?>
        <label class="check"><input type="radio" name="alert" value="<?= e((string)$hash) ?>" required> <span><?= e($name) ?></span></label>
        <?php endforeach; ?>
      </fieldset>
      <?php endif; ?>
      <fieldset><legend>For which clients?</legend>
        <?php foreach ($m['clients'] as $id => $client): ?>
        <label class="check"><input type="checkbox" name="clients[]" value="<?= (int)$id ?>"<?= in_array($id, $m['chosen'], true) ? ' checked' : '' ?>> <span><?= e($client['name']) ?></span></label>
        <?php endforeach; ?>
      </fieldset>
      <?php if ($m['unsure'] ?? false): ?><p class="bd-notice"><?= e(MP_BD_EXCLUSION_UNSURE) ?></p><?php endif; ?>
      <h2>What changes</h2>
      <ul>
        <li>For all computers of the clients you tick, Bitdefender makes no new threat from this alert when Milepost's own Agent started the program. That covers scripts, tasks and commands you run through Milepost.</li>
        <li>Bitdefender still reports this alert when any other program sets it off. It still reports every other alert.</li>
        <li>If someone misuses Milepost to run something harmful, this alert will not warn you.</li>
        <li>The threat you came from stays as it is. Close it in GravityZone.</li>
      </ul>
      <p class="bd-help">You can remove the exclusion at any time under <a href="bitdefender_exclusions.php">Excluded alerts</a>.</p>
      <button class="btn-primary" type="submit">Exclude this alert</button>
      <a class="btn-ghost" href="<?= e(mp_bd_threat_url($m['clientId'], $m['incident'])) ?>">Cancel</a>
    </form>
<?php
}

/** Whether it can be removed here: of our own shape, and for no client that this tenant does not have. $names: customer id => name */
function mp_bd_exclusion_removable(array $rule, array $names): bool
{
    return $rule['ours'] && array_diff($rule['customers'], array_keys($names)) === [];
}

/** @param list<string> $parts */
function mp_bd_exclusion_and(array $parts): string
{
    return count($parts) > 1 ? implode(', ', array_slice($parts, 0, -1)) . ' and ' . end($parts) : ($parts[0] ?? '');
}

/** The clients of this rule for whom another active one of the same shape still covers the alert. @return array<string,string> customer id => name, as $names has them */
function mp_bd_exclusion_overlaps(array $rule, array $rules, array $names): array
{
    $still = [];
    foreach ($rules as $other) {
        if ($other['rule_ref'] !== $rule['rule_ref'] && $other['ours'] && $other['active'] && $other['alert'] === $rule['alert']) {
            $still += array_intersect_key($names, array_flip(array_intersect($other['customers'], $rule['customers'])));
        }
    }
    natcasesort($still);
    return $still;
}

/** "Acme, Birch and 2 others". $names: customer id => name of this tenant's clients */
function mp_bd_exclusion_whom(array $rule, array $names): string
{
    $known = array_intersect_key($names, array_flip($rule['customers']));
    natcasesort($known);
    $gone = count($rule['customers']) - count($known);
    $others = $rule['other_companies'];
    $parts = array_values($known);
    if ($gone > 0) $parts[] = $gone === 1 ? '1 client that is not in Milepost' : "$gone clients that are not in Milepost";
    if ($others > 0) $parts[] = $others === 1 ? '1 company that is not connected to Milepost' : "$others companies that are not connected to Milepost";
    $whom = mp_bd_exclusion_and($parts);
    return match (true) {
        $rule['applies_to'] === 'tags' => 'Computers with a tag in GravityZone' . ($whom === '' ? '' : ", of $whom"),
        $whom === '' => 'Not known. Look in GravityZone.',
        default => $whom,
    };
}

/** The section with the rules. Without them its script asks for it: $m rules (null: not asked yet), refusal, names, admin, csrf, now, open (rows on their way) */
function mp_bd_exclusions_render(array $m): void
{
    $asking = $m['rules'] === null && $m['refusal'] === null;
    $ours = array_filter($m['rules'] ?? [], static fn(array $rule): bool => $rule['ours']);
    $others = array_filter($m['rules'] ?? [], static fn(array $rule): bool => !$rule['ours']);
    ?>
  <section id="bd-exclusions"<?php if ($asking): ?> data-bd-action-src="bitdefender_exclusions.php?fragment=1"<?php endif; ?>>
    <?php foreach ($m['open'] as $row): ?><p class="bd-notice" role="status"><strong><?= e($row['subject']) ?></strong>: <?= e(mp_bd_action_text($row)) ?></p><?php endforeach; ?>
    <?php if ($asking): ?>
    <p data-bd-status>Asking Bitdefender for its exclusions…</p>
    <noscript><style>#bd-exclusions [data-bd-status]{display:none}</style><p>Press the button to ask Bitdefender for its exclusions.</p><p><a class="btn-primary" href="bitdefender_exclusions.php?live=1">Show the exclusions</a></p></noscript>
    <?php elseif ($m['refusal'] !== null): ?><p class="bd-notice" role="alert"><?= e($m['refusal']) ?> This does not mean that there are none.</p>
      <p><a class="btn-ghost" href="bitdefender_exclusions.php">Try again</a></p>
    <?php else: ?>
    <p class="bd-help">Read from Bitdefender at <?= gmdate('H:i', $m['now']) ?> UTC.</p>
    <h2>Alerts from Milepost's own Agent (<?= count($ours) ?>)</h2>
    <p class="bd-help">While one of these is switched on, Bitdefender makes no threat from its alert when Milepost's own Agent started the program. An administrator can remove them here, even one that someone added in GravityZone.</p>
    <?php if ($ours === []): ?><p class="bd-empty">No exclusions.<?= ($m['threats'] ?? false) ? " An administrator can exclude an alert on the page of a threat that Milepost's Agent set off." : '' ?></p><?php endif; ?>
    <?php foreach ($ours as $rule) mp_bd_exclusion_rule_render($rule, $m); ?>
    <h2>Other exclusions in GravityZone (<?= count($others) ?>)</h2>
    <p class="bd-help">Someone added these in GravityZone. Milepost only shows them. Change or remove them there.</p>
    <?php if ($others === []): ?><p class="bd-empty">No exclusions.</p><?php endif; ?>
    <?php foreach ($others as $rule) mp_bd_exclusion_rule_render($rule, $m); ?>
    <?php endif; ?>
  </section>
<?php
}

/** One rule. People wrote its texts: escaped, never a link. */
function mp_bd_exclusion_rule_render(array $rule, array $m): void
{
    $whom = mp_bd_exclusion_whom($rule, $m['names']);
    ?>
    <article class="bd-package">
      <h3><?= e($rule['ours'] ? $rule['alert'] : (trim($rule['name']) ?: 'Exclusion without a name')) ?><?php if (!$rule['active']): ?> <span class="tag">Switched off</span><?php endif; ?></h3>
      <dl class="bd-facts">
        <div><dt>Clients</dt><dd><?= e($whom) ?></dd></div>
        <?php if (!$rule['ours']): ?>
        <?php if ($rule['alert'] !== ''): ?><div><dt>Alert</dt><dd><?= e($rule['alert']) ?></dd></div><?php endif; ?>
        <?php if (trim($rule['description']) !== ''): ?><div><dt>Description</dt><dd><?= e($rule['description']) ?></dd></div><?php endif; ?>
        <?php foreach ($rule['criteria'] as $criterion):
            if ($criterion['field'] === 'Alert.Name' && $criterion['relation'] === 'is' && $criterion['values'] === [$rule['alert']]) continue;   // said above ?>
        <div><dt>Rule: <?= e($criterion['field']) ?> <?= e($criterion['relation']) ?></dt><dd><?= implode('<br>', array_map('e', $criterion['values'])) ?></dd></div><?php endforeach; ?>
        <?php endif; ?>
      </dl>
      <?php if ($rule['ours'] && !mp_bd_exclusion_removable($rule, $m['names'])): ?>
      <p class="bd-help">It is also for a client that is not in Milepost. Remove it in GravityZone.</p>
      <?php elseif ($rule['ours'] && $m['admin']): ?>
      <details><summary class="btn-ghost btn-sm">Remove…</summary>
        <form method="post" action="bitdefender_exclusions.php" data-bd-action-form>
          <input type="hidden" name="csrf" value="<?= e($m['csrf']) ?>">
          <input type="hidden" name="form" value="<?= e(mp_bd_action_form()) ?>">
          <input type="hidden" name="rule_ref" value="<?= e($rule['rule_ref']) ?>">
          <?php $still = mp_bd_exclusion_overlaps($rule, $m['rules'], $m['names']);
          $again = ['customers' => array_values(array_diff($rule['customers'], array_keys($still)))] + $rule;
          if (!$rule['active']): ?><p>It is switched off, so Bitdefender reports the same as before when you remove it.</p>
          <?php elseif ($again['customers'] !== [] || $rule['other_companies'] > 0): ?><p>After that, Bitdefender can report this alert again for <?= e(rtrim(mp_bd_exclusion_whom($again, $m['names']), '.')) ?>.</p><?php endif; ?>
          <?php if ($still !== []): ?><p class="bd-notice">Another exclusion in this list is for the same alert. It stays, so the alert stays excluded for <?= e(rtrim(mp_bd_exclusion_and(array_values($still)), '.')) ?>.</p><?php endif; ?>
          <button class="btn-danger" type="submit">Remove this exclusion</button>
        </form>
      </details>
      <?php endif; ?>
    </article>
<?php
}
