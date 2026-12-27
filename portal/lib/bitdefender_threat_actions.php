<?php
declare(strict_types=1);
/** What an administrator can do from the page of one threat: cut its computer off the network, and exclude an alert that our own Agent set off. */
require_once __DIR__ . '/bitdefender_isolation.php';
require_once __DIR__ . '/bitdefender_exclusions.php';

/** What of it is switched on, or null when nothing is. It asks nobody. $agent: the threat's computer, when Milepost knows it. */
function mp_bd_threat_actions(PDO $pdo, string $slug, array $raw, array $user, ?array $agent): ?array
{
    $isolation = mp_bd_actions_config($slug, $raw, 'isolation') !== null;
    $exclusions = mp_bd_actions_config($slug, $raw, 'exclusions') !== null;
    return !$isolation && !$exclusions ? null : ['admin' => ($user['role'] ?? '') === 'admin', 'isolation' => $isolation, 'exclusions' => $exclusions,
        'known' => $isolation && $agent !== null ? mp_bd_isolation_known($pdo, (int)$agent['id']) : null];
}

/** @param array $m what mp_bd_threat_render() takes, with actions */
function mp_bd_threat_actions_render(array $m): void
{
    ['admin' => $admin, 'isolation' => $isolation, 'exclusions' => $exclusions, 'known' => $known] = $m['actions'];
    if ($isolation && $m['agent'] !== null) mp_bd_isolation_card($m['agent'], $known, $admin, 'Stop it from spreading');
    elseif ($isolation && $admin && $m['incident'] !== null) {
        $incident = $m['details']['incident'] ?? $m['incident'];
        echo '<section class="card"><h3>Stop it from spreading</h3><p>', match (true) {
            $incident['kind'] === 'endpoint' => "Milepost doesn't know which of your computers this is. Link it in Protection first, or cut it off in GravityZone.",
            $incident['computer_count'] === 1 => 'GravityZone names the computer of this threat. Open its page in Milepost to cut it off from the network.',
            default => 'This threat is on several computers. Open the page of each one to cut it off from the network.',
        }, '</p></section>';
    }
    if (!$exclusions || !$admin || $m['details'] === null) return;
    $alerts = mp_bd_exclusion_alerts($m['details']);
    ?>
  <section class="card">
    <h3>False alarm from Milepost?</h3>
    <?php if ($alerts !== []): ?>
    <p>Milepost's own Agent <?= mp_bd_exclusion_verb($m['details']) ?> <?= count($alerts) === 1 ? 'an alert' : count($alerts) . ' alerts' ?> here. If it was your own script or task, you can ask Bitdefender to make no threat from it.</p>
    <?php if (($warning = mp_bd_exclusion_warning($m['details'])) !== ''): ?><p class="bd-notice"><?= e($warning) ?></p><?php endif; ?>
    <p><a class="btn-ghost" href="<?= e(mp_bd_exclude_url($m['clientId'], $m['ref'])) ?>"><?= count($alerts) === 1 ? 'Exclude this alert…' : 'Exclude an alert…' ?></a></p>
    <?php else: ?>
    <?php mp_bd_exclusion_none_render($m['details']); ?>
    <?php endif; ?>
    <p><a href="bitdefender_exclusions.php"><?= $alerts !== [] ? 'Excluded alerts' : 'See the alerts that are excluded now' ?></a></p>
  </section>
<?php
}
