<?php
/** Which Bitdefender modules can be switched on one computer, why the others can't, and what the person is told first. No database and no Gateway. */
declare(strict_types=1);
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
require_once __DIR__ . '/../lib/bitdefender_modules.php';

$cases = 0;
function mod_same(mixed $expected, mixed $actual, string $what): void
{
    global $cases;
    if ($expected !== $actual) throw new RuntimeException($what . ': expected ' . json_encode($expected) . ', got ' . json_encode($actual));
    $cases++;
}
$extras = ['encryption', 'patch_management', 'integrity_monitoring', 'container_protection'];
$closed = ['antimalware', 'content_control', 'antiphishing', 'traffic_scan', 'user_control', ...$extras];
$mine = ['advanced_threat_control', 'advanced_anti_exploit', 'network_attack_defense', 'firewall', 'device_control', 'edr_sensor'];
$unreadable = "Milepost can't change this safely: it can't tell which modules are installed on this computer, so changing one could remove another. To change a module, use Reconfigure agent in GravityZone: it can add or remove single modules.";
/** data.modules of mp_bd_control_read(). */
$modules = static fn(string $state, array $set = []): array => array_map(static fn(string $name): array => ($set[$name] ?? [])
    + ['name' => $name, 'state' => $state, 'can_change' => !in_array($name, $closed, true)], MP_BD_CONTROL_MODULES);
$offers = static fn(array $rows): array => array_filter(array_map(static fn(array $row): ?string => $row['offer'], $rows));

$offer = static fn(array $modules, ?string $plan = 'mspSecurePlus', bool $server = false, string $refusal = ''): array => mp_bd_modules_offer($modules, $plan, $server, $refusal);

/* What is offered */
$on = $offer($modules('enabled'));
$oneOff = static fn(string $name, string $state = 'disabled'): array => $modules('enabled', [$name => ['state' => $state]]);
mod_same(MP_BD_CONTROL_MODULES, array_keys($on), 'all of them, in the order of the contract');
mod_same(array_fill_keys($mine, 'off'), $offers($on), 'what is on can be switched off');
foreach ($mine as $name) {
    $rows = $offer($oneOff($name));
    mod_same([$name => 'on'], $offers($rows), "while one is off, only that one can be changed: $name");
    foreach (array_diff($mine, [$name]) as $other) mod_same($unreadable, $rows[$other]['why'], "why not $other while $name is off");
}
// Off can mean not installed, and a change sends every module: the one that is off could be removed.
foreach (['antimalware', 'content_control', 'antiphishing', 'traffic_scan', 'user_control', 'power_user'] as $name) foreach (['disabled', 'unknown'] as $state) {
    $rows = $offer($oneOff($name, $state));
    mod_same([], $offers($rows), "nothing can be changed while $name is $state");
    mod_same(array_fill_keys($mine, $unreadable), array_map(static fn(array $row): string => $row['why'], array_intersect_key($rows, array_flip($mine))), "and why: $name is $state");
    mod_same($on[$name]['why'], $rows[$name]['why'], "$name keeps its own reason");
}
mod_same([], $offers($offer($modules('enabled', ['device_control' => ['state' => 'disabled'], 'firewall' => ['state' => 'disabled']]))), 'nor while two are off');
foreach ($extras as $name) foreach (['disabled', 'unknown'] as $state) mod_same(array_fill_keys($mine, 'off'), $offers($offer($oneOff($name, $state))), "a paid extra holds nothing back: $name $state");
mod_same(['label' => 'Firewall', 'state' => 'enabled', 'offer' => 'off', 'why' => ''], $on['firewall'], 'one row');
$labels = ['antimalware' => 'Antimalware', 'advanced_threat_control' => 'Advanced threat control', 'advanced_anti_exploit' => 'Anti-exploit protection',
    'network_attack_defense' => 'Network attack defense', 'firewall' => 'Firewall', 'content_control' => 'Content control', 'antiphishing' => 'Antiphishing', 'traffic_scan' => 'Traffic scan',
    'user_control' => 'User control', 'device_control' => 'Device control', 'edr_sensor' => 'EDR sensor', 'power_user' => 'Power user', 'encryption' => 'Encryption',
    'patch_management' => 'Update management', 'integrity_monitoring' => 'Integrity monitoring', 'container_protection' => 'Container protection'];
foreach (MP_BD_CONTROL_MODULES as $name) mod_same($labels[$name], $on[$name]['label'], "the name of $name");
mod_same([], array_diff_key($labels, mp_bd_module_labels()), 'and of all sixteen');
mod_same([], $offers($offer($modules('unknown'))), 'nothing without knowing the state');
mod_same([], $offers($offer($modules('enabled'), server: true)), 'nothing on a server');
$refused = array_fill_keys($mine, ['can_change' => false]);
mod_same([], $offers($offer($modules('enabled', $refused))), 'nothing the Gateway would refuse');
mod_same($mine, array_keys($offers($offer(array_map(static fn(array $module): array => ['can_change' => true] + $module, $modules('enabled'))))), 'the others never, whatever the Gateway says');

/* The Gateway refuses any change of this computer's modules */
foreach (['modules_unreadable' => $unreadable,
    'disabled' => 'Changing modules is switched off at the Security Gateway for your company.', 'in_progress' => MP_BD_ACTION_MODULE_WAITS,
    'not_windows' => 'This is only possible on a Windows computer.', 'something_new' => "The Security Gateway doesn't allow a change of this computer's modules now."] as $refusal => $why) {
    $rows = $offer($modules('enabled'), null, false, $refusal);
    mod_same([], $offers($rows), "nothing is offered: $refusal");
    mod_same(array_fill_keys($mine, $why), array_map(static fn(array $row): string => $row['why'], array_intersect_key($rows, array_flip($mine))), "and why: $refusal");
    mod_same($on['power_user']['why'], $rows['power_user']['why'], "what is never offered keeps its own reason: $refusal");
}

/* EDR and the plan */
foreach (['mspSecurePlus' => 'on', 'mspSecureExtra' => 'on', 'mspSecureUnified' => 'on', 'mspSecure' => null, 'mspSecureEssentials' => null, 'aLaCarte' => null, 'something' => null, '' => null] as $plan => $expected) {
    mod_same($expected, $offer($oneOff('edr_sensor'), $plan)['edr_sensor']['offer'], "EDR on with '$plan'");
    mod_same('off', $offer($modules('enabled'), $plan)['edr_sensor']['offer'], "EDR off with '$plan'");
    mod_same('on', $offer($oneOff('firewall'), $plan)['firewall']['offer'], "the plan is about EDR only: '$plan'");
}
$unknown = $offer($oneOff('edr_sensor'), null)['edr_sensor'];
mod_same(null, $unknown['offer'], 'nor when nobody knows the plan');
mod_same('off', $offer($modules('enabled'), null)['edr_sensor']['offer'], 'off is offered all the same');
mod_same(true, $unknown['why'] !== $offer($oneOff('edr_sensor'), 'mspSecure')['edr_sensor']['why'], 'not knowing it is another reason');

/* A reason on each row without an offer, and only there */
foreach ([[$modules('enabled'), 'mspSecurePlus', false], [$modules('disabled'), null, false], [$modules('unknown'), 'mspSecurePlus', false], [$modules('enabled'), 'mspSecurePlus', true],
    [$modules('enabled', $refused), 'mspSecurePlus', false], [$oneOff('edr_sensor'), null, false], [$oneOff('firewall', 'unknown'), null, false],
    [$modules('unknown'), null, true, 'modules_unreadable']] as $n => $arguments) {
    foreach ($offer(...$arguments) as $name => $row) {
        mod_same($row['offer'] === null, $row['why'] !== '', "a reason exactly where nothing is offered: $n $name");
        mod_same(0, preg_match('/[–—]| - /u', $row['why']), "plain sentences: $n $name");
    }
}
mod_same(array_fill_keys($mine, $unreadable), array_map(static fn(array $row): string => $row['why'], array_intersect_key($offer($oneOff('power_user'), null, false, 'in_progress'), array_flip($mine))), 'an open change is no reason to ask again when that could remove something');
mod_same(true, str_contains($on['power_user']['why'], 'person at the computer'), 'why not power user');
mod_same(true, str_contains($offer($modules('enabled'), server: true)['firewall']['why'], 'server'), 'why not on a server');

/* What the person confirms */
$review = mp_bd_module_review($modules('disabled', ['edr_sensor' => ['state' => 'enabled']]), 'firewall', true);
mod_same(array_replace(array_fill_keys(MP_BD_CONTROL_MODULES, 'disabled'), ['edr_sensor' => 'enabled']), $review['before'], 'before: every module as it is');
mod_same(['firewall' => 'enabled'], array_diff_assoc($review['after'], $review['before']), 'after: this one only');
mod_same(MP_BD_CONTROL_MODULES, array_keys($review['after']), 'in the same order');
$seen = [];
foreach ($mine as $name) {
    foreach ([true, false] as $enabled) {
        $review = mp_bd_module_review($modules($enabled ? 'disabled' : 'enabled'), $name, $enabled);
        $text = implode(' ', $review['sentences']);
        $seen[] = $review['sentences'][0];
        mod_same($enabled ? 'enabled' : 'disabled', $review['after'][$name], "$name after");
        mod_same(true, array_is_list($review['sentences']) && str_contains($text, 'newest version') && str_contains($text, 'restart'), "$name: the update and the restart");
        mod_same(!$enabled, str_contains($text, 'until someone switches it on again'), "$name: how long it stays off");
        mod_same($name === 'edr_sensor' && !$enabled, str_contains($text, 'no more threats from this computer'), "$name: what Milepost loses");
        mod_same(0, preg_match('/[–—]| - /u', $text), "$name: plain sentences");
    }
}
mod_same(12, count(array_unique($seen)), 'a sentence of its own for each module and direction');
foreach (['antimalware', 'content_control', 'power_user', 'encryption', 'nonsense'] as $name) {
    try { mp_bd_module_review($modules('enabled'), $name, false); $stopped = false; } catch (InvalidArgumentException) { $stopped = true; }
    mod_same(true, $stopped, "no review of $name");
}

/* What a change is called afterwards */
$row = static fn(string $module, bool $enabled): array => ['request_json' => json_encode(['computer_name' => 'PC-10', 'module' => $module, 'enabled' => $enabled])];
mod_same(['label' => 'Switch Firewall off', 'done' => '%s: Firewall was switched off'], mp_bd_module_words($row('firewall', false)), 'off');
mod_same(['label' => 'Switch EDR sensor on', 'done' => '%s: EDR sensor was switched on'], mp_bd_module_words($row('edr_sensor', true)), 'on');
echo "PASS bitdefender modules ($cases checks)\n";
