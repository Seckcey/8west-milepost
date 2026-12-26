<?php
declare(strict_types=1);
/**
 * Bitdefender's modules on one computer: which can be switched here, why the others can't, and what to say about it.
 * The page asks mp_bd_modules_offer() again before it sends anything, and only what is offered may be sent.
 */
require_once __DIR__ . '/bitdefender_workspace.php';
require_once __DIR__ . '/bitdefender_actions_wire.php';

/** The plans that include EDR. */
const MP_BD_MODULES_EDR_PLANS = ['mspSecurePlus', 'mspSecureExtra', 'mspSecureUnified'];
/** The modules that can be switched here: what the computer gains with on, and loses with off. */
const MP_BD_MODULES_EFFECT = [
    'advanced_threat_control' => ['on' => 'Bitdefender watches running programs and stops those that behave like malware.',
        'off' => 'Bitdefender no longer watches how running programs behave, so new malware is easier to miss.'],
    'advanced_anti_exploit' => ['on' => 'Bitdefender stops attacks that use weak spots in the programs on this computer.',
        'off' => 'Bitdefender no longer stops attacks that use weak spots in the programs on this computer.'],
    'network_attack_defense' => ['on' => "Bitdefender checks this computer's network traffic for attacks, such as password guessing.",
        'off' => "Bitdefender no longer checks this computer's network traffic for attacks, such as password guessing."],
    'firewall' => ['on' => "Bitdefender's firewall decides which connections this computer may make and accept, by the rules of its policy.",
        'off' => "Bitdefender's firewall no longer controls this computer's connections, so check that Windows Firewall is on."],
    'device_control' => ['on' => 'Bitdefender applies the rules of its policy for USB drives and other devices on this computer.',
        'off' => 'Bitdefender no longer blocks the USB drives and other devices that its policy blocks.'],
    'edr_sensor' => ['on' => 'Bitdefender records what happens on this computer and reports suspicious activity.',
        'off' => 'Bitdefender no longer records what happens on this computer, so an attack is harder to notice and to trace.'],
];

/** The web protection: content control stands for the other three. They are shown, and stay as they are. */
const MP_BD_MODULES_WEB = ['content_control', 'antiphishing', 'traffic_scan', 'user_control'];
/** Paid extras, or not for these computers. Whether one is on holds no other module back. */
const MP_BD_MODULES_EXTRA = ['encryption', 'patch_management', 'integrity_monitoring', 'container_protection'];

/** Every module's name for people. */
function mp_bd_module_labels(): array
{
    return mp_bd_workspace_module_labels() + ['antiphishing' => 'Antiphishing', 'traffic_scan' => 'Traffic scan', 'user_control' => 'User control', 'power_user' => 'Power user', 'encryption' => 'Encryption', 'patch_management' => 'Update management',
        'integrity_monitoring' => 'Integrity monitoring', 'container_protection' => 'Container protection'];
}

/**
 * What can be switched on this computer. $modules is data.modules of mp_bd_control_read(), $planModel the client's plan at
 * Bitdefender or null when it is not known, $refusal is can.set_module of the same answer: '' when a change is possible.
 *
 * Bitdefender calls a module off whether it is installed and off in the policy, or not installed. A change sends all modules, and one
 * sent as off can be uninstalled. So one can be changed only while every other one is on, apart from the extras.
 *
 * @return array<string,array{label:string,state:string,offer:?string,why:string}> in the Gateway's order; why is '' for what is offered
 */
function mp_bd_modules_offer(array $modules, ?string $planModel, bool $server, string $refusal): array
{
    $refused = match ($refusal) {
        '' => '',
        'disabled' => 'Changing modules is switched off at the Security Gateway for your company.',
        'in_progress' => MP_BD_ACTION_MODULE_WAITS,
        default => MP_BD_ACTION_REASONS[$refusal] ?? "The Security Gateway doesn't allow a change of this computer's modules now.",
    };
    $labels = mp_bd_module_labels();
    $notOn = array_diff(array_keys(array_filter(array_column($modules, 'state', 'name'), static fn(string $state): bool => $state !== 'enabled')), MP_BD_MODULES_EXTRA);
    $rows = [];
    foreach ($modules as ['name' => $name, 'state' => $state, 'can_change' => $canChange]) {
        $why = match (true) {
            $name === 'antimalware' => 'Milepost never changes this one. Without it the computer would have no protection.',
            // The Gateway may allow it. Milepost does not.
            $name === 'power_user' => 'With it on, the person at the computer could change protection settings. Change it in GravityZone.',
            in_array($name, MP_BD_MODULES_WEB, true) => "This belongs to Bitdefender's web protection. Change it in GravityZone.",
            !isset(MP_BD_MODULES_EFFECT[$name]) => 'This is a paid extra, or not meant for this kind of computer. Change it in GravityZone.',
            $server => 'Modules are not changed on a server here, because Bitdefender may ask for a restart. Change them in GravityZone.',
            // Asking for an open change again would not help then either.
            in_array($refusal, ['', 'in_progress'], true) && array_diff($notOn, [$name]) !== [] => MP_BD_ACTION_REASONS['modules_unreadable'],
            $refused !== '' => $refused,
            !in_array($state, ['enabled', 'disabled'], true) => "Bitdefender doesn't say whether this is on.",
            $canChange !== true => "The Security Gateway doesn't allow a change of this module.",
            $name === 'edr_sensor' && $state === 'disabled' && $planModel === null => "Milepost doesn't know the client's Bitdefender plan, so it can't tell whether EDR is included.",
            $name === 'edr_sensor' && $state === 'disabled' && !in_array($planModel, MP_BD_MODULES_EDR_PLANS, true)
                => 'EDR can only be switched on here with the Secure Plus, Secure Extra or Secure Unified plan. This client has another plan.',
            default => '',
        };
        $rows[$name] = ['label' => $labels[$name], 'state' => $state, 'offer' => $why !== '' ? null : ($state === 'enabled' ? 'off' : 'on'), 'why' => $why];
    }
    return $rows;
}

/**
 * What the person confirms: every module before and after, and what else happens.
 *
 * @return array{before:array<string,string>,after:array<string,string>,sentences:list<string>}
 */
function mp_bd_module_review(array $modules, string $module, bool $enabled): array
{
    $effect = MP_BD_MODULES_EFFECT[$module] ?? throw new InvalidArgumentException('This module is not changed here.');
    $before = array_column($modules, 'state', 'name');
    $sentences = [$effect[$enabled ? 'on' : 'off']];
    if (!$enabled) {
        if ($module === 'edr_sensor') $sentences[] = 'Milepost then gets no more threats from this computer.';
        $sentences[] = 'It stays off until someone switches it on again.';
    }
    $sentences[] = 'With this change Bitdefender also updates its agent on this computer to the newest version.';
    $sentences[] = 'The computer may ask for a restart.';
    return ['before' => $before, 'after' => array_replace($before, [$module => $enabled ? 'enabled' : 'disabled']), 'sentences' => $sentences];
}

/** The words for a saved change of a module, as in MP_BD_ACTION_KINDS: which module, and on or off. */
function mp_bd_module_words(array $row): array
{
    $request = json_decode($row['request_json'], true, 16, JSON_THROW_ON_ERROR);
    $name = mp_bd_module_labels()[$request['module']];
    $to = $request['enabled'] ? 'on' : 'off';
    return ['label' => "Switch $name $to", 'done' => "%s: $name was switched $to"];
}
