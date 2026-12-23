<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/bitdefender_protection_status.php';
require_once __DIR__ . '/../lib/bitdefender_computer_status.php';

$passed = 0;
$same = static function (mixed $expected, mixed $actual, string $name) use (&$passed): void {
    if ($expected !== $actual) throw new RuntimeException("$name: expected " . json_encode($expected) . ', got ' . json_encode($actual));
    $passed++;
};
$now = strtotime('2026-12-13T14:25:00Z');
$facts = ['report' => 'ok', 'platform' => 'windows', 'online' => true, 'refusal' => null];
/** The real verdict on this evidence, and the facts that belong to it. */
$verdict = static function (array $evidence) use ($now): array {
    return mp_bd_protection_status($evidence + ['platform' => 'windows', 'agent_last_seen_at' => '2026-12-13 14:24:00',
        'report' => ['state' => 'ok', 'checked_at' => gmdate('c', $now)]], $now);
};
$status = static function (array $evidence = [], array $over = [], ?array $installation = null) use ($verdict, $facts): array {
    return mp_bd_computer_status($verdict($evidence), $installation,
        $over + ['report' => $evidence['report']['state'] ?? 'ok', 'platform' => $evidence['platform'] ?? 'windows'] + $facts);
};
$short = static fn(array $s): array => [$s['label'], $s['button'] === null ? null : MP_BD_COMPUTER_BUTTONS[$s['button']], $s['sentence']];
$row = static function (array $expected, array $actual, string $name) use ($same, $short): void { $same($expected, $short($actual), $name); };

$current = ['detail_state' => 'complete', 'protection_state' => 'agent_current', 'observed_at' => gmdate('c', $now)];
$none = 'No 8 West Bitdefender';
$notListed = "This client's Bitdefender does not list this computer.";
$windowsOnly = 'Milepost installs Bitdefender on Windows only.';
$notConnected = 'This client is not connected to Bitdefender yet. An admin connects it in Client setup.';
$seeReport = ' Open the report to see what to do.';
$managed = ['software' => ['Bitdefender Endpoint Security Tools'], 'software_at' => '2026-12-11 03:00:00'];
$disconnected = ['report' => ['state' => 'not_connected']];
$noList = ['software' => ['Sample editor'], 'software_at' => '2026-12-12 04:00:00'];

/* The report decides. */
$row(['Protected', 'Open report', 'Bitdefender reports this computer is protected and up to date.'], $status(['endpoint' => $current]), 'protected');
$row([$none, 'Install', $notListed], $status(), 'not in the report');
foreach (['macos', 'linux'] as $platform) {
    $row([$none, null, $windowsOnly], $status(['platform' => $platform]), "not in the report, $platform");
    $row([$none, null, $windowsOnly], $status(['platform' => $platform] + $disconnected + $noList), "not connected, $platform");
}
$row([$none, 'Set up client', $notConnected], $status($disconnected + $noList), 'the client is not connected');
$row([$none, 'Set up client', 'This client is not connected to Bitdefender. An admin connects it first.'], $status($disconnected + $noList, ['connections' => false]), 'and Client setup is not named where it can connect nobody');
$look = 'Needs attention';
foreach ([
    'infection' => [['malware' => ['infected' => 'yes']], 'Bitdefender reports an infection on this computer.' . $seeReport],
    'infection without readable details' => [['malware' => ['infected' => 'yes'], 'detail_state' => 'stale'], 'Bitdefender reports an infection on this computer.' . $seeReport],
    'infection and an expired licence' => [['malware' => ['infected' => 'yes'], 'license_state' => 'expired'], 'Bitdefender reports an infection on this computer.' . $seeReport],
    'report problem' => [['protection_state' => 'attention_required'], 'Bitdefender is installed and reports a problem.' . $seeReport],
    'checks not confirmed' => [['protection_state' => 'unknown'], 'Bitdefender is installed, but it has not confirmed that every protection check is passing.' . $seeReport],
    'old definitions' => [['security_agent' => ['signatures_outdated' => 'yes', 'last_update_at' => '2026-12-09T11:00:00Z']],
        'Bitdefender is installed but its virus definitions are out of date (last update Dec 9) although the computer is online.' . $seeReport],
    'old definitions and an expired licence' => [['security_agent' => ['signatures_outdated' => 'yes', 'last_update_at' => '2026-12-09T11:00:00Z'], 'license_state' => 'expired'],
        'Bitdefender is installed but its virus definitions are out of date (last update Dec 9) although the computer is online.' . $seeReport],
    'old program' => [['product_outdated' => true], 'Bitdefender is installed but the program itself is out of date.' . $seeReport],
    'licence expired' => [['license_state' => 'expired'], 'Bitdefender is installed but its license is expired. Check the license in GravityZone.'],
    'licence waiting' => [['license_state' => 'pending_authentication'], 'Bitdefender is installed but its license is waiting for activation. Check the license in GravityZone.'],
] as $name => [$over, $sentence]) {
    $row([$look, 'Open report', $sentence], $status(['endpoint' => $over + $current]), $name);
}
$unread = 'Bitdefender has this computer, but its details could not be read (Dec 13).';
$row([$look, 'Check now', $unread], $status(['endpoint' => ['detail_state' => 'unavailable'] + $current]), 'details unreadable');
$row([$look, 'Check now', $unread], $status(['endpoint' => ['detail_state' => 'stale', 'license_state' => 'expired'] + $current]), 'details unreadable, whatever they say about the licence');
$accountRow = ['last_seen_at' => gmdate('c', $now - 86400)];
$row(['Protected', 'Open report', 'Bitdefender reports this computer is protected and up to date.'],
    $status($disconnected + ['account_endpoint' => $accountRow + ['protection_state' => 'agent_current']]), 'the account list speaks for a client that is not connected');
$row([$look, 'Open report', 'Bitdefender is installed and reports a problem.' . $seeReport],
    $status($disconnected + ['account_endpoint' => $accountRow + ['protection_state' => 'attention_required']]), 'an account record has no detail state');
$nameOnly = 'Bitdefender lists a computer with this name. Say whether it is this one.';
$row([$look, 'Answer the question', $nameOnly], $status(['possible_match' => true], ['refusal' => 'match_needs_answer']), 'Milepost asks about this name');
$row([$look, 'Open computer', "Not linked: a computer in this client's Bitdefender has this name. Check before installing."],
    $status(['possible_match' => true]), 'a shared display name leads to no question');
$elsewhere = "Bitdefender is on this computer, but not in this client's report. Check which company it reports to.";
$row([$look, 'Open computer', $elsewhere], $status($managed), 'the software list shows it, the report does not');
$row([$look, 'Set up client', 'Bitdefender is on this computer, but this client is not connected to Bitdefender. An admin connects it first.'],
    $status($disconnected + $managed), 'a client that is not connected has no report to look in');
$unknown = "Can't tell";
$row([$unknown, 'Check now', "Milepost could not read this client's Bitdefender report just now (14:25 UTC). Try again."],
    $status(['report' => ['state' => 'unavailable', 'checked_at' => gmdate('c', $now)]]), 'report not read');
$saved = mp_bd_computer_status(['why' => 'Not checked yet. Milepost checks this client in the background.'] + $verdict(['report' => ['state' => 'unavailable']]), null, ['report' => 'unavailable'] + $facts);
$row([$unknown, 'Check now', 'Not checked yet. Milepost checks this client in the background.'], $saved, 'never checked: the sentence of the saved answer stays');
$row([$unknown, 'Set up client', 'This client is not connected to Bitdefender, and this computer sent no current software list.'], $status($disconnected), 'not connected and no software list');
$row([$unknown, 'Open computer', 'Assign this computer to a client first.'], $status(['report' => ['state' => 'no_client']]), 'no client');
$row([$unknown, 'Open computer', 'This connection returns test data, not a real report.'], $status(['report' => ['state' => 'mock']]), 'test data');
$row([$unknown, 'Open computer', "Milepost doesn't know which system this computer runs."], $status(['platform' => 'unknown']), 'unknown system');

/* Only a Windows computer has a Bitdefender card on its page. Nothing leads any other to one: its report is in GravityZone. */
foreach (['macos', 'linux'] as $platform) {
    $on = static fn(array $evidence, array $over = []): array => $status(['platform' => $platform] + $evidence, $over);
    $row(['Protected', null, 'Bitdefender reports this computer is protected and up to date.'], $on(['endpoint' => $current]), "protected, $platform");
    $row([$look, null, 'Bitdefender reports an infection on this computer. Look in GravityZone to see what to do.'], $on(['endpoint' => ['malware' => ['infected' => 'yes']] + $current]), "infection, $platform");
    $row([$look, null, 'Bitdefender is installed but its license is expired. Check the license in GravityZone.'], $on(['endpoint' => ['license_state' => 'expired'] + $current]), "licence, $platform");
    $row([$look, 'Check now', $unread], $on(['endpoint' => ['detail_state' => 'unavailable'] + $current]), "details unreadable, $platform");
    foreach ([null, 'match_needs_answer'] as $refusal) {
        $row([$look, null, 'Bitdefender lists a computer with this name. Check in GravityZone whether it is this one.'], $on(['possible_match' => true], ['refusal' => $refusal]), "a shared name, $platform");
    }
}

/* An installation that is still open beats the report, also an old one that says something else. */
$installation = static fn(string $state, string $reason = ''): array => ['state' => $state, 'state_reason' => $reason];
$open = [
    'requested' => ['Installing', 'Watch progress', 'Waiting for the computer to check in.'],
    'reboot_required' => [$look, 'Open computer', 'Restart this computer to finish the installation.'],
    'pending_verification' => [$look, 'Check this computer', "Milepost can't confirm how the last installation ended. Check the computer before anyone installs again."],
];
$open['authorized'] = $open['requested'];
foreach (['link_acquired', 'delivered', 'downloading', 'verified', 'installing'] as $state) $open[$state] = ['Installing', 'Watch progress', 'Installing. This can take up to 30 minutes.'];
foreach (['awaiting_enrollment', 'policy_applied', 'edr_active', 'modules_active'] as $state) $open[$state] = ['Installing', 'Watch progress', 'Installed. Waiting for Bitdefender to confirm it.'];
$reports = ['not listed' => [], 'protected' => ['endpoint' => $current], 'infected' => ['endpoint' => ['malware' => ['infected' => 'yes']] + $current],
    'unreadable' => ['report' => ['state' => 'unavailable']], 'a Mac' => ['platform' => 'macos']];
foreach ($open as $state => $expected) {
    foreach ($reports as $name => $evidence) {
        $s = $status($evidence, ['refusal' => 'deployment_in_flight'], $installation($state));
        $row($expected, $s, "$state beats the report ($name)");
        $same([], $s['notes'], "$state adds nothing else ($name)");
    }
}
foreach (['requested', 'authorized'] as $state) {
    $row(['Installing', 'Watch progress', 'This computer is offline. The installation starts when it is back.'], $status([], ['online' => false], $installation($state)), "$state, offline");
}
$row($open['installing'], $status([], ['online' => false], $installation('installing')), 'offline matters only before the start');
$partOff = ['missing_parts' => ['off' => ['edr_sensor'], 'unreported' => []]];
$allOn = ['missing_parts' => ['off' => [], 'unreported' => []]];
foreach ($open as $state => $expected) {
    $confirming = in_array($state, ['awaiting_enrollment', 'policy_applied', 'edr_active', 'modules_active'], true);
    $row($confirming ? ['Installing', 'Watch progress', 'Bitdefender is on this computer, but these parts of the package are still off: EDR sensor. Right after an installation this can take a few minutes. If they stay off, turn them on in GravityZone.'] : $expected,
        $status([], $partOff, $installation($state)), "$state with a part that is off");
    $row($expected, $status([], $allOn, $installation($state)), "$state with every part on");
}
$row($open['pending_verification'], $status([], [], $installation('something_new')), 'a state nobody knows is checked first');

/* A finished one leaves it to the report. */
$same([$short($status()), []], [$short($status([], [], $installation('succeeded'))), $status([], [], $installation('succeeded'))['notes']], 'succeeded');
foreach (['failed', 'canceled', 'unknown'] as $state) {
    $s = $status([], [], $installation($state, 'download_failed'));
    $row([$none, 'Install', $notListed], $s, "$state may start again");
    $same(['The last installation did not finish: The computer could not download the installer.'], $s['notes'], "$state says why");
    $s = $status(['report' => ['state' => 'unavailable']], [], $installation($state, 'download_failed'));
    $same([$unknown, 'check_now'], [$s['label'], $s['button']], "$state offers no Install while nobody can tell");
    $same([], $status(['endpoint' => $current], [], $installation($state, 'download_failed'))['notes'], "$state is old news once Bitdefender protects the computer");
}

/* An installation that ended after the last check. That check cannot know it, so it must not say that nothing is there. */
$ended = static fn(string $state): array => ['updated_at' => gmdate('Y-m-d H:i:s', $now - 60)] + $installation($state, 'download_failed');
$notChecked = ['Installing', 'Check now', 'Installed. The next check shows whether it is protected.'];
foreach (['not listed' => [], 'only in the software list' => $managed, 'listed before every part was on' => ['endpoint' => ['protection_state' => 'attention_required'] + $current]] as $name => $evidence) {
    foreach ([300, 60] as $age) $row($notChecked, $status($evidence, ['checked_at' => $now - $age], $ended('succeeded')), "$name, and installed since");
    $same($status($evidence), $status($evidence, ['checked_at' => $now - 59], $ended('succeeded')), "$name, checked after the installation");
}
$same($status(['endpoint' => $current]), $status(['endpoint' => $current], ['checked_at' => $now - 300], $ended('succeeded')), 'Protected needs no other check');
$infection = ['endpoint' => ['malware' => ['infected' => 'yes']] + $current];
$same($status($infection), $status($infection, ['checked_at' => $now - 300], $ended('succeeded')), 'an infection waits for no other check');
$unavailable = ['report' => ['state' => 'unavailable']];
$same($status($unavailable), $status($unavailable, ['checked_at' => $now - 300], $ended('succeeded')), 'without a report nobody can tell');
foreach (['failed', 'canceled', 'unknown'] as $state) {
    $same($status([], [], $installation($state, 'download_failed')), $status([], ['checked_at' => $now - 300], $ended($state)), "$state is no reason to wait for a check");
}
foreach (['', 'something_new'] as $reason) {
    $same(['The last installation did not finish.'], $status([], [], $installation('failed', $reason))['notes'], 'a reason nobody knows is not repeated');
}

/* Another antivirus is named exactly where Install is offered. */
$sophos = ['software' => ['Sophos Endpoint Agent'], 'software_at' => '2026-12-12 04:00:00'];
$same(['Other antivirus: Sophos Endpoint Agent'], $status($sophos)['notes'], 'another antivirus next to Install');
$same(['The last installation did not finish.', 'Other antivirus: Sophos Endpoint Agent, Microsoft Defender'],
    $status($sophos + ['defender' => ['rtp' => 1, 'sampled_at' => '2026-12-13 14:00:00']], [], $installation('failed'))['notes'], 'every one of them');
$same([], $status($sophos + ['platform' => 'macos'])['notes'], 'not without Install');
$same([], $status($sophos, ['refusal' => 'capability_missing'])['notes'], 'not next to another button');

/* Why Milepost would refuse to install. */
$noCurrent = 'Milepost has no current report for this computer.';
$tryAgain = "Couldn't check Bitdefender. Try again in a minute.";
$oldAgent = 'The Milepost agent on this computer is too old to install Bitdefender.';
$refusals = [
    'already_protected' => [$look, 'Open report', "Bitdefender is already on this computer, but this client's report does not list it. Open the report to see what to do."],
    'match_needs_answer' => [$look, 'Answer the question', $nameOnly],
    'customer_package_changed' => [$look, 'Open packages', "This client's packages changed, or two have the same name. Fix it in GravityZone, then try again."],
    'capability_missing' => [$none, 'Update Milepost agent', $oldAgent],
    'agent_version_unsupported' => [$none, 'Update Milepost agent', $oldAgent],
    'platform_not_allowed' => [$none, null, $windowsOnly],
    'customer_company_not_linked' => [$none, 'Set up client', $notConnected],
    'no_package_available' => [$none, 'Set up client', 'This client has no installation package. An admin creates one.'],
    'provider_evidence_stale' => [$unknown, 'Check now', $noCurrent],
    'provider_evidence_unknown' => [$unknown, 'Check now', $noCurrent],
    'customer_evidence_unavailable' => [$unknown, 'Check now', $noCurrent],
    'customer_gateway_unavailable' => [$unknown, 'Check now', $tryAgain],
    'customer_gateway_busy' => [$unknown, 'Check now', $tryAgain],
    'customer_gateway_slow' => [$unknown, 'Check now', $tryAgain],
    'unknown_platform' => [$unknown, 'Open computer', "Milepost doesn't know which system this computer runs."],
    'record_elsewhere' => [$look, 'Open computer', 'Bitdefender may list this computer under another client. Check its current and earlier names in Bitdefender.'],
    'record_unread' => [$unknown, 'Check now', "Milepost couldn't check this computer's earlier Bitdefender record. Try again shortly."],
];
foreach ($refusals as $code => $expected) {
    $row($expected, $status([], ['refusal' => $code]), $code);
    foreach (['protected' => ['endpoint' => $current], 'attention' => ['endpoint' => ['malware' => ['infected' => 'yes']] + $current],
        'no report' => ['report' => ['state' => 'unavailable', 'checked_at' => gmdate('c', $now)]]] as $name => $evidence) {
        $row($short($status($evidence)), $status($evidence, ['refusal' => $code]), "$code does not hide what the report says ($name)");
    }
}
// Its installation decides. Should that one be missing, nothing may offer a second one.
$row([$look, 'Watch progress', 'An earlier Bitdefender installation on this computer is still running or needs a check.'], $status([], ['refusal' => 'deployment_in_flight']), 'running, but nobody knows which');
$row([$unknown, 'Check now', $noCurrent], $status([], ['refusal' => 'something_new']), 'a refusal nobody knows offers no Install');
foreach (MP_BD_REFUSALS_WITHOUT_STATUS as $code) $row([$none, 'Install', $notListed], $status([], ['refusal' => $code]), "$code says nothing about the computer");

/* Every key in the code has its place, and only one. */
$sorted = static function (array $keys): array { sort($keys); return $keys; };
$same(true, MP_BD_COMPUTER_STATES == array_diff_key(MP_BD_COMPUTER_STATUSES, ['installing' => '']), 'the report and the list use the same words');
foreach (array_keys(MP_BD_COMPUTER_STATES) as $key) {
    $s = mp_bd_computer_status(['key' => $key, 'why' => 'Sample.', 'other_av' => [], 'may_install' => false], null, $facts);
    $same([$key, MP_BD_COMPUTER_STATUSES[$key], true], [$s['key'], $s['label'], $s['sentence'] !== ''], "the report's $key keeps its meaning");
}
$same($sorted(bd_deploy_states()), $sorted([...array_keys(MP_BD_INSTALLATION_STATUS), ...bd_deploy_terminal_states()]), 'every installation state has one place');
$same($sorted(bd_deploy_refusal_codes()), $sorted([...array_keys(MP_BD_REFUSAL_STATUS), ...MP_BD_REFUSALS_WITHOUT_STATUS]), 'every refusal has one place');
foreach ([...MP_BD_INSTALLATION_STATUS, ...MP_BD_REFUSAL_STATUS] as $key => [$place, $button, $sentence]) {
    $same([true, true, true], [isset(MP_BD_COMPUTER_STATUSES[$place]), $button === null || isset(MP_BD_COMPUTER_BUTTONS[$button]), $sentence !== ''], "$key is complete");
}

/* "Can't tell" never becomes "no Bitdefender", and never offers Install. */
$unsure = ['no report' => ['report' => ['state' => 'unavailable']], 'test data' => ['report' => ['state' => 'mock']],
    'no client' => ['report' => ['state' => 'no_client']], 'not connected' => $disconnected];
foreach ($unsure as $name => $evidence) {
    foreach (['windows', 'macos', 'unknown'] as $platform) {
        foreach ([null, 'something_new', ...bd_deploy_refusal_codes()] as $code) {
            foreach ([null, 'succeeded', 'failed', 'canceled', 'unknown'] as $last) {
                $s = $status($evidence + ['platform' => $platform], ['refusal' => $code], $last === null ? null : $installation($last));
                $same(['unknown', false], [$s['key'], $s['button'] === 'install'], "$name on $platform, refusal " . ($code ?? 'none') . ', last ' . ($last ?? 'none'));
            }
        }
    }
}
$same(['unknown', 'check_now'], [($s = mp_bd_computer_status(['key' => 'something_new'], null, $facts))['key'], $s['button']], 'an answer nobody knows is not a missing Bitdefender');
$same(['unknown', 'check_now'], [($s = mp_bd_computer_status([], null, []))['key'], $s['button']], 'and neither is no answer');

/* Where each button leads. */
$pc = ['id' => 11, 'client_id' => 6, 'os_name' => 'Windows 11 Pro'];
$card = 'agent.php?id=11&tab=actions#bitdefender-deploy';
$review = 'bitdefender.php?tab=computers&client_id=6&agent_id=11#client-installation';
$places = ['install' => $review, 'update_agent' => 'agent.php?id=11&tab=details#agent-update', 'set_up_client' => 'bitdefender.php?tab=setup&client_id=6',
    'open_packages' => 'bitdefender.php?tab=products&client_id=6', 'open_report' => $card, 'check_now' => 'bitdefender.php?tab=computers&client_id=6#check-now',
    'answer' => $review, 'open_computer' => $card, 'watch_progress' => 'bitdefender_progress_view.php?id=11', 'check_computer' => $card];
$same(array_keys(MP_BD_COMPUTER_BUTTONS), array_keys($places), 'every button has a place');
foreach ($places as $button => $url) $same($url, mp_bd_computer_button_url($button, $pc), $button);
foreach (['a Mac has no Bitdefender card' => ['os_name' => 'macOS 15'], 'without a client there is nothing on it' => ['client_id' => null]] as $name => $other) {
    $same('agent.php?id=11', mp_bd_computer_button_url('open_computer', $other + $pc), $name);
}

echo "$passed checks\nBITDEFENDER COMPUTER STATUS TESTS PASSED\n";
