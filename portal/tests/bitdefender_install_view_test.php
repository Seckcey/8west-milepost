<?php
/** What the review of one computer says, and that one click is all it asks for. No database and no Gateway. */
declare(strict_types=1);
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
require_once __DIR__ . '/../lib/bitdefender_customer_install_view.php';
require_once __DIR__ . '/../lib/bitdefender_protection_store.php';
require_once __DIR__ . '/bitdefender_form_fixture.php';
if (!function_exists('csrf_token')) { function csrf_token(): string { return str_repeat('c', 64); } }

$cases = 0;
function install_check(bool $ok, string $label): void
{
    global $cases;
    if (!$ok) throw new RuntimeException($label);
    $cases++;
}
$labels = mp_bd_workspace_module_labels();
$package = static fn(string $letter, string $name, string $removes = 'no', array $warnings = []): array => ['package_ref' => 'pkg_' . str_repeat($letter, 32), 'name' => $name,
    'modules' => ['antimalware' => 'enabled', 'firewall' => 'unknown'] + array_fill_keys(array_keys($labels), 'disabled'), 'removes_competitors' => $removes, 'warnings' => $warnings];
$standard = static fn(string $letter): array => ['standard_package' => ['package_ref' => 'pkg_' . str_repeat($letter, 32), 'why' => 'automatic']];
$page = static function (array $context = [], array $model = [], string $os = 'Microsoft Windows 11 Pro') use ($package, $standard): string {
    $model += ['clientId' => 6, 'client' => ['name' => 'North & Co'], 'installationReview' => str_repeat('a', 48), 'installationOnline' => true,
        'installationAgent' => ['id' => 11, 'client_id' => 6, 'display_name' => '<b>Desk</b>', 'hostname' => 'DESK', 'os_name' => $os],
        'installationContext' => $context + ['eligibility' => ['ok' => true], 'may_request' => true, 'is_admin' => true, 'may_review_client' => true, 'deployment' => null, 'provider_endpoint' => null,
            'packages' => [$package('a', 'North - Windows')], 'protection' => ['other_av' => []], 'customer' => ['client_id' => 6]] + $standard('a')];
    ob_start();
    bd_customer_install_render($model);
    return (string)ob_get_clean();
};
$radios = static function (string $html): array {
    preg_match_all('/<input type="radio" name="package_ref" value="pkg_(.)[^"]+" required( checked)?>/', $html, $found, PREG_SET_ORDER);
    return array_map(static fn(array $box): bool => isset($box[2]), array_column($found, null, 1));
};
/** The part someone sees without opening anything, and the folded part. */
$parts = static function (string $html): array {
    install_check(preg_match('~^(.*)<details class="bd-install-details"><summary>Details(?:, and replacing an old computer)?</summary>(.*?)</details>(.*)$~s', $html, $found) === 1, 'one closed fold');
    return [$found[1] . $found[3], $found[2]];
};

/** All of them are there, one after the other. */
$inOrder = static function (string $html, string ...$texts): bool {
    $from = 0;
    foreach ($texts as $text) {
        $at = strpos($html, $text, $from);
        if ($at === false) return false;
        $from = $at + strlen($text);
    }
    return true;
};

// The usual computer: one package, one button.
$html = $page();
[$seen, $folded] = $parts($html);
install_check(str_contains($seen, '<h2>Install Bitdefender on &lt;b&gt;Desk&lt;/b&gt;</h2>') && str_contains($seen, '<p>North &amp; Co · Microsoft Windows 11 Pro</p>'), 'which computer, of which client');
install_check(bd_test_button_confirms($html, 'install_computer', 'Install on <b>Desk</b>') && substr_count($html, '<form') === 1, 'one button is the whole confirmation');
$form = bd_test_form($html, 'install_computer')['fields'];
install_check([$form['package_ref'], $form['review_token'], $form['csrf']] === ['pkg_' . str_repeat('a', 32), str_repeat('a', 48), str_repeat('c', 64)] && $radios($html) === [],
    'the standard package is chosen already, and the form sends this review');
install_check(str_contains($seen, 'Package: <strong>North - Windows</strong>') && str_contains($seen, 'Parts that are on: Antimalware. Not confirmed: Firewall. All other parts are off. It does not remove other antivirus'), 'the package and what it does');
install_check(str_contains($seen, '<p>Pressing the button starts the installation. Milepost does not ask again. It takes up to 30 minutes and the computer may need a restart. Press within 15 minutes, or open this review again.</p>') && !str_contains($seen, 'This review is valid'), 'what the button does, how long it takes, and how long there is to decide');
install_check($inOrder($seen, 'class="btn-primary">Install on &lt;b&gt;Desk&lt;/b&gt;</button>', '<a href="' . e(mp_bd_workspace_url('computers', 6)) . '">Back to the list</a>') && str_contains($html, '<summary>Details</summary>'), 'and the way back without installing');
foreach (['offline', 'Windows server', 'already has', 'included protection', 'Watch progress'] as $rare) install_check(!str_contains($seen, $rare), "nothing about '$rare' when there is nothing to say");
foreach (['receipt', 'Provider', 'exact', 'Competing', 'enrollment', 'modules', 'Confirm installation'] as $old) install_check(!str_contains($html, $old), "no '$old'");
install_check(str_contains($folded, '<dt>License</dt>') && str_contains($folded, '<dt>Last installation from Milepost</dt><dd>None</dd>') && str_contains($folded, 'No report for this computer')
    && str_contains($folded, 'usually within a minute') && !str_contains($folded, '<form'), 'the rest is there for whoever looks for it');
install_check(str_contains($html, 'data-bd-install-form="11"') && preg_match('/data-bd-since="\d+"/', $html) === 1, 'the progress window belongs to this computer');

// The package, when there is more to say.
$two = ['packages' => [$package('a', 'By <hand>', 'yes'), $package('b', 'North - Windows', 'unknown', ['sample_warning'])]];
$html = $page($two + $standard('b'));
install_check($radios($html) === ['a' => false, 'b' => true] && str_contains($html, '<strong>North - Windows</strong> (standard)') && substr_count($html, '(standard)') === 1
    && !str_contains($html, 'Package: <strong>') && !str_contains($html, 'type="hidden" name="package_ref"'), 'several packages are a choice in sight, with the standard one chosen');
install_check(str_contains($html, 'By &lt;hand&gt;') && str_contains($html, 'It removes other antivirus.') && str_contains($html, 'Bitdefender has not confirmed whether it removes other antivirus.')
    && str_contains($html, e(bd_deploy_warning_text('sample_warning'))), 'each says what it does, with its warnings');
install_check($radios($page(['standard_package' => null] + $two)) === ['a' => false, 'b' => false], 'without a standard one the person picks');
$html = $page(['standard_package' => null]);
install_check($radios($html) === ['a' => false] && !str_contains($html, 'type="hidden" name="package_ref"'), 'even from a single one');
install_check(str_contains($page(['package_preparing' => true]), e(MP_BD_EDR_PREPARING)), 'a replacement that is being made is announced');
// Every part is on, not confirmed or off, and none of the three reads like another.
$all = static fn(string $state): array => array_fill_keys(array_keys($labels), $state);
foreach (['Bitdefender has not confirmed which parts are on.' => $all('unknown'), 'Every part of this package is off.' => $all('disabled'),
    'Parts that are on: ' . implode(', ', $labels) . '.' => $all('enabled'),
    'Parts that are on: Antimalware. All other parts are off.' => ['antimalware' => 'enabled'] + $all('disabled'),
    'Parts that are on: Antimalware. Not confirmed: ' . implode(', ', array_diff($labels, ['Antimalware'])) . '.' => ['antimalware' => 'enabled'] + $all('unknown'),
    'Bitdefender has not confirmed which parts are on. Not confirmed: Firewall. All other parts are off.' => ['firewall' => 'unknown'] + $all('disabled')] as $text => $modules) {
    install_check(str_contains($page(['packages' => [['modules' => $modules] + $package('a', 'North - Windows')]]), '<p class="bd-help">' . e($text) . ' It does not remove'), "parts: $text");
}

// Another antivirus on this computer.
$sophos = ['protection' => ['other_av' => ['Sophos <1>', 'Microsoft Defender', 'Avast']]];
/** In sight without opening anything, and before the button that installs. */
$before = static function (string $html, string $text) use ($parts, $inOrder): bool {
    [$seen] = $parts($html);
    return $inOrder($seen, $text, '>Install on &lt;b&gt;Desk&lt;/b&gt;</button>');
};
// One package: the notice says what it does to them, and the line below does not say it again. Several: each says it.
foreach (['no' => ['This package does not remove them, and that may stop the installation.', 'It does not remove'], 'yes' => ['This package removes them.', 'It removes'],
    'unknown' => ['Bitdefender has not confirmed whether this package removes them.', 'whether it removes']] as $removes => [$answer, $twice]) {
    foreach ([$standard('a'), ['standard_package' => null]] as $chosen) {
        $html = $page($sophos + ['packages' => [$package('a', 'North - Windows', $removes, ['sample_warning'])]] + $chosen);
        install_check($before($html, 'data-bd-other-av><strong>This computer already has Sophos &lt;1&gt; and Avast.</strong> ' . $answer . '</p>')
            && $before($html, 'All other parts are off. ' . e(bd_deploy_warning_text('sample_warning'))) && !str_contains($html, $twice), "it is named, with what the only package does to it: $removes");
    }
}
install_check($before($page(['protection' => ['other_av' => ['Avast']]]), 'already has Avast.</strong> This package does not remove it, and'), 'a single one');
$html = $page($sophos + $two + $standard('b'));
install_check($before($html, 'already has Sophos &lt;1&gt; and Avast.</strong> Each package below says what happens to them.') && $before($html, 'It removes Sophos &lt;1&gt; and Avast.')
    && $before($html, 'Bitdefender has not confirmed whether it removes Sophos &lt;1&gt; and Avast.'), 'several packages to choose from');
install_check(!str_contains($page(['protection' => ['other_av' => ['Microsoft Defender']]]), 'data-bd-other-av'), 'Windows turns Microsoft Defender off by itself');

// A computer that is away, a server, and a client with 8 West ID.
$html = $page(model: ['installationOnline' => false]);
install_check($before($html, '<p>This computer is offline. The installation starts when it is back.</p>') && $before($html, '<p>Installing takes up to 30 minutes and may need a restart. This review is valid for 15 minutes.</p>')
    && !str_contains($html, 'Pressing the button starts'), 'an installation can wait for a computer, so the button does not start it');
$html = $page(os: 'Microsoft Windows Server 2022 Standard');
$server = '<strong>This is a Windows server.</strong> Installing on a server from Milepost has not been tested yet. Do not install on a domain controller.';
install_check($before($html, $server) && bd_test_button_confirms($html, 'install_computer', 'Install on <b>Desk</b>'), 'a server says what was never tested');
[$seen] = $parts($page(model: ['basis' => 'staff_direct']));
install_check(preg_match('~<p role="note"[^>]* data-bd-basis="staff_direct">[^<]+</p>\s*<button~', $seen) === 1, 'a staff installation says so right above its button');

// An open question comes first. Until someone has answered it there is nothing to press, also not for a replacement recorded before.
$question = static fn(?string $answer): array => ['match_question' => [['endpoint_ref' => 'ep_first', 'name' => 'Front <desk>', 'fqdn' => '', 'last_seen_at' => null, 'answer' => $answer]]];
$waiting = ['installationReplacement' => ['enabled' => true, 'candidates' => [], 'step' => ['state' => 'proposed', 'step_ref' => str_repeat('6', 32), 'package' => $package('b', 'By <hand>')]]];
[$seen, $folded] = $parts($page(['eligibility' => ['ok' => false, 'reason' => 'match_needs_answer'], 'may_request' => false, 'protection' => ['other_av' => [], 'name_only' => true]] + $question(null), ['installationReview' => null] + $waiting));
install_check(str_contains($seen, 'Is this the same computer?') && str_contains($seen, '<strong>Front &lt;desk&gt;</strong>') && str_contains($seen, 'value="same_computer"') && str_contains($seen, 'value="old_record"')
    && !str_contains($folded, 'Is this the same computer?'), 'the question is in sight');
foreach (['>Install on ', 'install_computer', '>Install replacement on ', 'Next is step', 'replacement_install', 'review_token'] as $early) {
    install_check(!str_contains($seen . $folded, $early), "no '$early' until it is answered");
}
install_check(str_contains($seen, 'Replacement recorded. Not installed yet.'), 'the replacement still says where it stands');
install_check(substr_count($folded, '<dd>Not linked to this computer yet</dd>') === 2, 'its report is not this computer\'s own yet');
$html = $page($question('old_record'));
install_check($before($html, 'Your team answered: <strong>an old record</strong>.') && $before($html, 'name="decision" value="same_computer">It is this computer</button>')
    && !str_contains($html, 'value="old_record"'), 'an answered one can still be changed, above the button');

// No installation now: only the reason, and what to do.
$refused = static fn(string $reason, array $more = []): string => $page($more + ['eligibility' => ['ok' => false, 'reason' => $reason], 'may_request' => false,
    'protection' => ['other_av' => ['Avast']]], ['installationReview' => null]);
$record = ['protection_state' => 'agent_current', 'license_state' => 'active', 'detail_state' => 'complete'];
[$seen, $folded] = $parts($refused('already_protected', ['protection' => ['other_av' => ['Avast'], 'record' => $record]]));
install_check(str_contains($seen, e(bd_deploy_reason_text('already_protected'))), 'why not');
foreach (['<form', 'Package:', 'data-bd-other-av', '30 minutes', 'Watch progress'] as $needless) install_check(!str_contains($seen, $needless), "a refused installation shows no '$needless'");
install_check(str_contains($folded, e(mp_security_gateway_protection_label('agent_current'))) && !str_contains($folded, 'usually within a minute'), 'and its report below');
// What Bitdefender says about a computer does not depend on Milepost having installed it.
$facts = static fn(array $context): array => preg_match('~<dt>License</dt><dd>([^<]*)</dd>.*?<dt>Bitdefender\'s report</dt><dd>([^<]*)</dd>~s', $refused('already_protected', $context), $found) === 1 ? [$found[1], $found[2]] : [];
install_check($facts(['protection' => ['other_av' => [], 'record' => $record]]) === ['Active', 'Security software current'], 'a record someone linked, without any installation from Milepost');
install_check($facts(['protection' => ['other_av' => [], 'record' => $record], 'provider_endpoint' => ['protection_state' => 'stale', 'license_state' => 'expired', 'detail_state' => 'complete']])
    === ['Active', 'Security software current'], 'the current record counts, not the one of an earlier installation');
install_check($facts([]) === ['No report for this computer', 'No report for this computer'], 'the client was read, and this computer is not in it');
install_check($facts(['customer' => null]) === ['Not known right now', 'Not known right now'], 'nobody could read the client');
// The record of the last installation can be one that only has the same name, or one that staff called old. It never counts as this computer's.
foreach (['Not linked to this computer yet' => ['protection' => ['other_av' => [], 'name_only' => true]], 'No report for this computer' => [], 'Not known right now' => ['customer' => null]] as $says => $context) {
    install_check($facts($context + ['provider_endpoint' => $record]) === [$says, $says], "a record that nothing ties to this computer: $says");
}
$open = $refused('deployment_in_flight', ['deployment' => ['id' => 5, 'state' => 'installing', 'package_name' => 'North - Windows']]);
[$seen, $folded] = $parts($open);
install_check(preg_match('~<a class="btn-ghost" target="mp-bd-progress-11" rel="noopener"\s+href="bitdefender_progress_view\.php\?id=11">Watch progress</a>~', $seen) === 1, 'a running one can be watched');
install_check(str_contains($folded, e(bd_deploy_state_text('installing'))) && str_contains($folded, 'href="agent.php?id=11&amp;tab=actions#bitdefender-deploy"'), 'its history is on the computer page');
install_check(!str_contains($refused('already_protected', ['deployment' => ['id' => 5, 'state' => 'succeeded', 'package_name' => 'A']]), 'Watch progress'), 'a finished one cannot');
install_check(str_contains($page(['may_request' => false]), 'An admin or technician must'), 'and who may install');
$html = $page(model: ['installationContext' => null]);
install_check(str_contains($html, 'Installing from Milepost is not set up yet.') && !str_contains($html, '<details'), 'nothing to install from');

// Moving a customer's included protection: rare, so it is folded until someone has started it.
$replacement = static fn(?array $step): array => ['installationReplacement' => ['enabled' => true, 'step' => $step, 'candidates' => [['agent_id' => 12, 'name' => 'Old desk']]]];
[$seen, $folded] = $parts($page(model: $replacement(null)));
install_check(str_contains($folded, 'value="replacement_propose"') && !str_contains($seen, 'client-replacement'), 'offered under Details');
// Its fold says so, but only where one can be recorded.
$foldSays = static fn(string $html): bool => str_contains($html, '<summary>Details, and replacing an old computer</summary>');
install_check($foldSays($page(model: $replacement(null))), 'the fold names it');
foreach (['no review' => $page(model: ['installationReview' => null] + $replacement(null)), 'not allowed' => $page(['may_request' => false], $replacement(null)),
    'switched off' => $page(model: ['installationReplacement' => ['enabled' => false, 'step' => null, 'candidates' => []]]), 'recorded already' => $page(model: $replacement(['state' => 'prepared', 'step_ref' => str_repeat('6', 32)])),
    'no computer to replace' => $page(model: ['installationReplacement' => ['enabled' => true, 'step' => null, 'candidates' => []]])] as $without => $html) {
    install_check(!$foldSays($html) && str_contains($html, '<summary>Details</summary>'), "$without: nothing about it on the fold");
}
[$seen, $folded] = $parts($page(model: $replacement(['state' => 'prepared', 'step_ref' => str_repeat('6', 32)])));
install_check(str_contains($seen, 'value="replacement_install"') && !str_contains($folded, 'client-replacement'), 'and in sight once it is recorded');
// It installs the package that was recorded with it. That one can differ from the one chosen for an ordinary installation.
$byHand = $package('b', 'By <hand>', 'yes', ['sample_warning']);
$waits = ['state' => 'proposed', 'step_ref' => str_repeat('6', 32), 'package' => $byHand, 'refusal' => null];
$recorded = $replacement($waits);
[$seen] = $parts($page($sophos + ['packages' => [$package('a', 'North - Windows'), $byHand]], $recorded));
install_check(preg_match('~<form(?:(?!</form>).)*value="replacement_install"(?:(?!</form>).)*</form>~s', $seen, $found) === 1, 'the form of the replacement');
$button = strpos($found[0], '>Install replacement on &lt;b&gt;Desk&lt;/b&gt;</button>');
foreach (['By &lt;hand&gt;', 'This computer already has Sophos &lt;1&gt; and Avast.</strong> This package removes them.', e(bd_deploy_warning_text('sample_warning'))] as $text) {
    install_check(str_contains($found[0], $text) && strpos($found[0], $text) < $button, "before its button: $text");
}
install_check(!str_contains($found[0], 'North - Windows') && !str_contains($found[0], 'does not remove') && !str_contains($found[0], 'It removes'), 'nothing of the other package');
install_check(str_contains($seen, 'value="install_computer"') && str_contains($seen, 'It does not remove Sophos'), 'the ordinary installation keeps its own');
// The page names the old computer. Whoever recorded the wrong one finds the same form again, folded, until the installation has started.
$named = static fn(array $step = []): array => $replacement($step + ['from_agent_id' => 12, 'from_name' => 'Old <desk>'] + $waits);
$html = $page(model: $named());
[$seen] = $parts($html);
install_check($inOrder($seen, 'Recorded: &lt;b&gt;Desk&lt;/b&gt; replaces Old &lt;desk&gt;. Nothing is installed yet. Next is step 3.', 'first checks with Bitdefender that Old &lt;desk&gt; is free.', 'Install replacement on &lt;b&gt;Desk&lt;/b&gt;</button>', '<summary>Choose another old computer or package</summary>',
    'Recording it again replaces this record.', 'Record replacement</button>'), 'which computer it moves from, and how to correct it');
install_check(!str_contains($html, 'Old computer: <strong>') && !str_contains($html, 'Not installed yet.'), 'said once');
install_check(preg_match('~<details class="bd-install-details"><summary>Choose another old computer or package</summary>((?:(?!</details>).)*)</details>~s', $seen, $found) === 1
    && bd_test_button_confirms($found[1], 'replacement_propose', 'Record replacement') && !str_contains($found[1], 'replacement_install')
    && bd_test_button_confirms($html, 'replacement_install', 'Install replacement on <b>Desk</b>'), 'folded, with a form of its own');
foreach (['job_created', 'completed'] as $state) {
    $html = $page(model: $named(['state' => $state]));
    install_check(str_contains($html, 'Old computer: <strong>Old &lt;desk&gt;</strong>') && !str_contains($html, 'replacement_propose'), "$state: named, and no longer to be corrected");
}
// Another computer was chosen meanwhile. If it was this one after all, the same form is here again, in the open.
$html = $page(model: $named(['state' => 'withdrawn']));
install_check($inOrder($html, 'This replacement was withdrawn by a newer one. Nothing was installed for it. If this is the right computer after all, record it again.', 'Old computer: <strong>Old &lt;desk&gt;</strong>', 'Record replacement</button>')
    && bd_test_button_confirms($html, 'replacement_propose', 'Record replacement') && !str_contains($html, 'Choose another old computer or package') && !str_contains($html, 'replacement_install'),
    'withdrawn: it can be recorded again, and not installed');
$html = $page(model: ['installationReplacement' => ['candidates' => [['agent_id' => 14, 'name' => 'Other desk']]] + $named(['state' => 'withdrawn'])['installationReplacement']]);
install_check(str_contains($html, 'Record replacement</button>') && !str_contains($html, 'record it again'), 'its old computer is being replaced elsewhere: only another one can be chosen');
// Its installation failed for certain. The page says so instead of offering to finish it.
$html = $page(model: $named(['state' => 'failed']));
install_check($inOrder($html, 'The installation on &lt;b&gt;Desk&lt;/b&gt; failed or was canceled, so it did not move the included protection. You can record the replacement again.', 'Recorded last time: <strong>Old &lt;desk&gt;</strong>', 'Record replacement</button>')
    && bd_test_button_confirms($html, 'replacement_propose', 'Record replacement') && !str_contains($html, 'replacement_finalize') && !str_contains($html, 'replacement_install'),
    'failed: it can be recorded again, and neither finished nor installed');
$html = $page(model: ['installationReplacement' => ['candidates' => [['agent_id' => 14, 'name' => 'Other desk']]] + $named(['state' => 'failed'])['installationReplacement']]);
install_check(str_contains($html, 'so it did not move the included protection. Old &lt;desk&gt; can&#039;t be recorded again: its included protection has moved to another computer, or is moving there now. Record another old computer only if &lt;b&gt;Desk&lt;/b&gt; replaces that one.')
    && str_contains($html, 'Record replacement</button>') && !str_contains($html, 'You can record'), 'failed, and its old computer is not offered any more: it says why');
foreach (['proposed', 'withdrawn', 'failed'] as $state) {
    foreach (['no review' => ['installationReview' => null], 'no computer to replace' => ['installationReplacement' => ['candidates' => []] + $named(['state' => $state])['installationReplacement']],
        'switched off' => ['installationReplacement' => ['enabled' => false] + $named(['state' => $state])['installationReplacement']]] as $without => $model) {
        $html = $page(model: $model + $named(['state' => $state]));
        install_check(!str_contains($html, 'replacement_propose') && !str_contains($html, 'record it again') && !str_contains($html, 'You can record') && !str_contains($html, 'recorded again'), "$state, $without: no form that can only be refused");
    }
}
install_check(!str_contains($page(model: $recorded), 'Old computer:'), 'nothing about an old computer that is not known any more');
// The order of the work, and one primary button. What can go on now stands above the ordinary form, anything else below it.
$primary = static fn(string $html): array => preg_match_all('~<button type="submit" class="btn-primary">([^<]*)</button>~', $html, $all) ? array_map(html_entity_decode(...), $all[1]) : [];
$html = $page(model: $named());
install_check($inOrder($html, 'id="client-replacement"', 'takes the place of a computer', '<ol class="bd-help">', 'remove Bitdefender yourself', 'record which computer', 'whoever recorded it presses Install replacement. That is possible for 15 minutes, counted from when the page to record it was opened. If they are over, or the installation failed, record the same computer again.',
    'press Finish replacement', '</ol>', 'value="replacement_install"', '</section>', 'value="install_computer"', 'class="btn-ghost">Install on '), 'four steps, then the replacement, then the ordinary installation');
install_check($primary($html) === ['Install replacement on <b>Desk</b>'] && str_contains($html, 'class="btn-ghost">Record replacement</button>'), 'one primary button');
// The numbered steps. The words of today stay exactly as they are until Milepost can uninstall and move the place afterwards.
$stepsOf = static fn(string $html): array => preg_match('~<ol class="bd-help">(.*?)</ol>~s', $html, $list) === 1 && preg_match_all('~<li>(.*?)</li>~s', $list[1], $all) ? $all[1] : [];
$byHandFirst = ["On the old computer: remove Bitdefender yourself. Milepost can't uninstall it. Wait until Bitdefender no longer shows it installed or licensed there.",
    'Here: record which computer &lt;b&gt;Desk&lt;/b&gt; replaces. That installs nothing.',
    'Here: whoever recorded it presses Install replacement. That is possible for 15 minutes, counted from when the page to record it was opened. If they are over, or the installation failed, record the same computer again. Milepost first checks with Bitdefender that the old computer is free, then installs Bitdefender on &lt;b&gt;Desk&lt;/b&gt;.',
    'Here: when &lt;b&gt;Desk&lt;/b&gt; shows Protected, press Finish replacement. Only then does the included protection belong to &lt;b&gt;Desk&lt;/b&gt;.'];
$allowed = ['customer_uninstall_enabled' => true, 'customer_uninstall_moves_enabled' => true];
foreach (['neither switch' => [], 'only the uninstall' => ['customer_uninstall_enabled' => true], 'only the move' => ['customer_uninstall_moves_enabled' => true],
    'an uninstall that is not literally true' => ['customer_uninstall_enabled' => 1] + $allowed, 'a move that is not literally true' => ['customer_uninstall_moves_enabled' => 'true'] + $allowed] as $which => $switches) {
    $GLOBALS['CONFIG']['security_gateway'] = $switches;
    foreach ([$replacement(null), $named(), $named(['state' => 'failed'])] as $model) {
        $html = $page(model: $model);
        install_check($stepsOf($html) === $byHandFirst && !str_contains($html, 'bitdefender_agent.php') && !str_contains($html, 'Next is step 2'), "$which: the words of today");
    }
    install_check(str_contains($page(model: $named()), 'Next is step 3.'), "$which: and the number of today");
}
$GLOBALS['CONFIG']['security_gateway'] = $allowed;
$link = '<a href="bitdefender_agent.php?id=12">Uninstall Bitdefender from Old &lt;desk&gt;</a>.';
$later = 'On the old computer: uninstall Bitdefender. The link to its page appears here once the replacement is recorded.';
$steps = $stepsOf($page(model: $replacement(null)));
install_check(count($steps) === 4 && $steps[0] === $byHandFirst[1] && str_starts_with($steps[1], $later) && $steps[3] === $byHandFirst[3] && !str_contains(implode('', $steps), '<a '), 'uninstalling from here: recording comes first, and there is no link before it');
install_check(str_contains($steps[2], 'A record lasts 15 minutes, counted from when the page to record it was opened. If they are over, or the installation failed, record the same computer again.'), 'the 15 minutes can be had again');
foreach (['proposed', 'prepared', 'failed'] as $state) {
    $html = $page(model: $named(['state' => $state]));
    $steps = $stepsOf($html);
    install_check($steps[0] === $byHandFirst[1] && str_starts_with($steps[1], $link) && !str_contains($html, $later), "$state: then the link to the recorded old computer");
    install_check(str_contains($html, 'Nothing is installed yet. Next is step 2.') === ($state !== 'failed') && !str_contains($html, 'Next is step 3'), "$state: which step is next");
}
install_check(str_starts_with($stepsOf($page(model: $named(['refusal' => 'replacement_expired'])))[1], $link), 'the record may have run out meanwhile');
foreach (['installing on the new one' => $named(['state' => 'job_created']), 'finished' => $named(['state' => 'completed']), 'withdrawn' => $named(['state' => 'withdrawn']), 'no longer known' => $named(['from_name' => null]),
    'switched off' => ['installationReplacement' => ['enabled' => false] + $named()['installationReplacement']],
    'failed, and moving elsewhere' => ['installationReplacement' => ['candidates' => [['agent_id' => 14, 'name' => 'Other desk']]] + $named(['state' => 'failed'])['installationReplacement']]] as $which => $model) {
    install_check(!str_contains($page(model: $model), 'bitdefender_agent.php'), "$which: no link that can only be refused");
}
$html = $page(['is_admin' => false], $named());
install_check(str_starts_with($stepsOf($html)[1], 'Ask an administrator to uninstall Bitdefender from Old &lt;desk&gt; in Milepost.') && !str_contains($html, 'bitdefender_agent.php'), 'a technician gets no link to a page they can not open');
unset($GLOBALS['CONFIG']['security_gateway']);
$finish = $page(model: $named(['state' => 'job_created']));
install_check($inOrder($finish, 'This moves the client\'s included protection from Old &lt;desk&gt; to &lt;b&gt;Desk&lt;/b&gt;. Milepost checks first that &lt;b&gt;Desk&lt;/b&gt; is protected.', 'Finish replacement</button>', 'value="install_computer"')
    && $primary($finish) === ['Finish replacement'], 'the same for one to finish, which says what it does');
foreach (['completed', 'withdrawn', 'failed'] as $state) {
    $html = $page(model: $named(['state' => $state]));
    install_check($inOrder($html, 'value="install_computer"', 'id="client-replacement"') && $primary($html) === ['Install on <b>Desk</b>'], "$state: the ordinary installation comes first");
}
install_check(str_contains($page(model: $named(['state' => 'completed'])), 'Replacement finished. The client&#039;s included protection now belongs to &lt;b&gt;Desk&lt;/b&gt;.'), 'who has it now');
// "Being installed" only while it is. A restart, a check by a person or a failed installation is something else.
foreach (['authorized' => true, 'installing' => true, 'awaiting_enrollment' => true, 'reboot_required' => false, 'pending_verification' => false, 'failed' => false, 'succeeded' => false] as $state => $runs) {
    $html = $page(['eligibility' => ['ok' => false, 'reason' => $runs ? 'deployment_in_flight' : 'already_protected'], 'may_request' => false, 'deployment' => ['id' => 5, 'state' => $state, 'package_name' => 'A']],
        ['installationReview' => null] + $named(['state' => 'job_created']));
    install_check(str_contains($html, 'Bitdefender is being installed on &lt;b&gt;Desk&lt;/b&gt;. Next is step 4. Until then the included protection has not moved.') === $runs
        && str_contains($html, 'Installation started for the moved protection. Finish the replacement once this computer is protected.') === !$runs && $primary($html) === ['Finish replacement'], "an installation that is $state");
}
$html = $page(model: $recorded);
install_check(str_contains($html, 'Replacement recorded. Not installed yet.') && str_contains($html, 'first checks with Bitdefender that the old computer is free.'), 'an old computer without a name is not invented');
// The packages to record it with.
$offer = static fn(array $context, array $model): string => preg_match('~<form(?:(?!</form>).)*value="replacement_propose"(?:(?!</form>).)*</form>~s', $page($context, $model), $form) === 1 ? $form[0] : '';
$both = ['packages' => [$package('a', 'North - Windows'), $byHand]];
$form = $offer($both + ['current_package_name' => 'North - Windows'], $replacement(null));
install_check($radios($form) === ['a' => true, 'b' => false] && str_contains($form, '<legend>Package to install on &lt;b&gt;Desk&lt;/b&gt;</legend>') && str_contains($form, '<strong>North - Windows</strong> (standard)')
    && str_contains($form, 'It does not remove other antivirus') && str_contains($form, 'It removes other antivirus.') && substr_count($form, '(standard)') === 1, 'each with what it does, the current one ticked');
install_check($radios($offer($both, $replacement(null))) === ['a' => false, 'b' => false], 'without a current one the person picks');
install_check($radios($offer($both + ['current_package_name' => 'North - Windows'], $named())) === ['a' => false, 'b' => true], 'a correction starts from the recorded package');
install_check($radios($offer(['packages' => [$package('a', 'North - Windows'), $package('d', 'New')], 'current_package_name' => 'North - Windows'], $named())) === ['a' => true, 'd' => false], 'or from the current one when it is no longer offered');
$form = $offer([], $replacement(null));
install_check($radios($form) === [] && str_contains($form, '<input type="hidden" name="package_ref" value="pkg_' . str_repeat('a', 32) . '">') && str_contains($form, 'Package: <strong>North - Windows</strong>'), 'the only package is no question');
install_check($radios($offer(['standard_package' => null], $replacement(null))) === ['a' => false], 'unless it is not the standard one');
// The same review stands behind both, so a computer that cannot be installed now has neither button. The reason comes before the replacement.
$os = 'Microsoft Windows Server 2022 Standard';
install_check(str_contains($page([], $recorded, $os), $server), 'a server warns when something can be installed on it');
foreach (['no_package_available', 'match_needs_answer', 'deployment_in_flight', 'already_protected'] as $reason) {
    $html = $page(['eligibility' => ['ok' => false, 'reason' => $reason], 'may_request' => false], ['installationReview' => null] + $recorded, $os);
    [$seen, $folded] = $parts($html);
    install_check(!str_contains($html, 'replacement_install') && !str_contains($html, 'Install replacement on') && !str_contains($html, 'Next is step') && !str_contains($html, $server), "$reason: nothing is installed for the replacement either");
    install_check($inOrder($seen, e(bd_deploy_reason_text($reason)), 'Replacement recorded. Not installed yet.'), "$reason: and why");
}
// What stops only the recorded one is said before anyone presses, and it can be recorded again there.
foreach (['replacement_other_requester', 'replacement_expired', 'customer_package_changed', 'review_changed'] as $reason) {
    $stopped = $replacement(['refusal' => $reason] + $waits);
    $why = e(mp_cprp_reason_text($reason));
    $html = $page(model: $stopped);
    [$seen, $folded] = $parts($html);
    install_check($inOrder($seen, 'Replacement recorded. Not installed yet.', $why, 'Record it again to go on. That replaces the earlier record.', 'Record replacement</button>') && !str_contains($folded, 'client-replacement'), "$reason: why, and how to go on");
    install_check(!str_contains($html, 'replacement_install') && !str_contains($html, 'Install replacement on') && !str_contains($html, 'Next is step') && bd_test_button_confirms($html, 'replacement_propose', 'Record replacement')
        && str_contains($seen, '<option value="12">Old desk</option>'), "$reason: no button that can only be refused");
    install_check(bd_test_button_confirms($html, 'install_computer', 'Install on <b>Desk</b>') && $primary($html) === ['Install on <b>Desk</b>'], "$reason: any other installation is not touched by it");
    foreach (['no review' => $page(model: ['installationReview' => null] + $stopped), 'no computer to replace' => $page(model: ['installationReplacement' => ['candidates' => []] + $stopped['installationReplacement']])] as $without => $html) {
        install_check(str_contains($html, $why) && !str_contains($html, 'Record it again') && !str_contains($html, 'replacement_propose'), "$reason, $without: only why");
    }
}
$html = $page(['eligibility' => ['ok' => false, 'reason' => 'no_package_available'], 'may_request' => false], ['installationReview' => null] + $stopped);
install_check(!str_contains($html, $why) && !str_contains($html, 'replacement_propose'), 'one reason is enough on a computer that can receive nothing now');

// What the last try said comes first.
$html = $page(model: ['installationFlash' => ['err', 'Nothing <was> installed.']]);
install_check(preg_match('~^\s*<section id="client-installation" class="bd-package">\s*<p role="alert" class="alert">Nothing &lt;was&gt; installed\.</p>~', $html) === 1, 'an error stands above everything');
echo "BITDEFENDER INSTALL VIEW TESTS PASSED ($cases checks)\n";
