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
        'installationContext' => $context + ['eligibility' => ['ok' => true], 'may_request' => true, 'may_review_client' => true, 'deployment' => null, 'provider_endpoint' => null,
            'packages' => [$package('a', 'North - Windows')], 'protection' => ['other_av' => []]] + $standard('a')];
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
    install_check(preg_match('~^(.*)<details class="bd-install-details"><summary>Details</summary>(.*?)</details>(.*)$~s', $html, $found) === 1, 'one closed fold');
    return [$found[1] . $found[3], $found[2]];
};

// The usual computer: one package, one button.
$html = $page();
[$seen, $folded] = $parts($html);
install_check(str_contains($seen, '<h2>Install Bitdefender on &lt;b&gt;Desk&lt;/b&gt;</h2>') && str_contains($seen, '<p>North &amp; Co · Microsoft Windows 11 Pro</p>'), 'which computer, of which client');
install_check(bd_test_button_confirms($html, 'install_computer', 'Install Bitdefender') && substr_count($html, '<form') === 1, 'one button is the whole confirmation');
$form = bd_test_form($html, 'install_computer')['fields'];
install_check([$form['package_ref'], $form['review_token'], $form['csrf']] === ['pkg_' . str_repeat('a', 32), str_repeat('a', 48), str_repeat('c', 64)] && $radios($html) === [],
    'the standard package is chosen already, and the form sends this review');
install_check(str_contains($seen, 'Package: <strong>North - Windows</strong>') && str_contains($seen, 'Parts that are on: ' . e($labels['antimalware']) . '. It does not remove other antivirus'), 'the package and what it does');
install_check(str_contains($seen, '<p>Installing takes up to 30 minutes and may need a restart. This review is valid for 15 minutes.</p>'), 'how long it takes, and how long there is to decide');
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
$silent = $package('a', 'North - Windows');
$silent['modules'] = array_fill_keys(array_keys($silent['modules']), 'unknown');
install_check(str_contains($page(['packages' => [$silent]]), 'Bitdefender has not confirmed which parts are on. It does not remove'), 'no empty list of parts');

// Another antivirus on this computer.
$html = $page(['protection' => ['other_av' => ['Sophos <1>', 'Microsoft Defender', 'Avast']]]);
install_check(preg_match('~data-bd-other-av><strong>This computer already has Sophos &lt;1&gt; and Avast\.</strong>~', $html) === 1
    && str_contains($html, 'It does not remove Sophos &lt;1&gt; and Avast, which may stop the installation.'), 'it is named, with what this package does to it');
install_check(!str_contains($page(['protection' => ['other_av' => ['Microsoft Defender']]]), 'data-bd-other-av'), 'Windows turns Microsoft Defender off by itself');

// A computer that is away, a server, and a client with 8 West ID.
install_check(str_contains($page(model: ['installationOnline' => false]), '<p>This computer is offline. The installation starts when it is back.</p>'), 'an installation can wait for a computer');
$html = $page(os: 'Microsoft Windows Server 2022 Standard');
install_check(str_contains($html, '<strong>This is a Windows server.</strong> Installing on a server from Milepost has not been tested yet. Do not install on a domain controller.')
    && bd_test_button_confirms($html, 'install_computer', 'Install Bitdefender'), 'a server says what was never tested');
[$seen] = $parts($page(model: ['basis' => 'staff_direct']));
install_check(preg_match('~<p role="note"[^>]* data-bd-basis="staff_direct">[^<]+</p>\s*<button~', $seen) === 1, 'a staff installation says so right above its button');

// No installation now: only the reason, and what to do.
$refused = static fn(string $reason, array $more = []): string => $page(['eligibility' => ['ok' => false, 'reason' => $reason], 'may_request' => false,
    'protection' => ['other_av' => ['Avast']]] + $more, ['installationReview' => null]);
[$seen, $folded] = $parts($refused('already_protected', ['provider_endpoint' => ['protection_state' => 'agent_current', 'license_state' => 'active']]));
install_check(str_contains($seen, e(bd_deploy_reason_text('already_protected'))), 'why not');
foreach (['<form', 'Package:', 'data-bd-other-av', '30 minutes', 'Watch progress'] as $needless) install_check(!str_contains($seen, $needless), "a refused installation shows no '$needless'");
install_check(str_contains($folded, e(mp_security_gateway_protection_label('agent_current'))) && !str_contains($folded, 'usually within a minute'), 'and its report below');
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
[$seen, $folded] = $parts($page(model: $replacement(['state' => 'prepared', 'step_ref' => str_repeat('6', 32)])));
install_check(str_contains($seen, 'value="replacement_install"') && !str_contains($folded, 'client-replacement'), 'and in sight once it is recorded');

// What the last try said comes first.
$html = $page(model: ['installationFlash' => ['err', 'Nothing <was> installed.']]);
install_check(preg_match('~^\s*<section id="client-installation" class="bd-package">\s*<p role="alert" class="alert">Nothing &lt;was&gt; installed\.</p>~', $html) === 1, 'an error stands above everything');
echo "BITDEFENDER INSTALL VIEW TESTS PASSED ($cases checks)\n";
