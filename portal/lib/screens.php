<?php
declare(strict_types=1);

/**
 * Milepost's one list of screens (audit D, D5).
 *
 * Every screen that draws the shell has one row here, and the rail, the item the rail lights, the two
 * groups and the search palette's pages are all read from it, so they cannot disagree: a page has one
 * name and one place. tests/repo/navigation_map.test.js fails when a screen has no row, when a row names
 * a file that does not exist, or when a parent chain does not end at a rail item.
 *
 * It reads nothing (no database, no config, no session): every function in it is pure, so the guards
 * and the tests read the same table the shell does. Its one dependency is settings_access.php, for
 * mp_settings_platform(), the house-administrator test behind Platform operations; that in turn needs
 * MP_SINGLE_TENANT_ID (tenancy.php) when it is called.
 *
 * Who is offered a link is decided here only to draw links, exactly as the rail always did. It is never
 * an access check: every page keeps its own sign-in and role check.
 */
require_once __DIR__ . '/settings_access.php';

/** The rail's two groups, in the order they are drawn, by their data-nav-group name. */
const MP_SCREEN_GROUPS = ['tools' => 'Technician tools', 'admin' => 'MSP Admin'];

/**
 * PURE. Every screen, one row each. The rail's items are in the rail's order.
 *
 *  file    the page's file name in portal/public. A page below it (the two Android results under
 *          api/admin/) is known by its file name, as the rail has always matched it.
 *  place   where a link to it is offered:
 *            'rail'   an item of the rail itself
 *            'tools'  an item of the Technician tools group
 *            'admin'  an item of the MSP Admin group
 *            'search' offered by search only (it is reached from a button elsewhere)
 *            ''       nowhere: it is reached from another screen
 *  parent  the screen it is reached from (none for a rail item). The rail lights the nearest rail item
 *          up a screen's chain of parents, so a computer lights Clients & computers through its client.
 *  label   its name wherever it is linked (the rail, search). A screen with no link of its own has
 *          none here: its page names itself.
 *  show    who is offered the link: 'all' (everyone the shell is drawn for), 'staff' (administrators and
 *          technicians), 'admin' (administrators), 'house' (the house's administrators).
 *  icon    the rail's icon (mp_nav_icon()); every rail item has its own.
 *  keys    more words a person may type in search for it (older names, the job it does); never shown.
 *  class   an extra class for its rail link.
 *  badge   the number its rail link carries: 'attention' (a dot for alerts that need attention) or
 *          'alerts' (the quiet open-alert count).
 *
 * @return list<array{file:string,place:string,parent:string,label:string,show:string,icon:string,keys:string,class:string,badge:string}>
 */
function mp_screens(): array
{
    $rows = [
        // The everyday items.
        ['index.php', 'rail', '', 'Home', 'all', 'home', 'dashboard start'],
        ['work_queue.php', 'rail', '', 'Needs attention', 'all', 'alerts', 'work queue problems to do', '', 'attention'],
        ['clients.php', 'rail', '', 'Clients & computers', 'all', 'clients', 'customers businesses companies'],
        ['mobile_devices.php', 'rail', '', 'Phones & tablets', 'staff', 'mobile', 'mobile iphone ipad android intune'],
        ['bitdefender.php', 'rail', '', 'Protection', 'staff', 'security', 'bitdefender antivirus security'],
        ['reports.php', 'rail', '', 'Reports', 'all', 'reports', 'report summary'],
        ['westy.php', 'rail', '', 'Westy', 'staff', 'assistant', 'assistant help troubleshoot'],
        // Technician tools.
        ['computers.php', 'tools', '', 'All computers', 'all', 'computers', 'devices list every computer'],
        ['alerts.php', 'tools', '', 'Alerts', 'all', 'alert', 'alert rules maintenance windows', 'nav-alerts', 'alerts'],
        ['patches.php', 'tools', '', 'Updates', 'all', 'updates', 'patches patching windows update'],
        ['software.php', 'tools', '', 'Software', 'all', 'software', 'apps applications programs installed'],
        ['network.php', 'tools', '', 'Network', 'all', 'network', 'lan discovery switches printers'],
        ['automation.php', 'tools', '', 'Scripts and fixes', 'all', 'fixes', 'automatic fixes automation scheduled tasks repair script assistant write a script'],
        ['noc.php', 'tools', '', 'Health board', 'all', 'noc', 'noc status board wallboard unusual behaviour behavior baselines'],
        // MSP Admin.
        ['msp_settings.php', 'admin', '', 'MSP settings', 'admin', 'settings', 'msp admin overview settings alert email recipients'],
        ['users.php', 'admin', '', 'Team', 'admin', 'users', 'users techs technicians staff people invite a teammate'],
        ['branding.php', 'admin', '', 'Company branding', 'admin', 'brand', 'logo brand'],
        ['policies.php', 'admin', '', 'Policies', 'admin', 'policies', 'policy groups assignments'],
        ['westy_settings.php', 'admin', '', 'Westy settings', 'admin', 'tune', 'westy capabilities assistant'],
        ['audit_trail.php', 'admin', '', 'Audit trail', 'admin', 'audit', 'audit log history who did what'],
        // The rail's last items.
        ['tenants.php', 'rail', '', 'Platform operations', 'house', 'tenants', 'msp tenancy'],
        ['account.php', 'rail', '', 'My preferences', 'all', 'person', 'settings account password profile milepost', 'nav-settings'],
        ['help.php', 'rail', '', 'Help', 'staff', 'help', 'help guides how to'],

        // Offered by search only.
        ['deploy.php', 'search', 'clients.php', 'Add computer', 'all', '', 'add a computer install setup link deploy'],
        ['install_report.php', 'search', 'deploy.php', 'Install results', 'staff', '', 'windows installation attempts download failures exit code setup results'],
        ['enroll-keys.php', 'search', 'clients.php', 'Enrollment keys', 'admin', '', 'install keys agents'],
        ['script_library.php', 'search', 'automation.php', 'Fix library', 'admin', '', 'script library shared scripts'],

        // One client, and one computer of a client.
        ['client.php', '', 'clients.php'],
        ['customer_monitoring.php', '', 'client.php'],
        ['client_autonomy.php', '', 'client.php'],
        // a client's report and its compliance pack are tabs of the client (D7), so they light Clients &
        // computers, as their crumb says; Reports' list still links to them
        ['client_report.php', '', 'client.php'],
        ['compliance_pack.php', '', 'client.php'],
        ['network_integrations.php', '', 'client.php'],
        ['network_device_scan.php', '', 'network_integrations.php'],
        ['network_inventory.php', '', 'network_integrations.php'],
        ['network_map_view.php', '', 'network_integrations.php'],
        ['network_map_designer.php', '', 'network_integrations.php'],
        ['unifi_network.php', '', 'network_integrations.php'],
        ['unifi_account.php', '', 'clients.php'],
        ['suite_customer_metadata.php', '', 'clients.php'],
        ['agent.php', '', 'client.php'],
        ['native_device.php', '', 'agent.php'],
        ['remote.php', '', 'agent.php'],
        ['frontera.php', '', 'agent.php'],
        ['terminal.php', '', 'agent.php'],
        ['file_transfer.php', '', 'agent.php'],
        ['hardware_outcome.php', '', 'agent.php'],
        ['repair_reconciliation.php', '', 'agent.php'],
        ['execution_review.php', '', 'agent.php'],
        // A new MSP's first run.
        ['onboarding.php', '', 'index.php'],
        // Phones and tablets, and the two Android results under api/admin/.
        ['android_devices.php', '', 'mobile_devices.php'],
        ['android_enrollment.php', '', 'mobile_devices.php'],
        ['android_reconcile.php', '', 'mobile_devices.php'],
        // Protection.
        ['security.php', '', 'bitdefender.php'],
        ['bitdefender_provision_review.php', '', 'bitdefender.php'],
        ['bitdefender_review.php', '', 'bitdefender.php'],
        ['bitdefender_group.php', '', 'bitdefender.php'],
        ['bitdefender_threat.php', '', 'bitdefender.php'],
        ['bitdefender_isolate.php', '', 'bitdefender.php'],
        ['bitdefender_agent.php', '', 'bitdefender.php'],
        ['bitdefender_exclude.php', '', 'bitdefender.php'],
        ['bitdefender_exclusions.php', '', 'bitdefender.php'],
        // Westy.
        ['westy_diag.php', '', 'westy.php'],
        ['westy_queue.php', '', 'westy.php'],
        // Scripts and fixes: its tabs, its safety checks, and the shared library's steps.
        ['automation_assistant.php', '', 'automation.php'],
        ['automation_approvals.php', '', 'automation.php'],
        ['automation_review.php', '', 'automation.php'],
        ['automation_closeout.php', '', 'automation.php'],
        ['script_audit.php', '', 'automation.php'],
        ['script_runs.php', '', 'automation.php'],
        ['script_run_new.php', '', 'script_runs.php'],
        ['script_run.php', '', 'script_runs.php'],
        ['script_run_output.php', '', 'script_run.php'],
        ['script_catalog.php', '', 'automation.php'],
        ['script_library_import.php', '', 'script_library.php'],
        ['script_library_publish.php', '', 'script_library.php'],
        ['script_library_publish_review.php', '', 'script_library.php'],
        ['script_library_upgrade.php', '', 'script_library.php'],
        ['script_library_upgrade_review.php', '', 'script_library.php'],
        ['script_library_withdraw.php', '', 'script_library.php'],
        // Health board's unusual behaviour.
        ['baselines.php', '', 'noc.php'],
        // Policies: the rules one computer gets.
        ['policy_preview.php', '', 'policies.php'],
        // Platform operations: email delivery.
        ['email_test.php', '', 'tenants.php'],
    ];
    $screens = [];
    foreach ($rows as $row) {
        $screens[] = ['file' => $row[0], 'place' => $row[1], 'parent' => $row[2], 'label' => $row[3] ?? '',
            'show' => $row[4] ?? 'all', 'icon' => $row[5] ?? '', 'keys' => $row[6] ?? '', 'class' => $row[7] ?? '',
            'badge' => $row[8] ?? ''];
    }
    return $screens;
}

/** PURE. Whether a row's link is offered to this person (null: nobody is signed in). */
function mp_screen_offered(array $screen, ?array $u): bool
{
    $role = (string)($u['role'] ?? '');
    return match ($screen['show']) {
        'all' => true,
        'staff' => $u !== null && in_array($role, ['admin', 'tech'], true),
        'admin' => $u !== null && $role === 'admin',
        'house' => $u !== null && $role === 'admin' && mp_settings_platform($u),
        default => false,
    };
}

/**
 * PURE. The rail for this person: the items of the rail and of its groups that are offered to them,
 * in the rail's order.
 *
 * @return list<array> rows of mp_screens()
 */
function mp_screens_rail(?array $u): array
{
    return array_values(array_filter(mp_screens(), static fn(array $s): bool =>
        in_array($s['place'], ['rail', 'tools', 'admin'], true) && mp_screen_offered($s, $u)));
}

/**
 * PURE. The pages search offers this person besides the rail's (palette_data.php): the screens that are
 * reached from a button elsewhere, in the table's order.
 *
 * @return list<array> rows of mp_screens()
 */
function mp_screens_search_only(?array $u): array
{
    return array_values(array_filter(mp_screens(), static fn(array $s): bool => $s['place'] === 'search' && mp_screen_offered($s, $u)));
}

/**
 * PURE. A screen as one page of the search palette: its label and address, the rail group it sits in,
 * and the extra words a person may type for it (never shown).
 *
 * @return array{label:string,href:string,group?:string,keys?:string}
 */
function mp_screen_search_page(array $screen): array
{
    return ['label' => $screen['label'], 'href' => $screen['file']]
        + (isset(MP_SCREEN_GROUPS[$screen['place']]) ? ['group' => MP_SCREEN_GROUPS[$screen['place']]] : [])
        + ($screen['keys'] !== '' ? ['keys' => $screen['keys']] : []);
}

/**
 * PURE. The rail item a screen lights: itself when it is in the rail, otherwise the nearest rail item up
 * its chain of parents. A screen the table does not know lights itself (nothing, as before).
 */
function mp_screen_rail_item(string $file): string
{
    $byFile = array_column(mp_screens(), null, 'file');
    $seen = [];
    for ($at = $file; isset($byFile[$at]) && !isset($seen[$at]); $at = $byFile[$at]['parent']) {
        $seen[$at] = true;
        if (in_array($byFile[$at]['place'], ['rail', 'tools', 'admin'], true)) return $at;
        if ($byFile[$at]['parent'] === '') break;
    }
    return $file;
}
