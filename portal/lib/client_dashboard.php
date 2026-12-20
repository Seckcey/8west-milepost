<?php
/**
 * Read-only helpers for the authenticated, client-scoped operator dashboard.
 *
 * This file deliberately has no bootstrap dependency so its identifier, redirect,
 * and isolation rules can be exercised without credentials or a database.
 *
 * ONE CONSEQUENCE OF THAT, and it is deliberate. client_dashboard_find_client() reads the
 * tenant-scoped `clients` table through the tenancy seam (tenant_prepare(), lib/tenancy.php), but
 * this file still requires nothing — a require of tenancy.php would drag bootstrap.php in behind it
 * and end the DB-free property above. Every portal caller loads lib/auth.php, which requires
 * tenancy.php (auth.php:9) BEFORE it requires this file, so the seam is always present at runtime.
 * A future caller that loads this file without auth.php gets a loud undefined-function fatal, which
 * is the intended failure — never a silent unscoped read.
 */
declare(strict_types=1);

/** Return a canonical positive integer, rejecting coercible or ambiguous values. */
function client_dashboard_positive_id($value): ?int
{
    if (is_int($value)) return $value > 0 ? $value : null;
    if (!is_string($value) || !preg_match('/^[1-9][0-9]*$/D', $value)) return null;

    $id = (int)$value;
    return $id > 0 && (string)$id === $value ? $id : null;
}

/**
 * Parse the route contract. Exactly one canonical `id` query parameter is accepted.
 * When the server exposes the raw query string, encoded, duplicate, or extra fields
 * are rejected before PHP's query parsing can collapse them.
 */
function client_dashboard_requested_id(array $query, ?string $rawQuery = null): ?int
{
    if (count($query) !== 1 || !array_key_exists('id', $query)) return null;

    $id = client_dashboard_positive_id($query['id']);
    if ($id === null) return null;

    if ($rawQuery !== null && $rawQuery !== 'id=' . $id) return null;
    return $id;
}

/**
 * Parse the shared-client device route `provider=<slug>&customer_id=<UUID>`, in exactly that order.
 * The provider is only an assertion checked against the signed-in tenant; it is never authority.
 * Mixed, duplicate, encoded, extra or noncanonical selectors are rejected before any lookup.
 *
 * @return array{provider:string,customer_id:string}|null
 */
function client_dashboard_requested_customer(array $query, ?string $rawQuery = null): ?array
{
    if (count($query) !== 2 || array_keys($query) !== ['provider', 'customer_id']) return null;
    $provider = $query['provider'];
    $customerId = $query['customer_id'];
    if (!is_string($provider) || !is_string($customerId)
        || strlen($provider) > 64 || preg_match('/^[a-z0-9][a-z0-9-]*$/D', $provider) !== 1
        || preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D', $customerId) !== 1) {
        return null;
    }
    if ($rawQuery !== null && $rawQuery !== 'provider=' . $provider . '&customer_id=' . $customerId) return null;
    return ['provider' => $provider, 'customer_id' => $customerId];
}

/**
 * Resolve a shared customer UUID to the signed-in tenant's local client. The asserted provider must be
 * that tenant's own active slug; another tenant's or provider's UUID, an absent client and a removed
 * client all return null so the route can answer with one neutral response.
 */
function client_dashboard_find_client_id_by_customer(PDO $pdo, string $providerSlug, string $customerId): ?int
{
    $tenantId = tenant_require();
    $tenant = $pdo->prepare("SELECT slug FROM tenants WHERE id = ? AND status = 'active'");
    $tenant->execute([$tenantId]);
    $current = $tenant->fetch();
    $currentSlug = is_array($current) ? ($current['slug'] ?? null) : null;
    if (!is_string($currentSlug) || !hash_equals($currentSlug, $providerSlug)) return null;
    $statement = tenant_prepare($pdo, 'SELECT id FROM clients WHERE suite_customer_id = ? AND tenant_id = ? LIMIT 2');
    $statement->execute([$customerId, $tenantId]);
    $rows = $statement->fetchAll();
    return count($rows) === 1 && is_array($rows[0])
        ? client_dashboard_positive_id((string)($rows[0]['id'] ?? ''))
        : null;
}

/** The sole post-login destination this feature is permitted to create. */
function client_dashboard_return_path(int $clientId): string
{
    if ($clientId < 1) throw new InvalidArgumentException('Client ID must be positive.');
    return 'client.php?id=' . $clientId;
}

function network_integrations_return_path(int $clientId): string
{
    if ($clientId < 1) throw new InvalidArgumentException('Client ID must be positive.');
    return 'network_integrations.php?id=' . $clientId;
}

/** The shared-client route's post-login destination; it carries the selector, never a local id. */
function client_dashboard_customer_return_path(string $providerSlug, string $customerId): string
{
    $customer = client_dashboard_requested_customer(['provider' => $providerSlug, 'customer_id' => $customerId]);
    if ($customer === null) throw new InvalidArgumentException('Shared client selector must be canonical.');
    return 'client.php?provider=' . $customer['provider'] . '&customer_id=' . $customer['customer_id'];
}

/**
 * Allow-list a same-directory relative login destination. Absolute, protocol-relative,
 * encoded, traversing, fragmented, duplicate, and free-form destinations all fail closed.
 */
function safe_login_return_path($candidate): ?string
{
    if (!is_string($candidate)) return null;
    if (strlen($candidate) <= 160
        && preg_match('/^client\.php\?provider=([^&]*)&customer_id=([^&]*)$/D', $candidate, $shared) === 1) {
        $customer = client_dashboard_requested_customer(['provider' => $shared[1], 'customer_id' => $shared[2]]);
        return $customer === null
            ? null
            : client_dashboard_customer_return_path($customer['provider'], $customer['customer_id']);
    }
    if (strlen($candidate) <= 86 && preg_match('/^bitdefender_progress_view\.php\?id=([1-9][0-9]*)(?:&since=([1-9][0-9]*))?$/D', $candidate, $progress)) {
        return client_dashboard_positive_id($progress[1]) && (!isset($progress[2]) || client_dashboard_positive_id($progress[2]))
            ? $candidate : null;
    }
    if (strlen($candidate) > 64) return null;
    if (!preg_match('/^(client|network_integrations|network_map_view|network_map_designer)\.php\?id=([1-9][0-9]*)$/D', $candidate, $match)) return null;

    $id = client_dashboard_positive_id($match[2]);
    if ($id === null) return null;
    if (in_array($match[1], ['network_map_view', 'network_map_designer'], true)) return $match[1] . '.php?id=' . $id;
    return $match[1] === 'client' ? client_dashboard_return_path($id) : network_integrations_return_path($id);
}

/** Build the only login location that may retain a client-dashboard destination. */
function client_dashboard_login_location($returnTo): string
{
    $safeReturn = safe_login_return_path($returnTo);
    return $safeReturn === null
        ? 'login.php'
        : 'login.php?return=' . rawurlencode($safeReturn);
}

/** Fetch only the requested client with a bound identifier. */
function client_dashboard_find_client(PDO $pdo, int $clientId): ?array
{
    $statement = tenant_prepare($pdo, 'SELECT id, name FROM clients WHERE id = ? AND tenant_id = ? LIMIT 1');
    $statement->execute([$clientId, tenant_require()]);
    return $statement->fetch() ?: null;
}

/**
 * The newest live setup link of this client, as its row number only (0 when there is none). The link's
 * key is never selected. The client is resolved through the tenant seam, so another tenant's client
 * has no link here.
 */
function client_dashboard_waiting_setup_link(PDO $pdo, int $clientId): int
{
    $statement = tenant_prepare($pdo,
        'SELECT k.id FROM enrollment_keys k JOIN clients c ON c.id = k.client_id AND c.tenant_id = ?
          WHERE c.tenant_id = ? AND k.client_id = ? AND k.is_active = 1
            AND (k.expires_at IS NULL OR k.expires_at > ?)
          ORDER BY k.id DESC LIMIT 1');
    $statement->execute([tenant_require(), tenant_require(), $clientId, gmdate('Y-m-d H:i:s')]);
    $row = $statement->fetch();
    return is_array($row) ? (int)$row['id'] : 0;
}

/**
 * Where a client's page sends someone whose client has a setup link waiting. Reopening a setup link is
 * an administrator's (deploy.php refuses resume= for anyone else), so a technician goes to Add a
 * computer for this client, where they make a link of their own.
 *
 * @return array{href: string, label: string}
 */
function client_dashboard_waiting_setup_action(int $clientId, int $waitingLink, bool $mayReopen): array
{
    return $mayReopen && $waitingLink > 0
        ? ['href' => 'deploy.php?resume=' . $waitingLink, 'label' => 'Continue setup']
        : ['href' => 'deploy.php?client_id=' . $clientId, 'label' => 'Add a computer'];
}

/**
 * Fetch the minimum controlled device fields for this client. Sensitive agent fields
 * are intentionally absent, and both client ownership and archive state are constrained in SQL.
 * ("client ownership", not "tenancy" — `agents` is not a tenant-scoped table; it reaches a tenant
 * through the client row that client_dashboard_find_client() above resolves through the seam.)
 */
function client_dashboard_find_agents(PDO $pdo, int $clientId): array
{
    $statement = $pdo->prepare(
        "SELECT id, tenant_id, client_id, site, hostname, display_name, os_name, agent_version, last_user,
                capabilities_json, rustdesk_id, rustdesk_status_json,
                CASE WHEN rustdesk_pass IS NOT NULL AND rustdesk_pass <> '' THEN 1 ELSE 0 END
                    AS rustdesk_credential_present,
                last_seen_at, heartbeat_secs, is_archived
           FROM agents
          WHERE client_id = ? AND is_archived = 0
          ORDER BY CASE WHEN site = '' THEN 1 ELSE 0 END, site,
                   CASE WHEN display_name = '' THEN hostname ELSE display_name END, id"
    );
    $statement->execute([$clientId]);
    return $statement->fetchAll();
}

/**
 * Defense in depth: never group a row unless it still belongs to the selected client
 * and is still non-archived, even if a future query change returns an unexpected row.
 */
function client_dashboard_group_agents(array $rows, int $clientId): array
{
    $groups = [];
    foreach ($rows as $row) {
        if (!is_array($row)
            || (int)($row['client_id'] ?? 0) !== $clientId
            || (int)($row['is_archived'] ?? 1) !== 0) {
            continue;
        }

        $site = (string)($row['site'] ?? '');
        $groups[$site][] = $row;
    }
    return $groups;
}

/** Agent IDs derived only from the already isolated groups. */
function client_dashboard_agent_ids(array $groups): array
{
    $ids = [];
    foreach ($groups as $agents) {
        foreach ($agents as $agent) {
            $id = (int)($agent['id'] ?? 0);
            if ($id > 0) $ids[] = $id;
        }
    }
    return array_values(array_unique($ids));
}

/** Render the same neutral body for every invalid, missing, unknown, or deleted client. */
function render_client_dashboard_unavailable_content(): void
{
    ?>
    <?php mp_page_head('Client unavailable', [
        'class' => 'client-dashboard-head',
        'crumbs' => [['Clients & computers', 'clients.php']],
        'actions' => function (): void { ?><a class="btn-ghost client-dashboard-back" href="index.php">Back to full dashboard</a><?php },
    ]); ?>
    <div class="mp-panel is-info" role="status">
      <div class="mp-panel-title">This client dashboard is not available.</div>
      <div class="mp-panel-sub">Check the link or return to the full Milepost dashboard.</div>
    </div>
    <?php
}

/**
 * The tabs of one client's pages (audit D, D7) for this reader: mp_tab_family('client') with the one page
 * fact that family cannot read for itself, whether compliance packs are turned on. Every page of the
 * client asks through here, so each offers the same tabs to the same reader. For routes: it reads cfg().
 */
function client_dashboard_tab_family(array $user, int $clientId): array
{
    return mp_tab_family('client', $user, [], ['client' => $clientId, 'compliance' => !empty(cfg('compliance', [])['enabled'])]);
}

/**
 * What leads every other page of one client: the crumb back to the client (and to every client), then
 * the client's row of tabs with this page's tab marked. The page's own head, and its own row of tabs if
 * it has one, follow, so the client's row stays in one place from page to page and is never confused
 * with a page's own parts. On screen only: a printed report or pack is the page alone.
 *
 * $current is the address of this page's tab in the client's row (the tab a reader is on). A row in
 * which this page has no tab for this reader is no row, so there is no lead: a page is a tab of the
 * client only for the readers who are offered that tab (network.php's one-client view is Network for
 * administrators, and stays the plain Network list for everyone else). A client with no id is no lead.
 * For routes: it reads cfg(), through client_dashboard_tab_family().
 */
function client_dashboard_lead(array $user, array $client, string $current): string
{
    $id = (int)($client['id'] ?? 0);
    if ($id <= 0) return '';
    $tabs = client_dashboard_tab_family($user, $id);
    if (!in_array($current, array_map(static fn(array $tab): string => (string)$tab[1], $tabs), true)) return '';
    $name = (string)($client['name'] ?? '');
    return '<div class="client-lead no-print">'
        . mp_crumbs([['Clients & computers', 'clients.php'], [$name !== '' ? $name : 'Client', 'client.php?id=' . $id]])
        . mp_tabs($name !== '' ? $name : 'Client', $tabs, $current)
        . '</div>';
}

/**
 * Render the selected client's read-only content. Authentication, lookup, and status
 * acquisition stay in the route; keeping the template here makes its escaping and
 * responsive markup independently testable without credentials or production data.
 *
 * $tabs is the client's row of tabs as the route offers them to its reader
 * (client_dashboard_tab_family()); this draws them under the head with Computers marked.
 */
function render_client_dashboard_content(
    array $client,
    array $groups,
    int $online,
    int $total,
    bool $patchActive,
    array $tabs = [],
    array $adminLinks = []
): void {
    $offline = max(0, $total - $online);
    $canAddComputers = !mp_house_reclaim_client_name_reserved(tenant_require(), (string)($client['name'] ?? ''));
    $clientName = (string)($client['name'] ?? '');
    // Computers with updates waiting, counted from the same update state each row shows.
    $updatesWaiting = 0;
    foreach ($groups as $siteAgents) {
        foreach ($siteAgents as $agent) {
            if ((int)($agent['_patch']['pending_count'] ?? 0) > 0 || (int)($agent['_patch']['critical_count'] ?? 0) > 0) $updatesWaiting++;
        }
    }
    // The route decides who gets the people link (administrators); this only draws what it is handed.
    $peopleUrl = is_string($adminLinks['people'] ?? null) ? $adminLinks['people'] : '';
    $scriptRunUrl = is_string($adminLinks['script_run'] ?? null) ? $adminLinks['script_run'] : '';
    ?>
    <link rel="stylesheet" href="assets/css/computers.css?v=<?= e(defined('MP_ASSET_VER') ? MP_ASSET_VER : '') ?>-cl4">
    <link rel="stylesheet" href="assets/css/client.css?v=<?= e(defined('MP_ASSET_VER') ? MP_ASSET_VER : '') ?>">
    <?php mp_page_head($clientName, [
        'class' => 'client-dashboard-head',
        'crumbs' => [['Clients & computers', 'clients.php']],
        'summary' => $total === 0 ? 'No computers yet.'
            : $total . ' computer' . ($total === 1 ? '' : 's') . '. ' . $online . ' online, ' . $offline . ' offline.',
        'actions' => $canAddComputers || $peopleUrl !== '' || $scriptRunUrl !== '' ? function () use ($client, $canAddComputers, $peopleUrl, $scriptRunUrl): void { ?>
      <div class="client-dashboard-actions">
        <?php if ($canAddComputers): ?><a class="btn-primary" href="deploy.php?client_id=<?= (int)($client['id'] ?? 0) ?>">Add computer</a><?php endif; ?>
        <?php if ($peopleUrl !== ''): ?><a class="btn-ghost" title="8 West ID checks your current access to this client. Saving owner intent does not confirm delivery or acceptance." href="<?= e($peopleUrl) ?>">Manage Users for This Client</a><?php endif; ?>
        <?php if ($scriptRunUrl !== ''): ?><a class="btn-ghost" href="<?= e($scriptRunUrl) ?>">Run script on computers</a><?php endif; ?>
      </div>
    <?php } : null]); ?>
    <?php /* The client's other pages, one tab each; the way back to every client is the crumb above. */ ?>
    <?= mp_tabs($clientName !== '' ? $clientName : 'Client', $tabs, 'client.php?id=' . (int)($client['id'] ?? 0)) ?>

    <?php if ($total > 0): ?>
    <div class="client-tiles" role="group" aria-label="Client computer summary">
      <div class="mp-tile mp-tile-nobar"><div class="mp-tile-label">Online</div><div class="mp-tile-val"><?= $online ?></div></div>
      <div class="mp-tile mp-tile-nobar"><div class="mp-tile-label">Offline</div><div class="mp-tile-val"><?= $offline ?></div></div>
      <?php if ($patchActive): ?><div class="mp-tile mp-tile-nobar"><div class="mp-tile-label">Updates waiting</div><div class="mp-tile-val"><?= $updatesWaiting ?></div></div><?php endif; ?>
    </div>
    <?php else: ?>
    <span class="mp-visually-hidden" role="group" aria-label="Client computer summary">No computers.</span>
    <?php endif; ?>

    <?php if ($total === 0): ?>
      <div class="mp-empty">
        <span class="mp-empty-ico" aria-hidden="true">&#128187;</span>
        <strong><?= $canAddComputers ? 'Ready for its first computer' : 'No reclaimed computers' ?></strong>
        <span class="muted">No active computers are assigned to this client.</span>
        <?php if ($canAddComputers): ?><a class="btn-primary" href="deploy.php?client_id=<?= (int)($client['id'] ?? 0) ?>">Add first computer →</a><?php else: ?><span class="muted">This reserved client receives computers through the organization recovery process.</span><?php endif; ?>
      </div>
    <?php else: ?>
      <?php foreach ($groups as $site => $agents): ?>
        <section class="card client-dashboard-site">
          <div class="card-head">
            <h3><?= $site === '' ? 'No site assigned' : e((string)$site) ?></h3>
            <span class="muted small"><?= count($agents) ?> computer<?= count($agents) === 1 ? '' : 's' ?></span>
          </div>
          <table class="grid agents-grid">
            <thead>
              <tr><th>Status</th><th>Computer</th><th>User</th><th>OS</th><th>Updates</th><th>Last seen</th><th>Action</th></tr>
            </thead>
            <tbody>
            <?php foreach ($agents as $agent): $isOnline = !empty($agent['_online']); ?>
              <tr>
                <td class="cd-status"><span class="dot <?= $isOnline ? 'dot-on' : 'dot-off' ?>" aria-hidden="true"></span> <?= $isOnline ? 'Online' : 'Offline' ?></td>
                <td class="cd-name"><a href="agent.php?id=<?= (int)($agent['id'] ?? 0) ?>"><?= e((string)(($agent['display_name'] ?? '') ?: ($agent['hostname'] ?? ''))) ?></a></td>
                <td class="cd-user" data-label="User"><?= e((string)(($agent['last_user'] ?? '') ?: '—')) ?></td>
                <td class="cd-os"><?= e((string)(($agent['os_name'] ?? '') ?: '—')) ?></td>
                <td class="cd-updates"><?php render_agent_patch_state($agent['_patch'] ?? null, $patchActive); ?></td>
                <td class="muted cell-lastseen" data-label="Last seen"><?= e(time_ago($agent['last_seen_at'] ?? null)) ?></td>
                <td class="cd-action"><?php render_agent_operator_action($agent, $isOnline); ?></td>
              </tr>
            <?php endforeach; ?>
            </tbody>
          </table>
        </section>
      <?php endforeach; ?>
    <?php endif; ?>
    <?php
}
