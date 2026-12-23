<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_customers.php';

/** Presentation only: the caller supplies its tenant-scoped client projection and catalogue. */
function mp_bd_customer_directory(array $clients, ?array $data): array
{
    $rows = []; $connected = 0;
    foreach (array_slice($clients, 0, 1000) as $client) {
        $uuid = $client['suite_customer_id'] ?? null;
        $company = null;
        if (!mp_bd_customer_uuid_valid($uuid)) {
            $state = 'setup_needed'; $label = 'Finish client setup';
        } elseif ($data === null) {
            $state = 'unavailable'; $label = 'Connection unavailable';
        } elseif (isset($data['bindings'][$uuid])) {
            $company = $data['companies'][$data['bindings'][$uuid]['company_ref']];
            $state = $company['available'] ? 'connected' : 'needs_review';
            $label = $company['available'] ? 'Connected and verified' : 'Connection needs review';
        } else {
            $state = 'not_connected'; $label = 'Not connected';
        }
        if ($state === 'connected') $connected++;
        $rows[] = ['id' => (int)$client['id'], 'name' => (string)$client['name'],
            'company' => $company['display_name'] ?? '', 'state' => $state, 'label' => $label];
    }
    return ['rows' => $rows, 'connected' => $connected, 'needs_setup' => count($rows) - $connected,
        'truncated' => count($clients) > 1000];
}

function mp_bd_customer_directory_render(array $m): void
{
    $data = $m['customerCatalogue'] ?? null;
    $directory = mp_bd_customer_directory($m['clients'] ?? [], $data);
    $canMap = ($m['customerCanMap'] ?? false) === true;
    ?>
    <section class="bd-client-connection" id="client-connections" aria-label="Client connections">
      <p>Choose a client, connect its Bitdefender company, then review packages and computers.<?php if ($canMap): ?> <a href="clients.php?add=1#add-client">Add a Milepost client</a><?php endif; ?></p>
      <div class="bd-mapping-counts" aria-label="Client connection counts">
        <span><strong><?= count($directory['rows']) ?></strong> clients</span>
        <span><strong><?= $directory['connected'] ?></strong> connected</span>
        <span><strong><?= $directory['needs_setup'] ?></strong> need setup or review</span>
      </div>
      <?php if ($data === null): ?><p class="bd-notice"><?= e($m['catalogueNote'] ?? '') ?></p><?php endif; ?>
      <?php if (!$canMap): ?><p class="bd-help">You can review client connections. An administrator with mapping access can save a new connection.</p><?php endif; ?>
      <?php if ($directory['truncated']): ?><p class="bd-help">Showing the first 1,000 clients. Counts and search cover these clients.</p><?php endif; ?>
      <div class="bd-client-search" data-bd-client-filters hidden>
        <label for="bd-client-search">Search clients or companies<input id="bd-client-search" type="search" autocomplete="off" data-bd-client-search></label>
        <label for="bd-client-status">Show<select id="bd-client-status" data-bd-client-status><option value="all">All connections</option><option value="needs_setup">Needs setup or review</option><option value="connected">Connected</option></select></label>
      </div>
      <p class="bd-help" data-bd-client-count aria-live="polite"><?= count($directory['rows']) ?> clients shown</p>
      <div class="bd-table-scroll bd-client-directory"><table><caption class="sr-only">Milepost clients and their Bitdefender company connections</caption><thead><tr><th>Client</th><th>Bitdefender company</th><th>Connection</th><th>Next step</th></tr></thead><tbody>
        <?php foreach ($directory['rows'] as $row): ?>
          <tr data-bd-client-row data-bd-connection="<?= e($row['state']) ?>">
            <td data-bd-client-name><strong><?= e($row['name']) ?></strong></td>
            <td data-bd-company-name><?= $row['company'] === '' ? '—' : e($row['company']) ?></td>
            <td><?= e($row['label']) ?></td>
            <td><a href="<?= e(mp_bd_workspace_url($row['state'] === 'connected' ? 'computers' : 'setup', $row['id'])) ?>"><?=
                $row['state'] === 'not_connected' && $canMap ? 'Connect Bitdefender' : ($row['state'] === 'connected' ? 'View packages &amp; computers' : 'Review setup') ?></a></td>
          </tr>
        <?php endforeach; ?>
        <?php if ($directory['rows'] === []): ?><tr><td colspan="4">No clients yet. Add a client in Clients & computers, then return here to connect Bitdefender.</td></tr><?php endif; ?>
      </tbody></table></div>
      <p class="bd-empty" data-bd-no-clients hidden>No clients match your search and connection filter.</p>
      <p class="bd-help">A company connection identifies the client's account. It does not install software or confirm active protection.</p>
    </section>
    <?php
}

function mp_bd_customer_render(array $m): void
{
    if (($m['customerVisible'] ?? false) !== true) return;
    if (($m['client'] ?? null) === null) { mp_bd_customer_directory_render($m); return; }
    $client = $m['client'];
    $data = $m['customerCatalogue'] ?? null;
    $uuid = $client['suite_customer_id'] ?? null;
    ?>
    <section class="bd-client-connection" id="client-connection" aria-label="Client Bitdefender connection">
      <p><a href="<?= e(mp_bd_workspace_url('setup')) ?>">← All client connections</a></p>
      <h3>Bitdefender company for <?= e((string)$client['name']) ?></h3>

      <?php if (!mp_bd_customer_uuid_valid($uuid)): ?>
        <p>This client's shared customer identity is not ready. An administrator must finish client setup before connecting Bitdefender.</p>
        <p><a href="client.php?id=<?= (int)$m['clientId'] ?>">Review client setup</a></p>
      <?php elseif ($data === null): ?>
        <p><?= e($m['catalogueNote'] ?? '') ?></p>
      <?php elseif (isset($data['bindings'][$uuid])):
          $binding = $data['bindings'][$uuid]; $company = $data['companies'][$binding['company_ref']]; ?>
        <p><strong><?= e($company['display_name']) ?></strong> · <?= $company['available'] ? 'Connected and verified' : 'Connection needs review' ?></p>
        <p class="bd-help">Verified <?= e(mp_bd_workspace_time($company['verified_at'])) ?>. The company assignment is retained with this client's history. Changing it requires an administrator review.</p>
        <?php if ($company['available']): ?><div class="bd-mapping-actions"><a class="btn-primary" href="<?= e(mp_bd_workspace_url('products', $m['clientId'])) ?>">Review this client's packages</a><a href="<?= e(mp_bd_workspace_url('computers', $m['clientId'])) ?>">Choose a computer</a></div><?php endif; ?>
      <?php else:
          $available = array_filter($data['companies'], static fn(array $c): bool => $c['available'] && !isset($data['assigned'][$c['company_ref']])); ?>
        <?php if ($available !== []): ?><p>Choose the Bitdefender company that belongs to this client. This only saves which company it is. Licenses and installations are separate steps.</p>
        <?php else: ?><p>There is no free Bitdefender company to choose. <?= ($m['canProvision'] ?? false) ? 'Press Create in GravityZone &amp; Connect to make one for this client.' : 'An administrator can enable company creation or refresh the company connection.' ?></p><?php endif; ?>
        <?php if (function_exists('mp_bd_provision_render')) mp_bd_provision_render($m,'company'); ?>
        <?php if ($available !== [] && ($m['customerCanMap'] ?? false) !== true): ?><p>An administrator can connect this client once mapping access is enabled.</p>
        <?php elseif ($available !== []): ?>
          <form method="post" action="<?= e(mp_bd_workspace_url('setup', $m['clientId'])) ?>" class="bd-company-form">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="action" value="connect_client">
            <label for="bd-company">Bitdefender company</label>
            <select id="bd-company" name="company_ref" required>
              <option value="">Choose a verified company</option>
              <?php foreach ($available as $company): ?><option value="<?= e($company['company_ref']) ?>"><?= e($company['display_name']) ?></option><?php endforeach; ?>
            </select>
            <label for="bd-company-confirm">Type <?= e(MP_BD_CUSTOMER_CONFIRMATION) ?> to connect <?= e((string)$client['name']) ?></label>
            <input id="bd-company-confirm" name="confirmation" type="text" autocomplete="off" required>
            <button class="btn-primary" type="submit">Connect client</button>
          </form>
        <?php endif; ?>
        <details class="bd-company-help"><summary>Company missing from the list?</summary>
          <ol><li>Open GravityZone with the partner account connected to this workspace. Confirm the client appears in its Companies list.</li>
            <li>If the client is new, prepare its managed company and intended license in GravityZone. If a short name is already taken, use a name that identifies both the client and your business.</li>
            <li>Return here and press Check now. Choose that client's verified company; a company already assigned to another client is not offered.</li></ol>
          <div class="bd-mapping-actions"><a href="https://gravityzone.bitdefender.com/" target="_blank" rel="noopener noreferrer">Open GravityZone</a></div>
        </details>
      <?php endif; ?>
    </section>
    <?php
}
