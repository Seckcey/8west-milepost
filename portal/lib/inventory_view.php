<?php
/** Renders a normalized agent inventory snapshot into readable, platform-honest sections. */
declare(strict_types=1);

function render_inventory(array $inv, string $platform = 'unknown'): void
{
    $sys = is_array($inv['system'] ?? null) ? $inv['system'] : [];
    $cpu = is_array($inv['cpu'] ?? null) ? $inv['cpu'] : [];
    $rows = static function (mixed $value): array {
        if (!is_array($value) || !array_is_list($value)) return [];
        return array_values(array_filter($value, 'is_array'));
    };
    $disks = $rows($inv['disks'] ?? []);
    $net = $rows($inv['network'] ?? []);
    $soft = $rows($inv['software'] ?? []);
    $formatBytes = static function (mixed $value): string {
        if (!is_int($value) || $value < 0) return 'unknown';
        return number_format($value / 1_073_741_824, 1) . ' GB';
    };
    $formatUptime = static function (mixed $value): string {
        if (!is_int($value) || $value < 0) return 'unknown';
        $days = intdiv($value, 86400);
        $hours = intdiv($value % 86400, 3600);
        return $days > 0 ? $days . 'd ' . $hours . 'h' : $hours . 'h ' . intdiv($value % 3600, 60) . 'm';
    };
    ?>
    <?php if ($platform === 'windows'): mp_companion_inventory_render($inv['companion_inventory'] ?? null); endif; ?>
    <div class="inv-grid">
      <div>
        <h4>Machine</h4>
        <dl class="kv">
          <?php foreach (['manufacturer'=>'Manufacturer','model'=>'Model','serial'=>'Serial',
                          'ram_gb'=>'RAM (GB)','os'=>'OS','os_build'=>'Build','kernel'=>'Kernel',
                          'architecture'=>'Architecture','uptime'=>'Uptime'] as $k=>$label):
                if (isset($sys[$k]) && is_scalar($sys[$k])): ?>
            <dt><?= e($label) ?></dt><dd><?= e((string)$sys[$k]) ?></dd>
          <?php endif; endforeach; ?>
          <?php if (isset($cpu['name']) && is_scalar($cpu['name']) && trim((string)$cpu['name']) !== ''): ?>
            <dt>CPU</dt><dd><?= e((string)$cpu['name']) ?> (<?= e(is_scalar($cpu['cores'] ?? null) ? (string)$cpu['cores'] : '?') ?> cores)</dd>
          <?php endif; ?>
          <?php if (is_int($cpu['load_1m'] ?? null) || is_float($cpu['load_1m'] ?? null)): ?>
            <dt>Load average</dt><dd><?= e((string)$cpu['load_1m']) ?> / <?= e(is_scalar($cpu['load_5m'] ?? null) ? (string)$cpu['load_5m'] : '?') ?> / <?= e(is_scalar($cpu['load_15m'] ?? null) ? (string)$cpu['load_15m'] : '?') ?></dd>
          <?php endif; ?>
        </dl>
      </div>
      <div>
        <h4>Disks</h4>
        <table class="grid mini">
          <thead><tr><th>Mount / drive</th><th>Label</th><th>Type</th><th>Filesystem</th><th>Size</th><th>Free</th><th>Used</th></tr></thead>
          <tbody>
          <?php foreach ($disks as $d): ?>
            <tr><td><?= e(is_scalar($d['drive'] ?? null) ? (string)$d['drive'] : '?') ?></td>
                <td><?= e(is_string($d['label'] ?? null) ? $d['label'] : '—') ?></td>
                <td><?= e(is_string($d['kind'] ?? null) ? $d['kind'] : '—') ?></td>
                <td><?= e(is_scalar($d['filesystem'] ?? null) ? (string)$d['filesystem'] : '—') ?></td>
                <td><?= e(is_scalar($d['size_gb'] ?? null) ? (string)$d['size_gb'] : '?') ?> GB</td>
                <td><?= e(is_scalar($d['free_gb'] ?? null) ? (string)$d['free_gb'] : '?') ?> GB</td>
                <td><?= is_numeric($d['size_gb'] ?? null) && $d['size_gb'] > 0 && is_numeric($d['free_gb'] ?? null)
                    ? max(0, min(100, round(100 * (1 - $d['free_gb'] / $d['size_gb']), 1))) . '%' : '—' ?></td></tr>
          <?php endforeach; ?>
          <?php if ($disks === []): ?><tr><td colspan="7" class="muted">No disk inventory reported.</td></tr><?php endif; ?>
          </tbody>
        </table>
      </div>
    </div>

    <h4>Network adapters</h4>
    <table class="grid mini">
      <thead><tr><th>Adapter</th><th>IPv4</th><th>IPv6</th><th>MAC</th><th>MTU</th></tr></thead>
      <tbody>
      <?php foreach ($net as $n): ?>
        <tr><td><?= e(is_scalar($n['name'] ?? null) ? (string)$n['name'] : '') ?></td>
            <td><?= e(is_scalar($n['ipv4'] ?? null) ? (string)$n['ipv4'] : '') ?></td>
            <td><?= e(is_scalar($n['ipv6'] ?? null) ? (string)$n['ipv6'] : '') ?></td>
            <td><?= e(is_scalar($n['mac'] ?? null) ? (string)$n['mac'] : '') ?></td>
            <td><?= e(is_scalar($n['mtu'] ?? null) ? (string)$n['mtu'] : '') ?></td></tr>
      <?php endforeach; ?>
      <?php if ($net === []): ?><tr><td colspan="5" class="muted">No active adapter inventory reported.</td></tr><?php endif; ?>
      </tbody>
    </table>

    <?php
    $macHealth = ($platform === 'macos' && is_array($inv['macos_health'] ?? null)
        && ($inv['macos_health']['schema'] ?? null) === 'milepost.macos_health.v1')
        ? $inv['macos_health'] : null;
    if ($macHealth !== null):
        $postureLabel = static fn(mixed $value): string => $value === true ? 'On' : ($value === false ? 'Off' : 'Unknown');
        $macStatuses = is_array($macHealth['collection_status'] ?? null) ? $macHealth['collection_status'] : [];
        $macEstimatedMemory = in_array('memory_available_estimated', $macStatuses, true);
        $macPartial = array_diff(array_filter($macStatuses, 'is_string'), ['memory_available_estimated']) !== [];
    ?>
    <section class="card" style="margin-top:1rem" aria-label="Mac health snapshot">
      <h4>Mac health snapshot</h4>
      <p class="muted">Reported with inventory. Unknown means the agent could not verify that setting.</p>
      <dl class="kv">
        <dt>Uptime</dt><dd><?= e($formatUptime($macHealth['uptime_seconds'] ?? null)) ?></dd>
        <dt>Memory available<?= $macEstimatedMemory ? ' (estimated)' : '' ?></dt><dd><?= e($formatBytes($macHealth['memory_available_bytes'] ?? null)) ?> of <?= e($formatBytes($macHealth['memory_total_bytes'] ?? null)) ?></dd>
        <dt>Load average (1 / 5 / 15 minutes)</dt><dd><?php
          $macLoads = [];
          foreach (['load_1m', 'load_5m', 'load_15m'] as $field) {
              $value = $macHealth[$field] ?? null;
              $macLoads[] = (is_int($value) || is_float($value)) && is_finite((float)$value)
                  ? number_format((float)$value, 2) : 'Unknown';
          }
          echo e(implode(' / ', $macLoads));
        ?></dd>
        <dt>FileVault disk encryption</dt><dd><?= e($postureLabel($macHealth['filevault_enabled'] ?? null)) ?></dd>
        <dt>System Integrity Protection</dt><dd><?= e($postureLabel($macHealth['sip_enabled'] ?? null)) ?></dd>
        <dt>Application firewall</dt><dd><?= e($postureLabel($macHealth['application_firewall_enabled'] ?? null)) ?></dd>
      </dl>
      <?php if ($macPartial): ?><p class="muted">Some readings were unavailable. Available readings are shown above.</p><?php endif; ?>
    </section>
    <?php endif;
    $health = ($platform === 'linux' && is_array($inv['linux_health'] ?? null)
        && ($inv['linux_health']['schema'] ?? null) === 'milepost.linux_health.v1')
        ? $inv['linux_health'] : null;
    if ($health !== null):
        $failedUnits = $rows($health['failed_units'] ?? []);
        $users = is_array($health['logged_in_users'] ?? null)
            ? array_values(array_filter($health['logged_in_users'], 'is_string')) : [];
        $statusCodes = is_array($health['collection_status'] ?? null)
            ? array_values(array_filter($health['collection_status'], 'is_string')) : [];
        $state = is_string($health['systemd_state'] ?? null) ? $health['systemd_state'] : 'unknown';
    ?>
    <section class="card" style="margin-top:1rem">
      <h4>Linux host health</h4>
      <p class="muted small">Last reported Linux health. Available checks and actions depend on the installed agent and the permissions set on this device.</p>
      <dl class="kv">
        <dt>System state</dt><dd><?= e($state) ?></dd>
        <dt>Architecture</dt><dd><?= e(is_string($health['architecture'] ?? null) ? $health['architecture'] : 'unknown') ?></dd>
        <dt>Kernel</dt><dd><?= e(is_string($health['kernel_release'] ?? null) ? $health['kernel_release'] : 'unknown') ?></dd>
        <dt>Uptime</dt><dd><?= e($formatUptime($health['uptime_seconds'] ?? null)) ?></dd>
        <dt>Load average</dt><dd><?php
          $loads = [];
          foreach (['load_1m', 'load_5m', 'load_15m'] as $loadField) {
              $loads[] = (is_int($health[$loadField] ?? null) || is_float($health[$loadField] ?? null))
                  ? (string)$health[$loadField] : 'unknown';
          }
          echo e(implode(' / ', $loads));
        ?></dd>
        <dt>Memory available</dt><dd><?= e($formatBytes($health['memory_available_bytes'] ?? null)) ?> / <?= e($formatBytes($health['memory_total_bytes'] ?? null)) ?></dd>
        <dt>Failed units</dt><dd><?= e(is_scalar($health['failed_unit_count'] ?? null) ? (string)$health['failed_unit_count'] : 'unknown') ?></dd>
        <dt>Updates available</dt><dd><?= e(is_int($health['updates_available'] ?? null) ? (string)$health['updates_available'] : 'unknown') ?></dd>
        <dt>Reboot required</dt><dd><?php
          if (!array_key_exists('reboot_required', $health) || $health['reboot_required'] === null) echo 'unknown';
          else echo $health['reboot_required'] === true ? 'yes' : 'no';
        ?></dd>
        <dt>Package backend</dt><dd><?= e(is_string($health['package_backend'] ?? null) ? $health['package_backend'] : 'unknown') ?></dd>
        <dt>Logged-in sessions</dt><dd><?= e(is_int($health['logged_in_session_count'] ?? null) ? (string)$health['logged_in_session_count'] : 'unknown') ?></dd>
        <dt>Logged-in users</dt><dd><?= $users !== [] ? e(implode(', ', $users)) : '<span class="muted">none reported</span>' ?></dd>
      </dl>
      <?php if ($failedUnits !== []): ?>
      <details>
        <summary><strong>Failed systemd units (<?= count($failedUnits) ?> shown)</strong></summary>
        <table class="grid mini">
          <thead><tr><th>Unit</th><th>Active state</th><th>Sub-state</th></tr></thead>
          <tbody><?php foreach ($failedUnits as $unit): ?><tr>
            <td><?= e(is_scalar($unit['name'] ?? null) ? (string)$unit['name'] : '') ?></td>
            <td><?= e(is_scalar($unit['active_state'] ?? null) ? (string)$unit['active_state'] : '') ?></td>
            <td><?= e(is_scalar($unit['sub_state'] ?? null) ? (string)$unit['sub_state'] : '') ?></td>
          </tr><?php endforeach; ?></tbody>
        </table>
      </details>
      <?php endif; ?>
      <?php if ($statusCodes !== []): ?>
      <p class="muted small">Partial collection: <?= e(implode(', ', $statusCodes)) ?>. Missing data is shown as unknown, not healthy.</p>
      <?php endif; ?>
    </section>
    <?php endif; ?>

    <?php if ($soft): ?>
    <details>
      <summary><h4 style="display:inline">Installed software (<?= count($soft) ?>)</h4></summary>
      <table class="grid mini">
        <thead><tr><th>Name</th><th>Version</th><th>Publisher</th></tr></thead>
        <tbody>
        <?php foreach ($soft as $s): ?>
          <tr><td><?= e(is_scalar($s['name'] ?? null) ? (string)$s['name'] : '') ?></td>
              <td><?= e(is_scalar($s['version'] ?? null) ? (string)$s['version'] : '') ?></td>
              <td><?= e(is_scalar($s['publisher'] ?? null) ? (string)$s['publisher'] : '') ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </details>
    <?php endif;
}

function mp_companion_inventory_render(mixed $report): void
{
    $report = is_array($report) ? $report : null;
    ?>
    <section class="card" data-companion-inventory>
      <h4>Westy Companion on this computer</h4>
      <dl class="kv">
        <dt>Installed Companion</dt><dd data-companion-installed><?= e($report['installed_version'] ?? 'Not reported') ?></dd>
        <dt>Running Companion</dt><dd data-companion-running><?php
            $versions = [];
            foreach (($report['running'] ?? []) as $running) if (is_array($running) && is_string($running['version'] ?? null)) $versions[] = $running['version'];
            echo e($versions === [] ? 'Unknown — no fresh process report' : 'Last reported: ' . implode(', ', array_unique($versions)));
        ?></dd>
      </dl>
      <p class="muted small" data-companion-time><?php
        echo e(isset($report['collected_at']) ? 'Last inventory report: ' . gmdate('Y-m-d H:i:s', (int)$report['collected_at']) . ' UTC. Current running state needs a fresh live report.' : 'This endpoint has not reported Companion inventory yet. Older agents may not support it.');
      ?></p>
      <p class="muted small">Companion versions are separate from the Agent version and any offered update.</p>
    </section>
    <?php
}
