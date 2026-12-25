<?php
/**
 * Milepost — Phase 7 / T-6 (endgame Slice C): tenant lifecycle (ADMIN-ONLY).
 *
 * The registry surface over the T-2 `tenants` table: list, rename (display name only), suspend /
 * reactivate / close, and
 * each non-house tenant's stored alert recipients (the Slice B `mp_alert_recipients()` storage).
 * Every mutation is CSRF-checked, audited, and PRG-redirected. Follows policies.php's patterns.
 *
 * WHAT THIS PAGE NEVER DOES:
 *   - It is NOT billing. Suspending a tenant here has no commercial meaning.
 *   - It never deletes. Closing is terminal: live endpoints move atomically to the reserved 8 West
 *     reclaim client, provenance is retained, and the tenant row/data outlive the relationship.
 *   - It does not create tenants. The signed 8 West ID provisioning endpoint is the sole customer
 *     tenant creation path and atomically binds each row to a durable provisioning receipt.
 *   - The HOUSE tenant (id 1, 8 West itself) can be renamed but never suspended or closed:
 *     suspending it would stop every cron sweep and refuse every operator login — including the
 *     admin trying to undo it. That is a portal-bricking foot-gun, not a lifecycle decision.
 *
 * SUSPENSION MEANING (pinned by tests/repo/tenancy_suspension.test.js): login/enrollment/heartbeat
 * and new work refuse; unsent notifications and queued work are terminalized; live endpoints move
 * to the reserved house client with origin preserved. A later reactivation restores status only.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/tenancy.php';

enforce_https();
$user = require_admin();

// T-7 (pre-flight finding #2): the tenant registry is the CONTROL PLANE — suspending, closing, and
// redirecting the alert email of every MSP on the platform. require_admin() alone
// answers "is this person an admin somewhere", which at tenant 2 would let another MSP's admin
// operate this page. Only the HOUSE tenant's admins may. Inert today (every operator IS tenant 1);
// under any future break-glass this still holds, because a bind is a scope the seam accepts and
// the house operator binds their own tenant here, never a customer's.
if (tenant_require() !== MP_SINGLE_TENANT_ID) {
    audit((int)$user['id'], null, 'tenants_page_denied', 'tenant=' . tenant_require());
    http_response_code(403);
    exit('The tenant registry is operated by the platform owner only.');
}

$flash = $_SESSION['mp_flash'] ?? null; unset($_SESSION['mp_flash']);

function tn_redirect(): void
{
    header('Location: tenants.php');
    exit;
}

/** One registry row by id, or null. (The registry is not tenant-scoped — it is the list OF tenants.) */
function tn_get(int $id): ?array
{
    $st = db()->prepare('SELECT id, slug, name, status FROM tenants WHERE id = ?');
    $st->execute([$id]);
    return $st->fetch() ?: null;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    csrf_check();
    $action = (string)($_POST['action'] ?? '');
    $uid = (int)$user['id'];

    try {
        if ($action === 'tenant_rename') {
            $id   = (int)($_POST['id'] ?? 0);
            $name = mb_substr(trim((string)($_POST['name'] ?? '')), 0, 128);
            $t = tn_get($id);
            if (!$t || $name === '') {
                $_SESSION['mp_flash'] = ['err', 'Pick a tenant and a non-empty name. The slug is immutable by contract.'];
            } else {
                db()->prepare('UPDATE tenants SET name = ? WHERE id = ?')->execute([$name, $id]);
                audit($uid, null, 'tenant_rename', 'id=' . $id . ' slug=' . $t['slug'] . ' name=' . $name);
                $_SESSION['mp_flash'] = ['ok', 'Renamed. The slug (and every sign-in) is unchanged.'];
            }
            tn_redirect();
        }

        if ($action === 'tenant_suspend' || $action === 'tenant_reactivate' || $action === 'tenant_close') {
            $id = (int)($_POST['id'] ?? 0);
            $transition = substr($action, strlen('tenant_'));
            try {
                $result = mp_tenant_lifecycle_atomic(
                    db(),
                    $id,
                    $transition,
                    static function (array $tenant, string $done, array $counts, PDO $transactionPdo) use ($uid): void {
                        if (db() !== $transactionPdo) {
                            throw new RuntimeException('tenant lifecycle audit connection mismatch');
                        }
                        audit(
                            $uid,
                            null,
                            'tenant_' . $done,
                            'id=' . (int)$tenant['id']
                                . ' slug=' . (string)$tenant['slug']
                                . ' agents=' . $counts['agents_reclaimed']
                                . ' keys=' . $counts['enrollment_keys_disabled']
                                . ' alerts=' . $counts['alert_deliveries_skipped']
                                . ' network_alert_deliveries=' . $counts['network_alert_deliveries_skipped']
                                . ' network_alert_policies=' . $counts['network_alert_policies_disabled']
                                . ' network_rule_deliveries=' . $counts['network_rule_deliveries_skipped']
                                . ' network_rule_alerts=' . $counts['network_rule_alerts_resolved']
                                . ' network_rule_policies=' . $counts['network_rule_policies_disabled']
                                . ' network_poll_runs=' . $counts['network_poll_runs_cancelled']
                                . ' network_scan_runs=' . $counts['network_scan_runs_cancelled']
                                . ' network_interface_runs=' . $counts['network_interface_runs_cancelled']
                                . ' network_lldp_runs=' . $counts['network_lldp_runs_cancelled']
                                . ' network_profile_leases=' . $counts['network_profile_leases_cleared']
                                . ' svc=' . $counts['svc_outbox_dead_lettered']
                                . ' westy_failures=' . $counts['westy_failure_outbox_dead_lettered']
                                . ' westy_threats=' . $counts['westy_threats_stopped']
                                . ' jobs=' . $counts['jobs_expired']
                                . ' tools=' . $counts['tool_invocations_expired']
                                . ' patch_targets=' . $counts['patch_targets_failed']
                                . ' patch_rollouts=' . $counts['patch_rollouts_halted']
                                . ' patch_schedules=' . $counts['patch_schedules_disabled']
                        );
                    }
                );
                $snmpRunSummary = (int)$result['network_poll_runs_cancelled'] . ' health, '
                    . (int)$result['network_scan_runs_cancelled'] . ' discovery, '
                    . (int)$result['network_interface_runs_cancelled'] . ' interface, and '
                    . (int)$result['network_lldp_runs_cancelled'] . ' LLDP run(s)';
                $networkRuleSummary=(int)$result['network_rule_alerts_resolved'].' interface incident(s), '
                    .(int)$result['network_rule_deliveries_skipped'].' pending delivery row(s), and '
                    .(int)$result['network_rule_policies_disabled'].' interface policy row(s)';
                if ($transition === 'suspend') {
                    $_SESSION['mp_flash'] = ['ok', 'Suspended. ' . (int)$result['agents_reclaimed']
                        . ' computer(s) moved to the reserved 8 West client; enrollment and pending work were stopped. SNMP stopped: '
                        . $snmpRunSummary . '; rules stopped: '.$networkRuleSummary.'.'];
                } elseif ($transition === 'reactivate') {
                    $_SESSION['mp_flash'] = ['ok', 'Reactivated. Reclaimed computers and disabled enrollment keys stay under 8 West until an operator deliberately assigns or replaces them.'];
                } else {
                    $_SESSION['mp_flash'] = ['ok', 'Closed. The slug and data remain for history; computers are held under the reserved 8 West client. SNMP stopped: '
                        . $snmpRunSummary . '; rules stopped: '.$networkRuleSummary.'.'];
                }
            } catch (TenantLifecycleInvalid $e) {
                $_SESSION['mp_flash'] = ['err', $e->getMessage()];
            }
            tn_redirect();
        }

        if ($action === 'tenant_recipients') {
            $id = (int)($_POST['id'] ?? 0);
            $t = tn_get($id);
            if (!$t) { $_SESSION['mp_flash'] = ['err', 'No such tenant.']; tn_redirect(); }
            if ($id === MP_SINGLE_TENANT_ID) {
                $_SESSION['mp_flash'] = ['err', "Edit the house tenant's operational recipients in MSP settings. Until an explicit save there, alerts.email_to remains the fallback."];
                tn_redirect();
            }
            $clean = [];
            foreach (preg_split('/[\s,;]+/', (string)($_POST['emails'] ?? '')) as $addr) {
                $addr = trim($addr);
                if ($addr === '' || strlen($addr) > 190) continue;
                if (filter_var($addr, FILTER_VALIDATE_EMAIL) === false) continue;
                if (count($clean) >= 20) break;
                if (!in_array($addr, $clean, true)) $clean[] = $addr;
            }
            // Explicit target tenant through the seam: the acting admin edits ANOTHER tenant's
            // stored recipients, which is exactly what the explicit-tenant parameter exists for.
            tenant_query(db(),
                'INSERT INTO tenant_settings (tenant_id, alert_email_to) VALUES (?, ?)
                 ON DUPLICATE KEY UPDATE alert_email_to = VALUES(alert_email_to)',
                [$id, $clean === [] ? null : json_encode($clean, JSON_UNESCAPED_SLASHES)],
                $id);
            audit($uid, null, 'tenant_recipients_set', 'id=' . $id . ' slug=' . $t['slug'] . ' count=' . count($clean));
            $_SESSION['mp_flash'] = ['ok', $clean === []
                ? 'Recipients cleared — this tenant is in-app-only until addresses are stored.'
                : 'Stored ' . count($clean) . ' recipient(s) for its alert email.'];
            tn_redirect();
        }

        $_SESSION['mp_flash'] = ['err', 'Unknown action.'];
        tn_redirect();
    } catch (TenantScopeMissing | TenantNotScoped $e) {
        throw $e;   // a seam refusal is a bug, never a flash message
    } catch (Throwable $e) {
        $_SESSION['mp_flash'] = ['err', 'The action failed.'];
        tn_redirect();
    }
}

/* ── Reads for the listing. ─────────────────────────────────────────────────────────────────── */

$tenants = db()->query('SELECT id, slug, name, status, created_at FROM tenants ORDER BY id')->fetchAll();

// Per-tenant ownership counts for the operator's lifecycle preview. agents/users read directly by
// the R3 owner column; clients through the seam (ambient house-admin scope).
$agentCounts = []; $userCounts = []; $clientCounts = [];
foreach (db()->query('SELECT tenant_id, COUNT(*) c FROM agents WHERE is_archived = 0 GROUP BY tenant_id') as $r) {
    $agentCounts[(int)$r['tenant_id']] = (int)$r['c'];
}
foreach (tenant_query(db(), 'SELECT tenant_id, COUNT(*) c FROM users WHERE is_active = 1 GROUP BY tenant_id') as $r) {
    $userCounts[(int)$r['tenant_id']] = (int)$r['c'];
}
foreach (tenant_query(db(), 'SELECT tenant_id, COUNT(*) c FROM clients GROUP BY tenant_id') as $r) {
    $clientCounts[(int)$r['tenant_id']] = (int)$r['c'];
}

// Stored recipients per tenant (presence + list for the editor). Tolerant pre-migration.
$recipients = [];
try {
    foreach (tenant_query(db(), 'SELECT tenant_id, alert_email_to FROM tenant_settings WHERE tenant_id > 0') as $r) {
        $list = json_decode((string)($r['alert_email_to'] ?? ''), true);
        $recipients[(int)$r['tenant_id']] = is_array($list) ? array_values(array_filter($list, 'is_string')) : [];
    }
} catch (TenantScopeMissing | TenantNotScoped $e) {
    throw $e;
} catch (Throwable $e) {
    $recipients = [];   // table not migrated yet — the editor shows "storage pending migration"
}

$houseCfg = mp_alert_recipients(db(), MP_SINGLE_TENANT_ID);

$csrf = csrf_token();
layout_header('Platform operations', $user);
?>
<?php mp_page_head('Platform operations', ['summary' => 'The MSPs this Milepost serves. One row per tenant; 8 West is the house tenant. '
    . 'Customer tenants are created automatically from verified 8 West ID provisioning. Lifecycle actions '
    . 'here are not billing, and closing never deletes anything.']); ?>
<?= mp_tabs('Platform operations', mp_tab_family('platform', $user), 'tenants.php') ?>
<?php if ($flash): ?><div role="<?= $flash[0] === 'ok' ? 'status' : 'alert' ?>" class="alert<?= $flash[0] === 'ok' ? ' alert-ok' : '' ?>"><?= e($flash[1]) ?></div><?php endif; ?>

<link rel="stylesheet" href="assets/css/platform.css?v=<?= e(MP_ASSET_VER) ?>">
<section class="card settings-section">
  <div class="table-scroll" role="region" aria-label="MSP tenancy" tabindex="0"><table class="grid tenants-grid" data-phone="stack">
    <thead><tr><th>MSP</th><th>Status</th><th>In use</th><th>Alert email</th><th>Actions</th></tr></thead>
    <tbody>
    <?php foreach ($tenants as $t):
        $tid = (int)$t['id'];
        $isHouse = $tid === MP_SINGLE_TENANT_ID;
        $status = (string)$t['status'];
    ?>
      <tr>
        <td>
          <form method="post" class="inline-form">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="action" value="tenant_rename">
            <input type="hidden" name="id" value="<?= $tid ?>">
            <input type="text" name="name" aria-label="MSP name" value="<?= e((string)$t['name']) ?>" maxlength="128">
            <button class="btn-sm btn-ghost" type="submit">Rename</button>
          </form>
          <div class="muted small tenants-id">Short name <code><?= e((string)$t['slug']) ?></code></div>
        </td>
        <td><span class="tag <?= $status === 'active' ? 'tag-done' : ($status === 'suspended' ? 'tag-queued' : '') ?>"><?= e(ucfirst($status)) ?></span><?= $isHouse ? '<div class="muted small">House</div>' : '' ?></td>
        <td class="tenants-use"><?php $inUse = [[(int)($clientCounts[$tid] ?? 0), 'client', 'clients'], [(int)($agentCounts[$tid] ?? 0), 'computer', 'computers'], [(int)($userCounts[$tid] ?? 0), 'person', 'people']];
            foreach ($inUse as [$count, $one, $many]): ?><div><b><?= $count ?></b> <?= $count === 1 ? $one : $many ?></div><?php endforeach; ?></td>
        <td>
          <?php if ($isHouse): ?>
            <div class="muted"><?= e($houseCfg['email_to'] ? implode(', ', $houseCfg['email_to']) : 'none configured') ?> — effective house recipients</div>
            <a class="btn-sm btn-ghost" href="msp_settings.php">Edit in MSP settings</a>
          <?php else: ?>
            <form method="post" class="inline-form">
              <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
              <input type="hidden" name="action" value="tenant_recipients">
              <input type="hidden" name="id" value="<?= $tid ?>">
              <input type="text" name="emails" aria-label="Operational alert recipients" value="<?= e(implode(', ', $recipients[$tid] ?? [])) ?>"
                     placeholder="None: in-app alerts only">
              <button class="btn-sm btn-ghost" type="submit">Save</button>
            </form>
          <?php endif; ?>
        </td>
        <td>
          <?php /* The lifecycle actions in one Manage menu. Each form inside is the form it was, with the same
                   fields and the same confirmation; an MSP that is closed has nothing left to do. */ ?>
          <?php if (!$isHouse && $status === 'closed'): ?><span class="muted">Closed. Nothing more can be done here.</span>
          <?php elseif (!$isHouse): ?><details class="platform-manage"><summary class="btn-sm btn-ghost" aria-label="Manage <?= e((string)$t['name']) ?>">Manage</summary><div class="row-actions">
            <?php if ($status === 'active'): ?>
            <form method="post" data-confirm="Suspend <?= e((string)$t['name']) ?>? Sign-in and enrollment will refuse and no cron work will run for it until reactivated." data-confirm-ok="Suspend" data-confirm-danger>
              <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
              <input type="hidden" name="action" value="tenant_suspend">
              <input type="hidden" name="id" value="<?= $tid ?>">
              <button class="btn-sm btn-danger" type="submit">Suspend</button>
            </form>
            <?php elseif ($status === 'suspended'): ?>
            <form method="post">
              <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
              <input type="hidden" name="action" value="tenant_reactivate">
              <input type="hidden" name="id" value="<?= $tid ?>">
              <button class="btn-sm btn-ghost" type="submit">Reactivate</button>
            </form>
            <?php endif; ?>
            <?php if ($status !== 'closed'): ?>
            <form method="post" data-confirm="Close <?= e((string)$t['name']) ?>? Closing is terminal (the slug is never recycled) and is refused while it still owns computers or active users." data-confirm-ok="Close for good" data-confirm-danger>
              <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
              <input type="hidden" name="action" value="tenant_close">
              <input type="hidden" name="id" value="<?= $tid ?>">
              <button class="btn-sm btn-danger" type="submit">Close</button>
            </form>
            <?php endif; ?></div>
            <p class="muted small platform-manage-note"><?= $status === 'active'
                ? 'Suspend stops sign-in and new computers until you reactivate. Close is for good.'
                : 'Reactivate lets people sign in again. Close is for good.' ?></p></details>
          <?php else: ?>
            <span class="muted">House: always active</span>
          <?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</section>

<?php layout_footer();
