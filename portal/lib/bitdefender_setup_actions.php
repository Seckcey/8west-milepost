<?php
declare(strict_types=1);
/**
 * The changes an administrator submits in Client setup: the company connection, automatic setup and the EDR
 * choice. Each one asks Bitdefender itself and never reads what was saved for showing; afterwards the saved
 * answers it may have changed are asked again.
 */
require_once __DIR__ . '/bitdefender_workspace_store.php';
require_once __DIR__ . '/bitdefender_provisioning.php';
require_once __DIR__ . '/bitdefender_auto_provision.php';
require_once __DIR__ . '/bitdefender_saved_status.php';

/**
 * What is switched on for this person and this client (null: all clients).
 *
 * @return array{customerVisible:bool,customerCanMap:bool,canProvision:bool,autoVisible:bool}
 */
function mp_bd_setup_access(array $raw, ?string $slug, array $user, ?array $client): array
{
    $on = static fn(?array $config): bool => $config !== null && $slug !== null && mp_security_gateway_tenant_allowed($slug, $config);
    $admin = ($user['role'] ?? '') === 'admin';
    return [
        'customerVisible' => $on(mp_bd_customer_config($raw)),
        'customerCanMap' => $admin && $on(mp_bd_customer_config($raw, true)),
        'canProvision' => $admin && $client !== null && mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null) && $on(mp_bd_provision_config($raw)),
        'autoVisible' => $client !== null && $on(mp_bd_auto_config($raw)),
    ];
}

/**
 * One submitted change. The caller has checked the role, the client, the form and its token, and closed the
 * session, so the person's other pages never wait for Bitdefender.
 *
 * @return array{ok:bool,message:string}|array{refused:string}
 */
function mp_bd_setup_submit(PDO $pdo, ?string $slug, array $raw, array $user, array $client, array $post): array
{
    $access = mp_bd_setup_access($raw, $slug, $user, $client);
    return match ($post['action']) {
        'connect_client' => $access['customerCanMap'] ? mp_bd_setup_connect($pdo, $slug, $raw, $user, $client, $post, $access['autoVisible'])
            : ['refused' => 'Client connections are not enabled.'],
        'set_edr_choice' => $access['autoVisible'] ? mp_bd_setup_edr($pdo, $slug, $raw, $user, $client, $post['edr'], $access)
            : ['refused' => 'Unavailable'],
        'setup_provision', 'retry_provision' => $access['autoVisible'] ? mp_bd_setup_queue($pdo, $slug, $raw, $user, $client, $post)
            : ['refused' => 'This setup request is unavailable for retry.'],
    };
}

function mp_bd_setup_connect(PDO $pdo, string $slug, array $raw, array $user, array $client, array $post, bool $autoVisible): array
{
    $clientId = (int)$client['id'];
    $result = mp_bd_customer_connect($slug, $client, $user,
        ['company_ref' => $post['company_ref'], 'confirmation' => $post['confirmation']], $raw);
    if (!$result['ok']) {
        // The company list may have changed, or the connection was saved and only its answer was lost.
        mp_bd_saved_ask_again($pdo, 0, ['companies']);
        return ['ok' => false, 'message' => match ($result['error'] ?? '') {
            'conflict' => 'This company or client already has an assignment, or its verification changed. Refresh and review the connection.',
            'invalid_request' => 'Select a company and enter the exact confirmation shown below.',
            default => 'The connection could not be confirmed. Refresh to check its status before trying the same selection again.',
        }];
    }
    mp_bd_saved_forget($pdo, $clientId);
    if ($autoVisible) {
        try {
            mp_bd_auto_close_bound_company($pdo, $clientId, (int)$user['id']);
        } catch (Throwable) {
            // Best effort: the company connection is already saved in the Gateway.
        }
    }
    return ['ok' => true, 'message' => 'Client connection saved. Deployment and licensing are checked separately.'];
}

function mp_bd_setup_queue(PDO $pdo, string $slug, array $raw, array $user, array $client, array $post): array
{
    $setup = $post['action'] === 'setup_provision';
    $outcome = null;
    $ok = $setup ? mp_bd_auto_setup($pdo, $slug, $raw, (int)$client['id'], $post['kind'], (int)$user['id'])
        : mp_bd_auto_retry($pdo, $slug, $raw, (int)$client['id'], $post['kind'], (int)$user['id'], true, null, $outcome);
    if (!$ok && $outcome !== 'outcome_unknown') return ['refused' => 'This setup request is unavailable for retry.'];
    return ['ok' => $ok, 'message' => match ($outcome) {
        'package_available' => 'The client catalogue contains one package with the requested name. Package setup is complete.',
        'outcome_unknown' => 'The package could not be confirmed. The creation request still needs review.',
        default => $setup ? 'Bitdefender setup is queued.' : 'Bitdefender setup is queued for another check.',
    }];
}

function mp_bd_setup_edr(PDO $pdo, string $slug, array $raw, array $user, array $client, string $choice, array $access): array
{
    $customerId = $client['suite_customer_id'] ?? null;
    $read = $access['customerVisible'] ? mp_bd_customer_read($slug, $raw) : ['ok' => false];
    $mapping = $read['ok'] ? ($read['data']['bindings'][$customerId ?? ''] ?? null) : null;
    $subscription = $mapping === null || !$access['canProvision'] ? null : mp_bd_edr_bound_subscription(['tenant' => $slug,
        'customer_id' => $mapping['customer_id'], 'company_ref' => $mapping['company_ref'], 'mapping_revision' => $mapping['mapping_revision']],
        mp_bd_provision_config($raw));
    // The plan check may have taken a while. The person must still be a signed-in admin.
    if (!bd_request_still_allowed($pdo, $user, ['admin'])) return ['refused' => 'Unavailable'];
    // A failed company list cannot establish that the client has no company. A failed plan read keeps the company it was asked for.
    $saved = !$read['ok'] && mp_bd_customer_uuid_valid($customerId) ? ['ok' => false, 'code' => 'catalogue_unavailable']
        : mp_bd_edr_choice_save($pdo, $slug, $raw, (int)$client['id'], $choice, (int)$user['id'], $subscription);
    return ['ok' => $saved['ok'], 'message' => match ($saved['code']) {
        'saved' => 'EDR choice saved.',
        'saved_new_package' => 'EDR choice saved. A new Windows package is being made for this client.',
        'setup_in_progress' => 'Setup is still running for this client. Try again when it finishes.',
        'edr_needs_plan' => MP_BD_EDR_PLAN_BLOCKED,
        'catalogue_unavailable' => 'The client connection could not be verified. Refresh and try again.',
        default => 'The EDR choice could not be saved. Refresh and check your access.',
    }];
}
