<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/patch.php';
enforce_https();
$actor = current_user();
if (!$actor) json_err('Unauthorized', 401);
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_err('Use POST.', 405);
csrf_check();

$action = $_POST['action'] ?? '';
$kb = is_string($_POST['kb'] ?? null) ? $_POST['kb'] : '';
$note = $_POST['note'] ?? '';
if (!is_string($note)) json_err('Enter a short note.', 400);
try {
    $result = match ($action) {
        'stop' => patch_tenant_stop_set(db(), $actor),
        'resume' => patch_tenant_stop_clear(db(), $actor),
        'block' => patch_kb_block(db(), $actor, $kb, $note),
        'unblock' => patch_kb_unblock(db(), $actor, $kb),
        default => throw new DomainException('Unknown update action.', 400),
    };
    $result['state'] = patch_stop_display_state(db(), $result['state']);
    json_out(['ok'=>true] + $result);
} catch (DomainException $e) {
    json_err($e->getMessage(), $e->getCode());
} catch (TenantLifecycleInvalid $e) {
    json_err('This account is unavailable. The change was not confirmed.', 409);
} catch (Throwable $e) {
    error_log('Update setting could not be saved. ' . get_class($e));
    json_err(match ($action) {
        'stop' => 'Updates were not stopped by this request. Reload Updates to check the current setting.',
        'block' => 'The update was not blocked by this request. Reload Updates to check the current setting.',
        default => 'Could not confirm the update settings. Reload Updates to check before trying again.',
    }, 503);
}
