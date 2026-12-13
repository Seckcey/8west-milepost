<?php
/** Build the closed input for the canonical enrollment endpoint. */
declare(strict_types=1);
require_once __DIR__.'/installer_delivery.php';

/** Return only enroll.php's input, or a status/error pair. The optional matched row supplies telemetry ownership. */
function mp_et_exchange_input(string $appSecret, string $body, ?array &$matchedRow = null): array
{
    $matchedRow = null;
    $subkey = mp_et_subkey($appSecret);
    if ($subkey === null) return ['status'=>503, 'error'=>'Enrollment unavailable'];
    $object = strlen($body) <= 4096 ? json_decode($body, false, 4096) : null;
    // A rotation must never become an ordinary enrollment by dropping its proposal.
    if (!$object instanceof stdClass || property_exists($object, 'rotation_token_sha256')
        || !is_string($object->enroll_token ?? null) || mp_et_form_id($object->enroll_token) === null) {
        return ['status'=>400, 'error'=>'Invalid enrollment token'];
    }
    $token = strtolower($object->enroll_token);
    $id = mp_et_verify($appSecret, $token);
    if ($id !== null) {
        try {
            $matchedRow = tenant_resolve_by('enrollment_key_id', $id);
        } catch (Throwable) {
            return ['status'=>503, 'error'=>'Enrollment unavailable'];
        }
    }
    $input = [];
    foreach (['agent_uid','hostname','os_name','os_version','agent_version','enroll_stop'] as $field) {
        $value = $object->$field ?? null;
        if (is_scalar($value)) $input[$field] = is_string($value) ? mp_et_redact($value, $token) : $value;
    }
    $input['enrollment_key'] = $matchedRow['key_value'] ?? hash_hmac('sha256', 'unrecognized:'.$token, $subkey);
    return $input;
}
