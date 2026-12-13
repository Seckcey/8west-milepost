<?php
/** S5 token and closed exchange-input contract. No configuration, database or server. */
declare(strict_types=1);
require_once __DIR__.'/../lib/enroll_exchange.php';

function et_check(bool $ok, string $name): void
{
    if (!$ok) throw new RuntimeException($name);
}

function tenant_resolve_by(string $resolver, int $id): ?array
{
    global $reads, $rows, $unavailable;
    et_check($resolver === 'enrollment_key_id', 'only the registered id resolver is used');
    $reads++;
    if ($unavailable) throw new RuntimeException('synthetic resolver failure');
    return $rows[$id] ?? null;
}

$secret = str_repeat('S5-fixture/', 4);
$uid = '01234567-89ab-cdef-0123-456789abcdef';
$token = mp_et_make($secret, 71);
et_check($token === 'k1z-a3q16e8xzpw8kybjme8ns9teq2' && mp_et_verify($secret, strtoupper($token)) === 71, 'row 1 independent known answer');
// Row 1. Case is intentionally folded, so mutate every position through all other canonical characters.
foreach (str_split($token) as $i => $ch) {
    foreach (str_split('0123456789abcdefghijklmnopqrstuvwxyz-') as $replacement) {
        if ($replacement === $ch) continue;
        et_check(mp_et_verify($secret, substr_replace($token, $replacement, $i, 1)) === null, 'row 1 character mutation');
    }
}
$ticketKey = id_derive_subkey($secret);
foreach ([id_make_share_token($ticketKey, 71), id_make_install_ticket($ticketKey, 71, 60, 1700000000)] as $other) {
    et_check(mp_et_verify($secret, $other) === null, 'row 1 rejects other credential purposes');
}
// An independently generated token for the same id and secret with the message label changed.
$wrongDigest = hash_hmac('sha256', 'milepost:other:v1:71', mp_et_subkey($secret), true);
$bits = '';
foreach (str_split(substr($wrongDigest, 0, 17)) as $byte) $bits .= sprintf('%08b', ord($byte));
$wrong = 'k1z-';
foreach (str_split(substr($bits, 0, 130), 5) as $group) $wrong .= '0123456789abcdefghjkmnpqrstvwxyz'[bindec($group)];
et_check(mp_et_verify($secret, $wrong) === null, 'row 1 wrong purpose label');
et_check(mp_et_verify($secret.'rotated', $token) === null, 'row 22 secret rotation');
foreach (['', 'short', str_repeat('x', 32).'CHANGE_ME_64_HEX'] as $badSecret) {
    et_check(mp_et_make($badSecret, 71) === null && mp_et_verify($badSecret, $token) === null, 'rows 1/22 unusable secret');
}

$mac = substr($token, 4);
foreach (['k01z-'.$mac, 'k0-'.$mac, 'k1z141z4-'.$mac, 'kzzzzzzzz-'.$mac, substr($token, 0, -1), $token.'0',
    $token."\0", $token."\n", ' '.$token, ...array_map(fn($c) => 'k1z-'.$c.substr($mac, 1), str_split('ilou'))] as $bad) {
    et_check(mp_et_verify($secret, $bad) === null, 'row 3 noncanonical input');
    et_check(mp_et_exchange_input($secret, json_encode(['enroll_token'=>$bad]))['status'] === 400, 'row 3 malformed input before lookup');
}
foreach ([1, 35, 36, 4294967295] as $id) et_check(mp_et_verify($secret, mp_et_make($secret, $id)) === $id, 'row 3 id boundary');
foreach ([0, -1, 4294967296] as $id) et_check(mp_et_make($secret, $id) === null, 'row 3 mint range');
et_check(mp_et_filename($secret, 71, ' -- ') === "Milepost-Client-$token.msi"
    && mp_et_filename($secret, 71, str_repeat('A', 39).' & B') === 'Milepost-'.str_repeat('A', 39).'-'.$token.'.msi', 'safe capped filenames');
et_check(mp_et_from_authorization(['HTTP_AUTHORIZATION'=>'Milepost-Enroll-Token '.strtoupper($token)]) === $token, 'header credential');
et_check(mp_et_from_authorization(['REDIRECT_HTTP_AUTHORIZATION'=>'Milepost-Enroll-Token '.$token]) === $token, 'forwarded authorization header');
foreach (['Bearer '.$token, 'Milepost-Enroll-Token '.$token."\n", 'Milepost-Enroll-Token '.$token.',junk'] as $badHeader)
    et_check(mp_et_from_authorization(['HTTP_AUTHORIZATION'=>$badHeader]) === null, 'closed authorization scheme');
et_check(mp_et_attempt($secret, 71, strtoupper($uid)) === 'a8667e336264bd59', 'row 12 independent key/device HMAC vector');

$reads = 0;
$unavailable = false;
$rows = [71=>['id'=>71,'key_value'=>str_repeat('a', 64),'is_active'=>0]];
$body = ['enroll_token'=>strtoupper($token), 'enrollment_key'=>str_repeat('b', 64), 'tenant_id'=>42, 'extra'=>'ignored',
    'agent_uid'=>$uid, 'hostname'=>'host'.$token.'suffix', 'os_name'=>strtoupper($token),
    'os_version'=>mp_et_make($secret, 72), 'agent_version'=>$token.' '.$token, 'enroll_stop'=>true];
foreach ([null, hash('sha256', random_bytes(32))] as $proposal) {
    $attempt = ['rotation_token_sha256'=>$proposal, 'os_name'=>'Linux'] + $body;
    et_check(mp_et_exchange_input($secret, json_encode($attempt))['status'] === 400 && $reads === 0,
        'the exchange cannot discard a rotation request and perform an ordinary enrollment');
}
$input = mp_et_exchange_input($secret, json_encode($body), $matched);
et_check($reads === 1 && $matched === $rows[71] && $input === [
    'agent_uid'=>$uid, 'hostname'=>'host[redacted]suffix', 'os_name'=>'[redacted]', 'os_version'=>'[redacted]',
    'agent_version'=>'[redacted] [redacted]', 'enroll_stop'=>true, 'enrollment_key'=>$rows[71]['key_value']
], 'rows 17/20 redacted closed fields, supplied key discarded, state decisions belong to enroll.php');
$prefix = 'k1-'.str_repeat('a', 23);
et_check(mp_et_exchange_input($secret, json_encode(['enroll_token'=>$token, 'hostname'=>$prefix.$token]))['hostname']
    === $prefix.'[redacted]', 'row 17 exact credential is removed even when another candidate overlaps it');
foreach (['agent_uid','hostname','os_name','os_version','agent_version','enroll_stop'] as $field) {
    et_check(mp_et_exchange_input($secret, json_encode([$field=>$token, 'enroll_token'=>$token]))[$field] === '[redacted]', 'row 17 redact '.$field);
}
$wire = json_encode(['enroll_token'=>$token]);
et_check(isset(mp_et_exchange_input($secret, str_pad($wire, 4096))['enrollment_key']), 'row 20 accepts 4096 bytes');
$extra = 0;
for ($depth = 0; $depth < 40; ++$depth) $extra = [$extra];
$deepExtra = json_encode(['enroll_token'=>$token, 'extra'=>$extra]);
et_check(mp_et_exchange_input($secret, $deepExtra) === ['enrollment_key'=>$rows[71]['key_value']], 'row 20 ignores nested extra fields');
$before = $reads;
foreach (['[]', '[{}]', 'null', '{', '{}', '{"enroll_token":42}', '{"enroll_token":[]}', str_pad($wire, 4097)] as $badBody)
    et_check(mp_et_exchange_input($secret, $badBody)['status'] === 400, 'row 20 invalid body');
et_check(mp_et_exchange_input('short', $wire)['status'] === 503 && $reads === $before, 'row 20 preconditions do no bookkeeping');
$forged = substr($token, 0, -1).'3';
$unknown = mp_et_exchange_input($secret, json_encode(['enroll_token'=>$forged]), $matched);
et_check($matched === null && $reads === $before && $unknown['enrollment_key'] === hash_hmac('sha256', 'unrecognized:'.$forged, mp_et_subkey($secret)), 'row 1 forged MAC uses a stand-in without a lookup');
$rows = [];
$deleted = mp_et_exchange_input($secret, $wire, $matched);
et_check($matched === null && $reads === $before + 1 && $deleted['enrollment_key'] === hash_hmac('sha256', 'unrecognized:'.$token, mp_et_subkey($secret)), 'deleted row uses the same stand-in rule');
$unavailable = true;
et_check(mp_et_exchange_input($secret, $wire, $matched) === ['status'=>503, 'error'=>'Enrollment unavailable'] && $matched === null,
    'an unavailable resolver produces a fixed 503 without a key or a refusal record');
echo "PASS S5 token and exchange input\n";
