<?php
/** Interactive-user tools never enter the privileged agent job queue. */
declare(strict_types=1);
require_once __DIR__.'/desktop_contract.php';
require_once __DIR__.'/desktop_transient.php';
require_once __DIR__.'/customer_portal.php';
require_once __DIR__.'/customer_device_operations.php';
require_once __DIR__.'/desktop_execution_guard.php';
require_once __DIR__.'/capabilities.php';

// Westy Companion for Mac 0.1 is chat-only: it may pair, report presence and be bound/renewed by
// Safeharbor. Every screen, control, shell and terminal path keeps calling desktop_agent() strictly.
const MP_DESKTOP_MAC_COMPANION_VERSIONS = ['0.1.0'];
const MP_DESKTOP_MAC_COMPANION_CAPABILITY = 'macos_westy_companion';
// A Companion sign-in lasts at most 30 days from Safeharbor's approval, which itself happens inside
// the person's 8 h web sign-in. The deadline is fixed when the pairing is first renewed and never
// moves; each renewal grants at most 30 more minutes, and revocation still ends it at once.
const MP_DESKTOP_AUTHORITY_MAX_SECONDS = 28800 + 2592000;
// A Companion signed in through automatic MSP-staff access keeps the 8 h web deadline, never 30
// days: staff often sign in on a client's shared PC (coordinator ruling, 2026-11-16).
const MP_DESKTOP_STAFF_AUTHORITY_MAX_SECONDS = 28800;

/** Signed in through automatic MSP-staff access: its access has no stored grant row behind it. */
function desktop_session_automatic_staff(PDO $pdo,array $session): bool
{
    $actor=json_decode((string)($session['actor_scope_json']??'null'),true);
    $reference=is_array($actor) && is_array($actor['access']??null) ? ($actor['access']['reference']??null) : null;
    if(!is_string($reference))return false;
    $q=tenant_prepare($pdo,'SELECT COUNT(*) FROM customer_subject_access WHERE tenant_id=? AND reference=?',(int)$session['tenant_id']);
    $q->execute([(int)$session['tenant_id'],$reference]);
    return (int)$q->fetchColumn()===0;
}

// Keep the matcher in its existing service file during per-file deployments.
// The mutual require_once loads declarations once, including for cold callers.
require_once __DIR__.'/desktop_service.php';

/** Stable across logons and secret rotation, specific to this installation and Windows account. */
function desktop_seat(array $session,array $agent): ?string
{
    $sid=$session['windows_sid']??null;$uid=$agent['agent_uid']??null;
    if(!is_string($sid)||preg_match('/\AS-1-(?:[0-9]+-){1,15}[0-9]+\z/D',$sid)!==1
        ||!is_string($uid)||preg_match('/\A[a-f0-9-]{36}\z/Di',$uid)!==1
        ||!isset($session['tenant_id'],$session['client_id'],$session['agent_id'],$agent['id'])
        ||(int)$agent['id']!==(int)$session['agent_id'])return null;
    return hash('sha256',"westy-companion-seat-v1\n{$session['tenant_id']}\n{$session['client_id']}\n{$session['agent_id']}\n"
        .strtolower($uid)."\n".$sid);
}

/** Proof, shared with Safeharbor through the signed-service secret, that a handoff came from the
 * Companion window this pairing was minted for rather than from a browser that only knows its id. */
function desktop_companion_proof(string $pairingId,array $config): string
{ return hash_hmac('sha256','westy-companion-portal-proof-v1:'.$pairingId,$config['service_secret']); }
function desktop_config(): array
{
    $config = cfg('desktop_companion',[]);
    if (!is_array($config) || !is_string($config['service_secret'] ?? null)
        || preg_match('/\A[a-f0-9]{64}\z/D',$config['service_secret']) !== 1
        || $config['service_secret'] === str_repeat('0',64)
        || ($config['native_origin']??null)!=='https://support.8westit.com'
        || desktop_origin($config['portal_origin'] ?? null) !== ($config['portal_origin'] ?? ''))
        throw new DesktopRefused('connection_unavailable',503);
    return $config;
}
function desktop_tenant_lock(PDO $pdo,int $tenant): string|false
{
    $query=$pdo->prepare('SELECT status FROM tenants WHERE id=? FOR UPDATE');
    $query->execute([$tenant]);
    return $query->fetchColumn();
}

final class DesktopTransaction
{
    /** @var WeakMap<PDO,int>|null Tenant rows locked at entry, before any consistent read. */
    private static ?WeakMap $lockedTenants = null;

    public static function holdsTenant(PDO $pdo, int $tenant): bool
    {
        return (self::$lockedTenants[$pdo] ?? null) === $tenant && $pdo->inTransaction();
    }

    public static function run(PDO $pdo, callable $run): mixed
    {
        if ($pdo->inTransaction() || !$pdo->beginTransaction()) throw new DesktopRefused('service_unavailable',503);
        $locks = self::$lockedTenants ??= new WeakMap();
        try {
            $tenant = tenant_bound();
            // Cleanup runs even if the row is missing or suspended. Only record a row we actually locked.
            if ($tenant !== null && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'sqlite'
                && desktop_tenant_lock($pdo,$tenant) !== false) {
                $locks[$pdo] = $tenant;
            }
            $result = $run();
            $pdo->commit();
            return $result;
        } catch (Throwable $error) {
            if ($pdo->inTransaction()) $pdo->rollBack();
            throw $error;
        } finally {
            unset($locks[$pdo]);
        }
    }
}

function desktop_transaction(PDO $pdo, callable $run): mixed
{
    return DesktopTransaction::run($pdo,$run);
}
function desktop_event(PDO $pdo,array $session,string $event,array $details=[],?string $action=null): void
{
    // Do not pass screen pixels, raw typed text, credentials or whole tool bodies here.
    $actor = json_decode((string)($session['actor_scope_json'] ?? 'null'),true);
    tenant_prepare($pdo,'INSERT INTO desktop_interactive_events
        (tenant_id,client_id,agent_id,session_id,task_id,conversation_id,origin_channel,subject,action_id,event,details_json,created_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,UTC_TIMESTAMP())')->execute([$session['tenant_id'],$session['client_id'],$session['agent_id'],
        $session['session_id'],$session['task_id']??null,$session['conversation_id']??null,$session['origin_channel']??null,
        $actor['subject']??null,$action,$event,json_encode($details,JSON_THROW_ON_ERROR)]);
}
function desktop_policy(PDO $pdo,bool $control): void
{
    $path=__DIR__.'/westy_capability_policy.php';
    if (!is_file($path)) throw new DesktopRefused('policy_unavailable',503);
    require_once $path;
    $policy=westy_policy_read($pdo,true);
    if ($policy===null || ($policy['capabilities']['screen_read']??null)!==true
        || ($control && ($policy['capabilities']['computer_use']??null)!==true))
        throw new DesktopRefused('capability_disabled',403);
}
function desktop_agent(PDO $pdo,int $tenant,int $agent,bool $lock=true,bool $allowMacCompanion=false): array
{
    if(tenant_require()!==$tenant)throw new DesktopRefused('tenant_mismatch',403);
    $status=null;
    if ($lock && !DesktopTransaction::holdsTenant($pdo,$tenant)) {
        // A caller-owned transaction may already have an older read view. Use the locking read's status.
        $status=desktop_tenant_lock($pdo,$tenant);
        $query=$pdo->prepare('SELECT a.* FROM agents a WHERE a.tenant_id=? AND a.id=? FOR UPDATE');
    } else {
        // On the locked path the entry lock predates the snapshot, so the join sees the current tenant status.
        $query=$pdo->prepare("SELECT a.*,t.status AS tenant_status FROM agents a JOIN tenants t ON t.id=a.tenant_id
            WHERE a.tenant_id=? AND a.id=?".($lock?' FOR UPDATE OF a':''));
    }
    $query->execute([$tenant,$agent]);$row=$query->fetch(PDO::FETCH_ASSOC);
    if ($status!==null && $row) $row['tenant_status']=$status;
    $platformAllowed=is_array($row)&&(stripos((string)($row['os_name']??''),'windows')!==false
        || ($allowMacCompanion&&desktop_agent_is_mac_companion($row)));
    if (!$row || $row['tenant_status']!=='active' || !empty($row['is_archived']) || !empty($row['isolated'])
        || (int)($row['client_id']??0)<1 || !$platformAllowed)
        throw new DesktopRefused('device_unavailable',403);
    return $row;
}
/** A stable Mac 0.6.0+ build that advertises the companion pairing broker. */
function desktop_agent_is_mac_companion(array $row): bool
{
    return mp_agent_platform($row)==='macos'&&mp_agent_supports_capability($row,MP_DESKTOP_MAC_COMPANION_CAPABILITY);
}
function desktop_scope(array $scope): array
{
    // Reuse the established exact customer identity schema and current revocation check.
    $checked=mp_cp_request(json_encode(['action'=>'devices','scope'=>$scope,'input'=>['after'=>0]],JSON_THROW_ON_ERROR));
    mp_cp_authorized($checked['scope']);return $checked['scope'];
}
/** How long one full proof stands for the steps of a running computer task, in seconds. */
const MP_DESKTOP_AUTHORITY_RECENT_SECONDS = 5;
/** endpoint_shell_presence.policy_version of a proof marker. Never 1 or 2, which mean presence. */
const MP_DESKTOP_AUTHORITY_MARKER = 10;

/** What a proof covered: 1 presence (sign-in and customer link), 2 screen (plus the screen
 * policy and an operating role), 3 control (plus the computer-use policy). A stronger proof
 * covers the weaker ones. Any other check, diagnostics included, is never taken from a marker. */
function desktop_authority_level(bool $control,?bool $screen): ?int
{
    if($screen===null)return $control?null:1;
    return $screen===true?($control?3:2):null;
}
function desktop_authority_marker(array $session,int $level): string
{ return substr(hash('sha256','desktop-authority-v1:'.$level.':'.$session['tenant_id'].':'.$session['agent_id'].':'.$session['session_id']),0,32); }
/** True when a full proof at this level or stronger passed for this pairing within the last
 * few seconds. A deployment without the presence table simply never has one. */
function desktop_authority_recent(PDO $pdo,array $session,int $level): bool
{
    $markers=[];for($covers=$level;$covers<=3;$covers++)$markers[]=desktop_authority_marker($session,$covers);
    try{
        return tenant_query($pdo,'SELECT 1 FROM endpoint_shell_presence WHERE tenant_id=? AND agent_id=? AND policy_version=?
            AND session_id IN ('.implode(',',array_fill(0,count($markers),'?')).')
            AND last_seen_at>UTC_TIMESTAMP()-INTERVAL '.MP_DESKTOP_AUTHORITY_RECENT_SECONDS.' SECOND AND last_seen_at<=UTC_TIMESTAMP() LIMIT 1',
            [$session['tenant_id'],$session['agent_id'],MP_DESKTOP_AUTHORITY_MARKER,...$markers])->fetchColumn()!==false;
    }catch(PDOException $error){if(($error->errorInfo[1]??0)===1146)return false;throw $error;}
}
/** Written inside the request's own transaction, so a request that fails leaves no marker. */
function desktop_authority_remember(PDO $pdo,array $session,int $level): void
{
    try{
        tenant_query($pdo,'INSERT INTO endpoint_shell_presence(session_id,tenant_id,agent_id,policy_version,last_seen_at) VALUES(?,?,?,?,UTC_TIMESTAMP())
            ON DUPLICATE KEY UPDATE policy_version='.MP_DESKTOP_AUTHORITY_MARKER.',last_seen_at=UTC_TIMESTAMP()',
            [desktop_authority_marker($session,$level),$session['tenant_id'],$session['agent_id'],MP_DESKTOP_AUTHORITY_MARKER]);
    }catch(PDOException $error){if(($error->errorInfo[1]??0)!==1146)throw $error;}
}
/**
 * $recent is for the steps of a running computer task only (poll, lease, queueing a call, its
 * result). They are authorized once, in full, and then rest on that proof for a few seconds:
 * the sign-in, the customer link, the role and the tenant policy are proved again at most every
 * MP_DESKTOP_AUTHORITY_RECENT_SECONDS. Every step still checks, at once and every time, that the
 * pairing has not expired and that the computer is this client's, active and not isolated; its
 * caller checks that the task was not stopped. Pairing, renewal and starting a task never pass
 * $recent, so they always prove in full. $rested reports whether this call rested on a proof.
 */
function desktop_authority(PDO $pdo,array $session,bool $control=false,?bool $screen=true,bool $recent=false,?bool &$rested=null): array
{
    $rested=false;
    if (!$pdo->inTransaction() || strtotime($session['expires_at'].' UTC')<=time()) throw new DesktopRefused('session_expired',403);
    // Presence, binding, state and renewal (no control, screen=null) carry no execution authority,
    // so only they admit the chat-only Mac companion. Screen, control, shell and terminal stay Windows-only.
    $agent=desktop_agent($pdo,(int)$session['tenant_id'],(int)$session['agent_id'],true,!$control&&$screen===null);
    if ((int)$agent['client_id']!==(int)$session['client_id']) throw new DesktopRefused('device_reassigned',403);
    $level=$recent?desktop_authority_level($control,$screen):null;
    if ($level!==null && desktop_authority_recent($pdo,$session,$level)) { $rested=true; return $agent; }
    $scope=desktop_scope(json_decode((string)$session['actor_scope_json'],true,12,JSON_THROW_ON_ERROR));
    try { $binding=mp_cp_binding($pdo,mp_cp_config(cfg('customer_portal',[])),$scope,true); }
    finally { tenant_bind((int)$session['tenant_id']); }
    if ($binding['tenant_id']!==(int)$session['tenant_id'] || $binding['client_id']!==(int)$session['client_id']
        || !in_array($scope['role'],MP_CP_ROLES,true)) throw new DesktopRefused('actor_unavailable',403);
    // Every employee of the company may use Westy Companion on any of its own computers: no
    // per-device invite (customer_device_access) gates it. A viewer may only sign in and chat:
    // presence, binding, state and renewal. Anything that reads the screen, acts or runs a tool
    // needs an owner, admin or staff role.
    if (($control || $screen!==null) && !in_array($scope['role'],MP_CP_OPERATE_ROLES,true))
        throw new DesktopRefused('read_only',403);
    if($screen===true)desktop_policy($pdo,$control);
    elseif($screen===false) {
        require_once __DIR__.'/westy_capability_policy.php';
        if(!westy_policy_allows($pdo,'diagnostics'))throw new DesktopRefused('capability_disabled',403);
    }
    if ($level!==null) desktop_authority_remember($pdo,$session,$level);
    return $agent;
}
/** A pairing signed in by a viewer: it may chat, never run anything on the computer. */
function desktop_session_chat_only(array $session): bool
{
    $actor=json_decode((string)($session['actor_scope_json']??'null'),true);
    return is_array($actor)&&!in_array($actor['role']??'',MP_CP_OPERATE_ROLES,true);
}
function desktop_session(PDO $pdo,string $id,int $tenant,int $client,bool $lock=true): array
{
    if(tenant_require()!==$tenant)throw new DesktopRefused('tenant_mismatch',403);
    if(!desktop_id($id))throw new DesktopRefused('invalid_session',400);
    $q=tenant_prepare($pdo,"SELECT s.*,COALESCE(NULLIF(a.display_name,''),a.hostname) AS device_name
        FROM desktop_interactive_sessions s JOIN agents a ON a.tenant_id=s.tenant_id AND a.id=s.agent_id
        WHERE s.session_id=? AND s.tenant_id=? AND a.tenant_id=? AND s.client_id=?".($lock?' FOR UPDATE':''));
    $q->execute([$id,$tenant,$tenant,$client]);$row=$q->fetch(PDO::FETCH_ASSOC);
    if(!$row)throw new DesktopRefused('session_unavailable',404);return $row;
}
/** Separate negotiated native presence; ordinary legacy polls cannot renew. */
function desktop_connection_marker(array $session):string
{ return substr(hash('sha256','desktop-connection-renewal-v1:'.$session['tenant_id'].':'.$session['agent_id'].':'.$session['session_id']),0,32); }

function desktop_connection_presence(PDO $pdo,array $session):void
{
    if(!endpoint_terminal_installed($pdo))throw new DesktopRefused('desktop_upgrade_required');
    desktop_authority($pdo,$session,false,null);
    tenant_query($pdo,'INSERT INTO endpoint_shell_presence(session_id,tenant_id,agent_id,policy_version,last_seen_at) VALUES(?,?,?,1,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE policy_version=1,last_seen_at=UTC_TIMESTAMP()',
        [desktop_connection_marker($session),$session['tenant_id'],$session['agent_id']]);
    tenant_query($pdo,'UPDATE desktop_interactive_sessions SET last_native_at=UTC_TIMESTAMP() WHERE tenant_id=? AND session_id=?',[$session['tenant_id'],$session['session_id']]);
}

function desktop_connection_renew(PDO $pdo,array $session,array $input):array
{
    // The signed service checks the exact actor and current issuer/customer authority
    // using the tenant -> agent -> session -> action lock order.
    $now=time();
    if(!is_int($input['issued_at'])||!is_int($input['authority_expires_at'])
        ||$input['issued_at']<=0||$input['issued_at']>$now||$input['authority_expires_at']<=$now
        ||$input['authority_expires_at']-$input['issued_at']>MP_DESKTOP_AUTHORITY_MAX_SECONDS
        ||!is_string($input['authority_key'])||!preg_match('/\A[a-f0-9]{64}\z/D',$input['authority_key'])
        ||in_array($session['state'],['pairing','revoked','expired'],true)||strtotime($session['expires_at'].' UTC')<=$now)
        throw new DesktopRefused('session_expired',403);
    if($input['authority_expires_at']-$input['issued_at']>MP_DESKTOP_STAFF_AUTHORITY_MAX_SECONDS
        &&desktop_session_automatic_staff($pdo,$session))throw new DesktopRefused('session_expired',403);
    if(!endpoint_terminal_installed($pdo))throw new DesktopRefused('desktop_upgrade_required');
    $present=tenant_query($pdo,'SELECT last_seen_at FROM endpoint_shell_presence WHERE tenant_id=? AND agent_id=? AND session_id=? AND policy_version=1 AND last_seen_at>UTC_TIMESTAMP()-INTERVAL 15 SECOND AND last_seen_at<=UTC_TIMESTAMP() FOR UPDATE',
        [$session['tenant_id'],$session['agent_id'],desktop_connection_marker($session)])->fetchColumn();
    if($present===false)throw new DesktopRefused('companion_offline');
    $authority=['issued_at'=>$input['issued_at'],'expires_at'=>$input['authority_expires_at'],'key'=>$input['authority_key']];
    $prior=tenant_query($pdo,"SELECT details_json FROM desktop_interactive_events WHERE tenant_id=? AND session_id=? AND event='connection_authorized' ORDER BY id LIMIT 1",
        [$session['tenant_id'],$session['session_id']])->fetchColumn();
    if($prior!==false){
        $stored=json_decode($prior,true,8,JSON_THROW_ON_ERROR);
        if(!is_array($stored)||!desktop_keys($stored,array_keys($authority)))throw new DesktopRefused('actor_unavailable',403);
        foreach($authority as $key=>$value)if($stored[$key]!==$value)throw new DesktopRefused('actor_unavailable',403);
    }
    else desktop_event($pdo,$session,'connection_authorized',$authority);
    // Recheck time after authority/presence work. Neither task nor action state,
    // epoch, deadline, approval, consumed input or execution journal is renewed.
    $now=time();if(strtotime($session['expires_at'].' UTC')<=$now||$input['authority_expires_at']<=$now)throw new DesktopRefused('session_expired',403);
    $expires=min($now+1800,$input['authority_expires_at']);
    tenant_query($pdo,'UPDATE desktop_interactive_sessions SET expires_at=? WHERE tenant_id=? AND session_id=?',
        [gmdate('Y-m-d H:i:s',$expires),$session['tenant_id'],$session['session_id']]);
    return ['version'=>1,'session_id'=>$session['session_id'],'expires_at'=>$expires,'authority_expires_at'=>$input['authority_expires_at'],'server_unix'=>$now];
}
/**
 * Validate one platform's exact pairing identity. The storage columns are named for the first
 * (Windows) companion; macOS values are namespaced (macos-uid-*, macos-session-*) so they can never
 * parse as a Windows SID, and the kernel-attested audit session takes the per-logon session slot.
 *
 * @return array{sid:string,logon:string,session:int}
 */
function desktop_pair_identity(array $authenticatedAgent,array $input): array
{
    if(mp_agent_platform($authenticatedAgent)==='macos'){
        if(!desktop_keys($input,['contract','macos_uid','macos_session','companion_version'])
            ||$input['contract']!==MP_DESKTOP_CONTRACT
            ||!is_int($input['macos_uid'])||$input['macos_uid']<501||$input['macos_uid']>2147483647
            ||!is_int($input['macos_session'])||$input['macos_session']<1||$input['macos_session']>2147483647
            ||!in_array($input['companion_version'],MP_DESKTOP_MAC_COMPANION_VERSIONS,true))throw new DesktopRefused('invalid_request',400);
        return ['sid'=>'macos-uid-'.$input['macos_uid'],
            'logon'=>'macos-session-'.$input['macos_session'].'-uid-'.$input['macos_uid'],'session'=>$input['macos_session']];
    }
    if(!desktop_keys($input,['contract','windows_sid','logon_sid','windows_session','companion_version'])
        ||$input['contract']!==MP_DESKTOP_CONTRACT || !is_string($input['windows_sid'])
        ||preg_match('/\AS-1-(?:[0-9]+-){1,15}[0-9]+\z/D',$input['windows_sid'])!==1
        ||!is_string($input['logon_sid'])||preg_match('/\AS-1-5-5-[0-9]+-[0-9]+\z/D',$input['logon_sid'])!==1
        ||!is_int($input['windows_session'])||$input['windows_session']<1||$input['windows_session']>65535
        ||!in_array($input['companion_version'],['0.1.0','0.1.1','0.1.2'],true))throw new DesktopRefused('invalid_request',400);
    return ['sid'=>$input['windows_sid'],'logon'=>$input['logon_sid'],'session'=>$input['windows_session']];
}
function desktop_pair(PDO $pdo,array $authenticatedAgent,array $input): array
{
    $identity=desktop_pair_identity($authenticatedAgent,$input);
    $config=desktop_config();$tenant=(int)$authenticatedAgent['tenant_id'];
    return desktop_transaction($pdo,static function()use($pdo,$authenticatedAgent,$identity,$config,$tenant):array{
        tenant_bind($tenant);
        $agent=desktop_agent($pdo,$tenant,(int)$authenticatedAgent['id'],true,true);
        // The locked row decides again: the platform cannot change between validation and minting.
        if((mp_agent_platform($agent)==='macos')!==(mp_agent_platform($authenticatedAgent)==='macos'))
            throw new DesktopRefused('device_unavailable',403);
        $active=tenant_prepare($pdo,"SELECT COUNT(*) FROM desktop_interactive_sessions WHERE tenant_id=? AND agent_id=? AND created_at>UTC_TIMESTAMP()-INTERVAL 1 MINUTE");
        $active->execute([$tenant,$agent['id']]);if((int)$active->fetchColumn()>=12)throw new DesktopRefused('rate_limit',429);
        $prior=tenant_prepare($pdo,"SELECT * FROM desktop_interactive_sessions WHERE tenant_id=? AND agent_id=? AND windows_session=? AND logon_sid=? AND state NOT IN ('revoked','expired') FOR UPDATE");
        $prior->execute([$tenant,$agent['id'],$identity['session'],$identity['logon']]);
        foreach($prior->fetchAll(PDO::FETCH_ASSOC) as $old){
            desktop_stop($pdo,$old,'pairing_replaced');
            tenant_prepare($pdo,"UPDATE desktop_interactive_sessions SET state='revoked' WHERE tenant_id=? AND session_id=?")->execute([$tenant,$old['session_id']]);
        }
        $id=bin2hex(random_bytes(16));$capability=bin2hex(random_bytes(32));$expires=time()+1800;
        tenant_prepare($pdo,"INSERT INTO desktop_interactive_sessions(session_id,tenant_id,client_id,agent_id,native_capability_hash,
            windows_sid,logon_sid,windows_session,state,last_native_at,created_at,expires_at)
            VALUES(?,?,?,?,?,?,?,?,'pairing',UTC_TIMESTAMP(),UTC_TIMESTAMP(),?)")
            ->execute([$id,$tenant,$agent['client_id'],$agent['id'],hash('sha256',$capability),$identity['sid'],
                $identity['logon'],$identity['session'],gmdate('Y-m-d H:i:s',$expires)]);
        $row=desktop_session($pdo,$id,$tenant,(int)$agent['client_id']);desktop_event($pdo,$row,'pairing_created');
        return ['ok'=>true,'contract'=>MP_DESKTOP_CONTRACT,'pairing_id'=>$id,'native_capability'=>$capability,
            'native_url'=>$config['native_origin'].'/api/desktop_native.php',
            'portal_url'=>$config['portal_origin'].'/portal/desktop.php?pair='.$id
                // Only the Windows Companion receives this proof, in a fragment that no server or log sees.
                // Safeharbor grants the 30-day Companion sign-in only to a handoff that presents it. The Mac
                // Companion 0.1 accepts exactly ?pair=<id>, so it keeps the ordinary 8 h web deadline.
                .(mp_agent_platform($agent)==='macos'?'':'#companion='.desktop_companion_proof($id,$config)),'expires_at'=>$expires];
    });
}
function desktop_stop(PDO $pdo,array $session,string $reason): void
{
    require_once __DIR__.'/endpoint_shell.php';
    if(endpoint_shell_installed($pdo)){
        $shells=tenant_query($pdo,"SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND session_id=? AND state IN ('queued','claimed','running') FOR UPDATE",[$session['tenant_id'],$session['session_id']]);
        foreach($shells->fetchAll(PDO::FETCH_ASSOC) as $shell){
            $state=$shell['state']==='running'?'unknown':'cancelled';
            endpoint_shell_terminate($pdo,$shell,$state,'shell_stopped',['reason'=>$reason]);
        }
    }
    $cleanupFailed=false;
    $observationMetadata=json_decode((string)($session['last_observation_json']??'null'),true);
    try{desktop_transient_forget($observationMetadata['review_payload']??null);}catch(Throwable){$cleanupFailed=true;}
    try{desktop_transient_forget($session['observation_payload']??null);}catch(Throwable){$cleanupFailed=true;}
    $pending=tenant_prepare($pdo,"SELECT action_payload FROM desktop_interactive_actions WHERE tenant_id=? AND session_id=? AND task_id=? AND state IN ('queued','claimed') FOR UPDATE");
    $pending->execute([$session['tenant_id'],$session['session_id'],$session['task_id']]);
    foreach($pending->fetchAll(PDO::FETCH_COLUMN) as $payload)
        try{desktop_transient_forget($payload);}catch(Throwable){$cleanupFailed=true;}
    // A pairing that has ended stays ended: its native capability must never resolve again.
    tenant_prepare($pdo,"UPDATE desktop_interactive_sessions SET state=IF(state IN ('revoked','expired'),state,'stopped'),observation_payload=NULL,
        observation_request_id=NULL,observation_expires_at=NULL,last_observation_json=NULL,
        intent='',display_name='',target_json=NULL,allowed_origins_json=NULL WHERE tenant_id=? AND session_id=?")
        ->execute([$session['tenant_id'],$session['session_id']]);
    tenant_prepare($pdo,"UPDATE desktop_interactive_actions SET state=CASE WHEN state='claimed' THEN 'unknown' ELSE 'cancelled' END,
        action_payload=NULL,finished_at=UTC_TIMESTAMP() WHERE tenant_id=? AND session_id=? AND task_id=? AND state IN ('queued','claimed')")
        ->execute([$session['tenant_id'],$session['session_id'],$session['task_id']]);
    if(!in_array($session['state'],['stopped','revoked','expired'],true))desktop_event($pdo,$session,'stopped',['reason'=>$reason]);
    if($cleanupFailed)desktop_event($pdo,$session,'transient_cleanup_required');
}
function desktop_service_auth(PDO $pdo,string $body,array $server,int $now): void
{
    $config=desktop_config();$ts=$server['HTTP_X_PORTAL_TIMESTAMP']??null;$nonce=$server['HTTP_X_PORTAL_NONCE']??null;
    $signature=$server['HTTP_X_PORTAL_SIGNATURE']??null;
    if(($server['REQUEST_METHOD']??'')!=='POST'||($server['REQUEST_URI']??'')!==MP_DESKTOP_SERVICE_PATH
        ||strlen($body)>131072||!is_string($ts)||preg_match('/\A[0-9]{10}\z/D',$ts)!==1||abs($now-(int)$ts)>60
        ||!desktop_id($nonce)||!is_string($signature)||preg_match('/\A[a-f0-9]{64}\z/D',$signature)!==1
        ||!hash_equals(hash_hmac('sha256',desktop_service_preimage($ts,$nonce,$body),$config['service_secret']),$signature))
        throw new DesktopRefused('service_authentication',401);
    try{$pdo->prepare('INSERT INTO service_nonces(nonce) VALUES(?)')->execute([$nonce]);}
    catch(PDOException $error){if($error->getCode()==='23000')throw new DesktopRefused('service_replay',401);throw $error;}
}
