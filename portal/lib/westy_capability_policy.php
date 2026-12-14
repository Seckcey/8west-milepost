<?php
/** Tenant restrictions narrow supported capabilities; they never authorize a command. */
declare(strict_types=1);
require_once __DIR__.'/bootstrap.php';
require_once __DIR__.'/tenancy.php';

function westy_capability_catalog(): array
{
    return [
        'diagnostics'=>['label'=>'Computer checks','help'=>'Read recorded hardware and run supported fixed diagnostics.'],
        'automatic_diagnostics'=>['label'=>'Automatic diagnostics','help'=>'Run reviewed checks without an extra prompt.'],
        'automatic_updates'=>['label'=>'Automatic Windows and driver updates','help'=>'Off by default. Allow the server-planned update stage to install exact updates from the current scan. Other commands still need their own authority.'],
        'computer_restart'=>['label'=>'Computer restart (not used)','help'=>'This setting has no effect. A person must restart the computer.'],
        'component_cleanup'=>['label'=>'Component store cleanup on a low system drive','help'=>'Runs Windows component store cleanup (DISM) when drive C: is critically low and clearing temporary files would not be enough. Older versions of updated Windows components are removed and cannot be restored.'],
        'alert_automation'=>['label'=>'Alert investigation','help'=>'Investigate supported alerts automatically, with bounded work and an audit trail.'],
        'low_risk_actions'=>['label'=>'Reviewed low-risk actions','help'=>'Allow only explicitly reviewed automatic actions. This never approves a destructive or disruptive action.'],
        'temporary_cleanup'=>['label'=>'Temporary-file cleanup','help'=>'Remove files older than seven days from Windows Temp and signed-out workstation profiles. A recent or busy file protects its whole folder. Servers clean only files directly in Windows Temp. Each run needs exact approval or an administrator’s allow on the client’s Autonomy tab.'],
        'print_repair'=>['label'=>'Print-service repair','help'=>'Restart the Print Spooler or clear its queue. Each repair needs exact approval unless the client’s Autonomy tab allows it to run automatically for work Westy does by itself. Clearing the queue permanently discards every user’s pending print jobs.'],
        'screen_read'=>['label'=>'Read the desktop','help'=>'Available only with a supported companion and an active user-authorized control session.'],
        'computer_use'=>['label'=>'Desktop and browser interaction','help'=>'Available only with a supported companion and an active control session. Stop ends control; dangerous actions still require exact approval.'],
        'shell_commands'=>['label'=>'General commands','help'=>'Run commands for the requested task. In your chat, Westy always asks before running a command it wrote itself. The client’s Autonomy tab sets the approval level for work Westy does by itself. Requires file and repair access.'],
        'file_access'=>['label'=>'Files','help'=>'Read and change files for the requested task. Turning this off also disables general commands.'],
        'system_tools'=>['label'=>'Administrator tools','help'=>'Use the authenticated endpoint service for system work, including background alert repairs.'],
        'network_topology'=>['label'=>'Network map','help'=>'Off until an administrator turns it on, because it sends the client’s saved network map (device names, addresses, links and recent changes) to your AI provider. Westy can then describe and draw the network map of the client an administrator is asking about, point out what changed, and suggest link fixes that an administrator accepts or dismisses. Read-only; like the network page, technicians cannot use it.'],
    ];
}

/** Capabilities added after policies were first stored. A stored policy without one keeps its default. */
function westy_policy_later_capabilities(): array
{ return ['network_topology','automatic_updates','computer_restart','component_cleanup']; }

/**
 * Capabilities that start OFF for every workspace, stored or new, until an administrator turns them on.
 * network_topology sends customer network data to the AI provider, so it is opt-in.
 */
function westy_policy_default_off(): array
{ return ['network_topology','automatic_updates','computer_restart','component_cleanup']; }

/**
 * Read-only tools Westy may use while answering. Each names the capability that gates it, the scope it
 * is bound to and the roles it may answer for: never wider than the page that shows the same data. A tool
 * takes no argument from the model: the server binds it to the conversation's tenant and client, so a
 * reply cannot point it at another workspace or client.
 */
function westy_read_tool_catalog(): array
{
    return [
        // The network page and its JSON endpoint are administrator-only, so the tool is too.
        'get_network_topology'=>['capability'=>'network_topology','binding'=>'tenant_client','read_only'=>true,
            'roles'=>['admin'],
            'description'=>'The saved automatic network map of the client this conversation is about, with administrators\' edits applied: devices, classed links and recent changes.'],
    ];
}

function westy_read_tool_allowed(PDO $pdo,string $tool): bool
{
    $entry=westy_read_tool_catalog()[$tool]??null;
    return is_array($entry)&&($entry['read_only']??false)===true&&westy_policy_allows($pdo,(string)$entry['capability']);
}

/** Whether the signed-in user's role may receive this tool's data. Unknown tools and roles never may. */
function westy_read_tool_role_allowed(string $tool,string $role): bool
{
    $entry=westy_read_tool_catalog()[$tool]??null;
    return is_array($entry)&&in_array($role,is_array($entry['roles']??null)?$entry['roles']:[],true);
}

function westy_policy_defaults(): array
{
    $defaults=array_fill_keys(array_keys(westy_capability_catalog()),true);
    foreach(westy_policy_default_off() as $key)$defaults[$key]=false;
    return $defaults;
}

/** Missing pre-release storage retains legacy behavior; malformed or inaccessible storage throws. */
function westy_policy_installed(PDO $pdo): bool
{
    $present=0;
    foreach(['westy_tenant_policies'=>'tenant_id,revision,capabilities_json','westy_automatic_intake'=>'tenant_id,revision,after_alert_id,stopped',
        'westy_automatic_queue_origins'=>'tenant_id,queue_id,policy_revision'] as $table=>$columns){
        try{$pdo->query('SELECT '.$columns.' FROM '.$table.' LIMIT 0');$present++;}
        catch(PDOException $e){
            if(($e->errorInfo[1]??null)===1146||($pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='sqlite'&&str_contains($e->getMessage(),'no such table')))continue;
            throw $e;
        }
    }
    if($present!==0&&$present!==3)throw new RuntimeException('Westy policy storage is incomplete');
    return $present===3;
}

function westy_policy_validate(mixed $values,bool $legacy=false): array
{
    $later=westy_policy_later_capabilities();
    if($legacy&&is_array($values)&&count($values)===8
        &&array_diff(array_keys($values),array_diff(array_keys(westy_policy_defaults()),['shell_commands','file_access','system_tools'],$later))===[])
        $values+=['shell_commands'=>true,'file_access'=>true,'system_tools'=>true];
    // A policy stored before a later capability existed keeps that capability at its default. Only a
    // missing later capability is filled; any other gap or unknown key is still refused below.
    $missing=$legacy&&is_array($values)?array_values(array_diff(array_keys(westy_policy_defaults()),array_keys($values))):[];
    if($missing!==[]&&array_diff($missing,$later)===[])foreach($missing as $key)$values[$key]=westy_policy_defaults()[$key];
    if(!is_array($values)||count($values)!==count(westy_policy_defaults())
        ||array_diff(array_keys($values),array_keys(westy_policy_defaults())))throw new InvalidArgumentException('Invalid Westy capability policy');
    foreach($values as $value)if(!is_bool($value))throw new InvalidArgumentException('Invalid Westy capability choice');
    return array_replace(westy_policy_defaults(),$values);
}

/** Re-read at start, queueing and delivery. No cache can retain a revoked capability. */
function westy_policy_read(PDO $pdo,bool $lock=false): ?array
{
    // dangerous_actions_require_approval is retained for compatibility. Staff execution now uses
    // the per-client C4 level; customer/Companion terminal authority remains separately fenced.
    if(!westy_policy_installed($pdo))return null;
    $suffix=$lock&&$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)!=='sqlite'?' FOR UPDATE':'';
    $row=tenant_query($pdo,'SELECT revision,capabilities_json FROM westy_tenant_policies WHERE tenant_id=?'.$suffix,[tenant_require()])->fetch(PDO::FETCH_ASSOC);
    if(!$row)return ['version'=>1,'revision'=>0,'capabilities'=>westy_policy_defaults(),'dangerous_actions_require_approval'=>true];
    if((int)$row['revision']<1)throw new RuntimeException('Invalid Westy policy revision');
    return ['version'=>1,'revision'=>(int)$row['revision'],
        'capabilities'=>westy_policy_validate(json_decode($row['capabilities_json'],true,8,JSON_THROW_ON_ERROR),true),
        'dangerous_actions_require_approval'=>true];
}

function westy_policy_allows(PDO $pdo,string $capability): bool
{
    if(!array_key_exists($capability,westy_policy_defaults()))return false;
    $policy=westy_policy_read($pdo,$pdo->inTransaction());
    // Legacy releases have no desktop-consent policy. Only their existing server
    // capabilities keep the legacy fallback; new desktop and default-off capabilities fail closed.
    return $policy===null
        ?!in_array($capability,array_merge(['screen_read','computer_use','shell_commands','file_access','system_tools'],westy_policy_default_off()),true)
        :$policy['capabilities'][$capability];
}

/** Optimistic revision plus current tenant/admin locks prevents lost updates and cross-tenant writes. */
function westy_policy_save(PDO $pdo,int $actor,int $revision,array $capabilities): array
{
    $values=westy_policy_validate($capabilities);$tid=tenant_require();
    return mp_active_tenant_write($pdo,$tid,static function()use($pdo,$actor,$revision,$values,$tid):array{
        $suffix=$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)!=='sqlite'?' FOR UPDATE':'';
        $user=tenant_query($pdo,"SELECT id FROM users WHERE tenant_id=? AND id=? AND role='admin' AND is_active=1".$suffix,[$tid,$actor])->fetchColumn();
        if(!$user)throw new RuntimeException('Only a current tenant administrator can change Westy restrictions');
        $old=westy_policy_read($pdo,true);
        if($old===null)throw new RuntimeException('Westy policy storage is not installed');
        if($revision!==$old['revision'])throw new RuntimeException('Westy settings changed; reload before saving');
        $json=json_encode($values,JSON_THROW_ON_ERROR);$next=$revision+1;
        if($revision===0)tenant_query($pdo,'INSERT INTO westy_tenant_policies(tenant_id,revision,capabilities_json,updated_by,updated_at) VALUES(?,?,?,?,?)',[$tid,$next,$json,$actor,gmdate('Y-m-d H:i:s')]);
        else tenant_query($pdo,'UPDATE westy_tenant_policies SET revision=?,capabilities_json=?,updated_by=?,updated_at=? WHERE tenant_id=? AND revision=?',[$next,$json,$actor,gmdate('Y-m-d H:i:s'),$tid,$revision]);
        mp_audit_write($pdo,$tid,$actor,null,'westy_policy_updated','revision='.$next.' capabilities='.$json,'',true);
        return westy_policy_read($pdo,true);
    });
}

/** A stored personal Ask first always means ask, including the original seeded value. */
function westy_policy_user_level(PDO $pdo,int $userId,string $raw): string
{
    if(!in_array($raw,['ask','auto','yolo'],true))return 'ask';
    $policy=westy_policy_read($pdo,$pdo->inTransaction());
    if($policy===null)return $raw;
    if(!$policy['capabilities']['automatic_diagnostics'])return 'ask';
    return $raw;
}

function westy_intake_state(PDO $pdo,bool $lock=false): array
{
    if(!westy_policy_installed($pdo))throw new RuntimeException('Westy policy storage is not installed');
    $suffix=$lock&&$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)!=='sqlite'?' FOR UPDATE':'';
    $row=tenant_query($pdo,'SELECT revision,after_alert_id,stopped FROM westy_automatic_intake WHERE tenant_id=?'.$suffix,[tenant_require()])->fetch(PDO::FETCH_ASSOC);
    if(!$row)return ['revision'=>0,'after_alert_id'=>0,'stopped'=>false];
    if((int)$row['revision']<1||!in_array((int)$row['stopped'],[0,1],true))throw new RuntimeException('Invalid Westy intake state');
    return ['revision'=>(int)$row['revision'],'after_alert_id'=>(int)$row['after_alert_id'],'stopped'=>(bool)$row['stopped']];
}

/** Caller holds the queue mutex; tenant locking and revisions also fence stale transitions. */
function westy_intake_update(PDO $pdo,int $revision,int $cursor,bool $stopped,?int $actor=null): array
{
    if($cursor<0)throw new InvalidArgumentException('Invalid intake cursor');
    return mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$revision,$cursor,$stopped,$actor):array{
        $current=westy_intake_state($pdo,true);
        if($current['revision']!==$revision)throw new RuntimeException('Alert investigation changed; reload before continuing');
        $values=[$revision+1,$cursor,(int)$stopped,$actor,gmdate('Y-m-d H:i:s'),tenant_require()];
        if($revision===0)tenant_query($pdo,'INSERT INTO westy_automatic_intake(revision,after_alert_id,stopped,changed_by,updated_at,tenant_id) VALUES(?,?,?,?,?,?)',$values);
        else tenant_query($pdo,'UPDATE westy_automatic_intake SET revision=?,after_alert_id=?,stopped=?,changed_by=?,updated_at=? WHERE tenant_id=?',$values);
        return westy_intake_state($pdo,true);
    });
}

function westy_intake_resume(PDO $pdo,int $actor,int $revision): void
{
    mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$actor,$revision):void{
        $suffix=$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)!=='sqlite'?' FOR UPDATE':'';
        if(!tenant_query($pdo,"SELECT id FROM users WHERE tenant_id=? AND id=? AND role='admin' AND is_active=1".$suffix,[tenant_require(),$actor])->fetchColumn())throw new RuntimeException('Only a current workspace administrator can resume alert investigation');
        if(!westy_policy_allows($pdo,'diagnostics')||!westy_policy_allows($pdo,'automatic_diagnostics')||!westy_policy_allows($pdo,'alert_automation'))throw new RuntimeException('Enable the diagnostic and alert investigation capabilities before resuming');
        $state=westy_intake_state($pdo,true);
        if(!$state['stopped']||westy_queue_active($pdo)!==null)throw new RuntimeException('Wait for the current queue to finish stopping, then reload');
        westy_intake_update($pdo,$revision,$state['after_alert_id'],false,$actor);
        mp_audit_write($pdo,tenant_require(),$actor,null,'westy_intake_resume','revision='.($revision+1),'',true);
    });
}

function westy_queue_is_automatic(PDO $pdo,string $id): bool
{
    if(!westy_policy_installed($pdo))return false;
    return tenant_query($pdo,'SELECT queue_id FROM westy_automatic_queue_origins WHERE tenant_id=? AND queue_id=?'
        .($pdo->inTransaction()&&$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql'?' FOR UPDATE':''),[tenant_require(),$id])->fetchColumn()!==false;
}

function westy_automatic_queue_permitted(PDO $pdo,string $id): bool
{
    return !westy_queue_is_automatic($pdo,$id)||(westy_policy_allows($pdo,'alert_automation')
        &&westy_policy_allows($pdo,'automatic_diagnostics')&&!westy_intake_state($pdo,$pdo->inTransaction())['stopped']);
}
