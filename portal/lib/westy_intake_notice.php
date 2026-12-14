<?php
/** Read-only current intake and client Stop notices for staff. All stored dates are UTC. */
declare(strict_types=1);
require_once __DIR__.'/westy_alert_queue.php';
require_once __DIR__.'/westy_workflow.php';
require_once __DIR__.'/westy_stop.php';

function westy_intake_paused_clients(PDO $pdo,bool $forBanner=false):array
{
    try{
        $bannerColumns=$forBanner?'p.client_id,COUNT(*) OVER() AS total,':'';
        return tenant_query($pdo,"SELECT ".$bannerColumns."c.name,p.stopped_at AS since,
            CASE WHEN p.stopped_by IS NULL THEN 'the AI Supervisor'
                 ELSE COALESCE(NULLIF(TRIM(u.full_name),''),NULLIF(TRIM(u.username),''),'a staff member') END AS `by`
            FROM client_autonomy_policies p JOIN clients c ON c.tenant_id=p.tenant_id AND c.id=p.client_id
            LEFT JOIN users u ON u.tenant_id=p.tenant_id AND u.id=p.stopped_by
            WHERE p.tenant_id=? AND p.stopped_at IS NOT NULL ORDER BY c.name,p.client_id".($forBanner?' LIMIT 5':''),
            [tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
    }catch(PDOException $e){
        if(westy_stop_missing_table($pdo,$e))return []; // Before client Stops were installed.
        throw $e;
    }
}

function westy_intake_block_sentence(array $block):string
{
    $case='An earlier case (session '.(int)$block['session_id'].')';
    if($block['kind']==='stuck')return $case.' has a command with no confirmed result.';
    if($block['job_id']!==null)return $case.' is waiting for a command to finish.';
    return $case.' is still open or waiting for its ticket hand-off.';
}

function westy_intake_paused_label(array $client):string
{
    return $client['name'].' (paused by '.$client['by'].' on '.$client['since'].' UTC)';
}

function westy_intake_notices(PDO $pdo,?int $now=null):array
{
    $notices=[];
    try{
        $block=westy_intake_block($pdo,$now);
        if($block['alarm']??false){
            $notices[]=['level'=>'warn','text'=>'Westy has not been able to start new alert cases since '.$block['since'].' UTC. '
                .westy_intake_block_sentence($block).' Review the case history and its ticket.',
                'links'=>[['Open case history','westy_diag.php?session='.(int)$block['session_id']]]];
        }
    }catch(TenantScopeMissing|TenantNotScoped $e){throw $e;}
    catch(Throwable){/* Client pauses can still be shown if case history is unavailable. */}
    try{
        $claims=westy_claim_alarm($pdo,$now);
        if($claims['alarm']){
            $total=$claims['refused']+$claims['unanswered'];
            $notices[]=['level'=>'warn','text'=>"Safeharbor did not accept Westy's ticket claim for ".$total.($total===1?' alert':' alerts')
                .' in the last 24 hours ('.$claims['refused'].' refused, '.$claims['unanswered'].' never answered). '
                .'Westy did not work on those alerts. Latest: session '.$claims['latest_session'].' at '.$claims['latest_at']
                .' UTC. Check those tickets and the Safeharbor ticket link.',
                'links'=>[['Open latest case','westy_diag.php?session='.$claims['latest_session']]]];
        }
    }catch(TenantScopeMissing|TenantNotScoped $e){throw $e;}
    catch(Throwable){/* Other notices remain available. */}
    try{
        $clients=westy_intake_paused_clients($pdo,true);
        if($clients){
            $total=(int)$clients[0]['total'];
            $labels=$links=[];
            foreach($clients as $client){
                $labels[]=westy_intake_paused_label($client);
                $links[]=[$client['name'].' autonomy settings','client_autonomy.php?id='.(int)$client['client_id']];
            }
            $more=$total-count($clients);
            $notices[]=['level'=>'warn','text'=>'Westy is paused for '.$total.($total===1?' client: ':' clients: ')
                .implode(', ',$labels).($more>0?' and '.$more.' more':'').'.','links'=>$links];
        }
    }catch(TenantScopeMissing|TenantNotScoped $e){throw $e;}
    catch(Throwable){/* Keep any blocking-case notice already read. */}
    return $notices;
}

function westy_render_intake_notices(PDO $pdo,array $user):void
{
    if(!in_array($user['role']??'',['admin','tech'],true))return;
    foreach(westy_intake_notices($pdo) as $notice){ ?>
        <div class="alert alert-warning" role="status">
            <p><?= e($notice['text']) ?></p>
            <div class="row-actions">
                <?php foreach($notice['links'] as [$label,$href]): ?>
                    <a class="btn-sm btn-ghost" href="<?= e($href) ?>"><?= e($label) ?></a>
                <?php endforeach; ?>
            </div>
        </div>
    <?php }
}
