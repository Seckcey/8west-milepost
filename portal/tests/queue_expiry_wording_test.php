<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__.'/../lib/activity_events.php';
require_once __DIR__.'/../lib/audit_trail.php';

$action = 'queue_jobs_expired';
$sample = ['created_at'=>'2026-01-02 12:00:00','id'=>12,'action'=>$action];
$event = mp_event_from_audit($sample+['detail'=>'count=2 first_job=4 last_job=5 days=7 unconfirmed=0']);
if (!in_array($action,MP_EVENT_AUDIT_KEEP,true)
    || mp_audit_action_label($action)!=='Commands that waited 7 days without being picked up were expired'
    || $event['title']!=='Commands expired after waiting 7 days'
    || $event['detail']!=='This computer never picked them up. Nothing was run. You can send them again.'
    || $event['actor']!=='System') throw new RuntimeException('Expected the seven-day activity and audit descriptions');
foreach ([' unconfirmed=1',' unconfirmed=2',''] as $suffix) {
    $event = mp_event_from_audit($sample+['detail'=>'count=2 first_job=4 last_job=5 days=7'.$suffix]);
    if ($event['detail']!=='Some may have reached this computer. Check it before sending them again.') {
        throw new RuntimeException('Expected the unconfirmed activity description');
    }
}

$page = file_get_contents(__DIR__.'/../public/agent.php');
$feed = file_get_contents(__DIR__.'/../public/agent_jobs.php');
$js = file_get_contents(__DIR__.'/../public/assets/js/app.js');
if (!str_contains($page,'SELECT * FROM jobs WHERE agent_id=?')
    || !str_contains($feed,'j.picked_at') || !preg_match('/\'picked_at\'\s*=>\s*\$row\[\'picked_at\'\]/',$feed)) {
    throw new RuntimeException('Recent commands needs the pickup time on both renders');
}
foreach ([
    [$page,"if (\$j['status'] === 'expired' && \$j['picked_at'] === null) \$statusText = 'Not sent'"],
    [$page,"if (\$status === 'expired' && \$j['picked_at'] === null) return 'Nothing was run'"],
    [$js,"if (s === 'expired' && j && j.picked_at === null) return 'Not sent'"],
    [$js,"if (j.status === 'expired' && j.picked_at === null) return 'Nothing was run'"],
    [file_get_contents(__DIR__.'/../public/execution_review.php'),
        "'native_automatic'=>'Milepost closes this Companion command by itself a few minutes after the computer restarts and checks in.'"],
] as [$source,$words]) {
    if (!str_contains($source,$words)) throw new RuntimeException('Expected command wording '.$words);
}
echo "PASS command expiry wording\n";
