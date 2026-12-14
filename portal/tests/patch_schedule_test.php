<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/patch_schedule.php';

$pass = 0; $fail = 0;
function ps_check(bool $ok, string $name): void {
    global $pass, $fail;
    if ($ok) { $pass++; echo "ok   - $name\n"; }
    else { $fail++; echo "FAIL - $name\n"; }
}

$now = strtotime('2026-08-12 12:00:00 UTC'); // Wednesday, day 12
ps_check(patch_schedule_due_slot(['recurrence'=>'daily','at_time'=>'03:00:00','last_run_at'=>null], $now) === '2026-08-12 03:00:00', 'daily slot is due after its UTC time');
ps_check(patch_schedule_due_slot(['recurrence'=>'daily','at_time'=>'13:00:00','last_run_at'=>null], $now) === null, 'daily slot is not due before its time');
ps_check(patch_schedule_due_slot(['recurrence'=>'weekly','at_time'=>'03:00:00','dow'=>3,'last_run_at'=>null], $now) === '2026-08-12 03:00:00', 'weekly slot is due on matching weekday');
ps_check(patch_schedule_due_slot(['recurrence'=>'weekly','at_time'=>'03:00:00','dow'=>4,'last_run_at'=>null], $now) === null, 'weekly slot refuses the wrong weekday');
ps_check(patch_schedule_due_slot(['recurrence'=>'monthly','at_time'=>'03:00:00','dom'=>12,'last_run_at'=>null], $now) === '2026-08-12 03:00:00', 'monthly slot is due on matching day');
ps_check(patch_schedule_due_slot(['recurrence'=>'monthly','at_time'=>'03:00:00','dom'=>11,'last_run_at'=>null], $now) === null, 'monthly slot refuses the wrong day');
ps_check(patch_schedule_due_slot(['recurrence'=>'daily','at_time'=>'03:00:00','last_run_at'=>'2026-08-12 03:00:00'], $now) === null, 'a claimed slot cannot fire twice');
ps_check(patch_schedule_due_slot(['recurrence'=>'daily','at_time'=>'03:00:00','enabled_at'=>'2026-08-12 11:59:00','last_run_at'=>null], $now) === null, 'enabling after today schedule does not trigger an immediate catch-up');
ps_check(patch_schedule_due_slot(['recurrence'=>'daily','at_time'=>'bad','last_run_at'=>null], $now) === null, 'malformed time fails closed');
ps_check(patch_schedule_due_slot(['recurrence'=>'hourly','at_time'=>'03:00:00','last_run_at'=>null], $now) === null, 'unknown recurrence fails closed');

foreach ([false, true] as $recurring) {
    ps_check(patch_ring_may_advance($recurring, 1440, false, []), 'an empty ring advances immediately');
    ps_check(!patch_ring_may_advance($recurring, 1440, false, ['verified'=>1]), 'an occupied ring must bake');
    ps_check(!patch_ring_may_advance($recurring, 1440, true, ['installing'=>1]), 'an in-flight install holds its ring');
    ps_check(patch_ring_may_advance($recurring, 1440, true, ['verified'=>3,'failed'=>1]), 'a terminal baked ring can advance');
    foreach (['pending','installed'] as $waiting) {
        ps_check(patch_ring_may_advance($recurring, 1440, true, [$waiting=>1]) === $recurring, "$waiting holds only an ordinary baked ring");
        ps_check(!patch_ring_may_advance($recurring, 0, true, [$waiting=>1]), "zero bake keeps the ordinary rule for $waiting");
        ps_check(patch_ring_may_advance($recurring, 0, true, [$waiting=>1], 1) === $recurring,
            "with zero delay a restart wait in $waiting holds only a one-time plan");
        ps_check(!patch_ring_may_advance($recurring, 0, true, [$waiting=>1,'installing'=>1], 1),
            'a restart wait cannot hide another install in progress');
    }
}

$standard = patch_default_schedule_spec();
ps_check($standard === [
    'name'=>'Standard weekly updates', 'scope_type'=>'client', 'window_id'=>null, 'ring_order'=>['canary','early','broad'],
    'recurrence'=>'weekly', 'dow'=>3, 'dom'=>null, 'at_time'=>'18:00:00', 'advance_after_min'=>1440, 'max_failure_pct'=>20,
    'is_enabled'=>1, 'is_default'=>1, 'created_by'=>null,
], 'standard schedule has the reviewed workstation stages, timing and defaults');
$slot = '2026-12-02 18:00:00';
foreach (['2026-12-01 18:00:00'=>null, '2026-12-02 17:59:59'=>null, $slot=>$slot, '2026-12-02 23:59:59'=>$slot] as $when=>$expected) {
    ps_check(patch_schedule_due_slot($standard, strtotime($when.' UTC')) === $expected, "standard schedule at $when UTC");
}
ps_check(patch_schedule_due_slot($standard + ['last_run_at'=>$slot], strtotime($slot.' UTC') + 3600) === null, 'late Wednesday tick cannot repeat the slot');
ps_check(patch_schedule_due_slot($standard + ['enabled_at'=>'2026-12-02 18:00:01'], strtotime($slot.' UTC') + 3600) === null, 'creation after the slot waits for next Wednesday');

// Both ways of selecting UTC keep the original occurrence rules for stored slots.
foreach ([
    [['recurrence'=>'daily','at_time'=>'03:00:00'], '2026-08-12 03:00:00'],
    [['recurrence'=>'daily','at_time'=>'13:00:00'], null],
    [['recurrence'=>'weekly','at_time'=>'03:00:00','dow'=>3], '2026-08-12 03:00:00'],
    [['recurrence'=>'weekly','at_time'=>'03:00:00','dow'=>4], null],
    [['recurrence'=>'monthly','at_time'=>'03:00:00','dom'=>12], '2026-08-12 03:00:00'],
    [['recurrence'=>'monthly','at_time'=>'03:00:00','dom'=>11], null],
    [['recurrence'=>'daily','at_time'=>'03:00:00','last_run_at'=>'2026-08-12 03:00:00'], null],
    [['recurrence'=>'daily','at_time'=>'03:00:00','enabled_at'=>'2026-08-12 11:59:00'], null],
    [['recurrence'=>'daily','at_time'=>'bad'], null],
    [['recurrence'=>'hourly','at_time'=>'03:00:00'], null],
] as [$schedule,$expected]) {
    ps_check(patch_schedule_due_slot($schedule, $now) === $expected
        && patch_schedule_due_slot($schedule, $now, 'UTC') === $expected, 'explicit and default UTC: '.json_encode($schedule));
}
foreach (['2026-12-01 18:00:00'=>null, '2026-12-02 17:59:59'=>null, $slot=>$slot, '2026-12-02 23:59:59'=>$slot] as $when=>$expected) {
    ps_check(patch_schedule_due_slot($standard, strtotime($when.' UTC'), 'UTC') === $expected, "explicit UTC standard at $when");
}
ps_check(patch_schedule_due_slot($standard + ['last_run_at'=>$slot], strtotime($slot.' UTC')+3600, 'UTC') === null
    && patch_schedule_due_slot($standard + ['enabled_at'=>'2026-12-02 18:00:01'], strtotime($slot.' UTC')+3600, 'UTC') === null,
    'explicit UTC respects standard claim and enable boundaries');
$utcDaily = ['recurrence'=>'daily','at_time'=>'18:00'];
$utcTick = strtotime('2027-03-10 19:00:00 UTC');
foreach ([null,'UTC'] as $zone) {
    ps_check(patch_schedule_due_slot($utcDaily + ['last_run_at'=>'2027-03-09 18:00:00'], $utcTick, $zone) === '2027-03-10 18:00:00'
        && patch_schedule_due_slot($utcDaily + ['last_run_at'=>'2027-03-10 18:00:00'], $utcTick, $zone) === null,
        'a fixed UTC at_time and a last_run_at recorded at the slot allow one run per date');
    ps_check(patch_schedule_due_slot($utcDaily + ['last_run_at'=>'2027-03-10 12:00:00'], $utcTick, $zone) === null,
        'a hypothetical earlier same-day UTC claim also blocks a second run');
}

$ny = 'America/New_York';
$sydney = 'Australia/Sydney';
$gap = ['recurrence'=>'daily','at_time'=>'02:30'];
$overlap = ['recurrence'=>'daily','at_time'=>'01:30'];
foreach ([
    [$standard,$ny,'2027-03-10','2027-03-10 23:00:00'], [$standard,$ny,'2027-03-17','2027-03-17 22:00:00'],
    [$standard,$ny,'2027-11-03','2027-11-03 22:00:00'], [$standard,$ny,'2027-11-10','2027-11-10 23:00:00'],
    [$gap,$ny,'2027-03-13','2027-03-13 07:30:00'], [$gap,$ny,'2027-03-14','2027-03-14 07:30:00'],
    [$gap,$ny,'2027-03-15','2027-03-15 06:30:00'], [$overlap,$ny,'2027-11-07','2027-11-07 05:30:00'],
    [$overlap,$ny,'2027-11-08','2027-11-08 06:30:00'], [$gap,$sydney,'2027-10-03','2027-10-02 16:30:00'],
    [$gap,$sydney,'2027-04-04','2027-04-03 15:30:00'], [$standard,$sydney,'2027-03-31','2027-03-31 07:00:00'],
    [$standard,$sydney,'2027-04-07','2027-04-07 08:00:00'],
    [['recurrence'=>'weekly','dow'=>6,'at_time'=>'23:30'],'America/Nuuk','2027-03-27','2027-03-28 01:30:00'],
    [array_replace($standard,['at_time'=>'08:00']),$sydney,'2027-06-09','2027-06-08 22:00:00'],
    [['recurrence'=>'monthly','dom'=>1,'at_time'=>'20:00'],$ny,'2027-06-01','2027-06-02 00:00:00'],
] as [$schedule,$zone,$date,$utc]) {
    $ts = strtotime($utc.' UTC');
    ps_check(patch_schedule_slot_on($schedule, $zone, $date) === $ts
        && patch_schedule_next_slot($schedule, $ts-1, $zone) === $ts
        && patch_schedule_due_slot($schedule, $ts, $zone) === $utc, "$date in $zone maps to $utc UTC");
    ps_check(patch_schedule_due_slot($schedule + ['last_run_at'=>$utc], $ts+4500, $zone) === null, "$zone cannot repeat $utc after a claim");
}
ps_check(patch_schedule_due_slot($standard, strtotime('2027-03-11 00:30:00 UTC'), $ny) === '2027-03-10 23:00:00',
    'a late cron tick after UTC midnight still claims Wednesday evening in New York');
ps_check(patch_schedule_due_slot($standard, strtotime('2027-03-11 05:30:00 UTC'), $ny) === null,
    'after New York midnight the late tick cannot claim the previous Wednesday');
ps_check(patch_schedule_due_slot(array_replace($standard,['at_time'=>'08:00']), strtotime('2027-06-09 22:00:00 UTC'), $sydney) === null,
    'UTC Wednesday evening is already Thursday in Sydney');
$changed = ['recurrence'=>'daily','at_time'=>'18:00','last_run_at'=>'2027-06-09 18:00:00'];
$afterChange = strtotime('2027-06-10 01:30:00 UTC');
ps_check(patch_schedule_due_slot($changed, $afterChange, 'America/Los_Angeles') === null
    && patch_schedule_next_slot($changed, $afterChange, 'America/Los_Angeles') === strtotime('2027-06-11 01:00:00 UTC'),
    'changing zones cannot claim the same local date twice');
$nuuk = ['recurrence'=>'weekly','dow'=>6,'at_time'=>'23:30'];
$midnightGap = strtotime('2027-03-28 01:30:00 UTC'); // Saturday 23:30 moves to Sunday 00:30.
ps_check(patch_schedule_next_slot($nuuk, $midnightGap - 86400, 'America/Nuuk') === $midnightGap
    && patch_schedule_due_slot($nuuk + ['last_run_at'=>'2027-03-28 01:10:00'], $midnightGap, 'America/Nuuk') === null,
    'a gap crossing midnight is predicted from Saturday and honours a claim on the actual Sunday');
ps_check(patch_schedule_next_slot($gap + ['enabled_at'=>'2027-03-14 07:30:01'], strtotime('2027-03-13 08:00 UTC'), $ny)
    === strtotime('2027-03-15 06:30:00 UTC'), 'preview skips all occurrences before enable time');
foreach (['Mars/Olympus', 'US/Eastern'] as $badZone) {
    ps_check(!patch_schedule_zone_valid($badZone) && patch_schedule_due_slot($standard, $now, $badZone) === null
        && patch_schedule_next_slot($standard, $now, $badZone) === null, "unrecognised $badZone never produces a slot");
}
ps_check(patch_schedule_zone_valid(null) && patch_schedule_zone_valid('') && patch_schedule_zone_valid('UTC')
    && patch_schedule_slot_on($gap, '', '2027-03-14') === strtotime('2027-03-14 02:30 UTC'), 'empty zones use UTC');
ps_check(patch_schedule_slot_on($gap, $ny, '2027-02-30') === null
    && patch_schedule_slot_on(['recurrence'=>'daily','at_time'=>'24:00'], $ny, '2027-03-14') === null, 'invalid dates and times have no slot');
$legacyMonth = ['recurrence'=>'monthly','dom'=>31,'at_time'=>'06:00'];
ps_check(patch_schedule_due_slot($legacyMonth, strtotime('2027-01-31 07:00 UTC')) === '2027-01-31 06:00:00'
    && patch_schedule_next_slot($legacyMonth, strtotime('2027-02-01 00:00 UTC')) === strtotime('2027-03-31 06:00 UTC'),
    'a stored month-end schedule retains its UTC behaviour in months that contain its day');

$start = strtotime('2027-01-01 00:00:00 UTC');
foreach (['2027-03-10 23:00:00','2027-03-17 22:00:00','2027-11-03 22:00:00','2027-11-10 23:00:00'] as $expected) {
    $preview = patch_schedule_preview($standard, strtotime($expected.' UTC') - 1, $ny);
    ps_check($preview['time_zone'] === $ny && $preview['next_run_at'] === $expected
        && $preview['next_run_local'] === substr($expected, 0, 10).' 18:00:00 '.$ny, "standard preview shows the verified local and UTC times for $expected");
}
$invalid = patch_schedule_preview($standard, $start, 'US/Eastern');
ps_check($invalid['next_run_at'] === null && $invalid['next_run_local'] === null && $invalid['next_run_status'] === 'Time zone not recognised',
    'invalid stored zone is reported without publishing a UTC estimate');
foreach ([$ny,$sydney,'UTC'] as $zone) {
    foreach ([$gap,$overlap,$standard,['recurrence'=>'monthly','at_time'=>'20:00','dom'=>1]] as $schedule) {
        foreach ([0, 13 * 3600 + 37 * 60] as $offset) {
            $agrees = true;
            for ($day=0; $day<400; ++$day) {
                $tick = $start + $day * 86400 + $offset;
                $next = patch_schedule_next_slot($schedule, $tick, $zone);
                if ($next === null || $next <= $tick || patch_schedule_due_slot($schedule, $next-1, $zone) === gmdate('Y-m-d H:i:s', $next)
                    || patch_schedule_due_slot($schedule, $next, $zone) !== gmdate('Y-m-d H:i:s', $next)) {
                    $agrees = false;
                    break;
                }
            }
            ps_check($agrees, "400-day preview/cron agreement in $zone at ".gmdate('H:i',$start+$offset)." UTC for ".json_encode($schedule)." (days checked: $day)");
        }
    }
}

echo "\n" . ($fail === 0 ? 'PATCH SCHEDULE TESTS PASSED' : 'PATCH SCHEDULE TESTS FAILED') . " ($pass pass, $fail fail)\n";
exit($fail === 0 ? 0 : 1);
