<?php
declare(strict_types=1);

require_once __DIR__ . '/../lib/agent_volumes.php';

$pass = $fail = 0;
function volume_case(string $name, callable $check): void
{
    global $pass, $fail;
    try {
        if ($check() === true) {
            $pass++;
            echo "PASS  $name\n";
            return;
        }
    } catch (Throwable $e) {
        $name .= ' - ' . $e->getMessage();
    }
    $fail++;
    echo "FAIL  $name\n";
}

$inventoryAt = '2026-12-19 11:00:00';
$disk = ['drive' => 'C:', 'label' => 'System', 'filesystem' => 'NTFS', 'kind' => 'fixed',
    'size_gb' => 100, 'free_gb' => 25];
$sample = ['sampled_at' => '2026-12-19 12:00:00', 'disk_size_gb' => 120.0, 'disk_free_gb' => 60.0, 'disk_pct' => 50.0];

volume_case('case and trailing slash match once, using live numbers and inventory metadata', static function () use ($disk, $sample, $inventoryAt) {
    [$rows] = mp_agent_volumes(['c:\\' => $sample], [$disk], $inventoryAt, 'windows');
    $row = $rows[0];
    return count($rows) === 1 && $row['live'] === true && $row['as_of'] === $sample['sampled_at']
        && $row['label'] === 'System' && $row['kind'] === 'fixed' && $row['filesystem'] === 'NTFS'
        && $row['size_gb'] == 120 && $row['free_gb'] == 60 && $row['used_pct'] == 50;
});
foreach (['windows' => 'C:', 'macos' => '/', 'linux' => '/'] as $platform => $drive) {
    volume_case("$platform inventory decimal GB convert to GiB, with inventory time and computed usage",
        static function () use ($disk, $drive, $inventoryAt, $platform) {
            [$rows] = mp_agent_volumes([], [['drive' => $drive] + $disk], $inventoryAt, $platform);
            $row = $rows[0];
            return $row['live'] === false && $row['as_of'] === $inventoryAt
                && abs($row['size_gb'] - 100e9 / 1073741824) < 0.051
                && abs($row['free_gb'] - 25e9 / 1073741824) < 0.051 && $row['used_pct'] == 75;
        });
    volume_case("$platform system volume first, then natural order", static function () use ($platform, $drive) {
        $drives = [$drive, 'A2', 'A10'];
        [$rows] = mp_agent_volumes([], array_map(fn($d) => ['drive' => $d], array_reverse($drives)), null, $platform);
        return array_column($rows, 'drive') === $drives;
    });
}
volume_case('live free alone keeps inventory size and inventory percentage', static function () use ($disk, $sample, $inventoryAt) {
    $sample['disk_size_gb'] = $sample['disk_pct'] = null;
    [$rows] = mp_agent_volumes(['C:' => $sample], [$disk], $inventoryAt, 'windows');
    return $rows[0]['live'] && $rows[0]['free_gb'] == 60 && abs($rows[0]['size_gb'] - 93.13) < 0.06
        && $rows[0]['used_pct'] == 75;
});
volume_case('sample without size keeps free, a literal mount path and unknown usage', static function () use ($sample) {
    $mount = '/Volumes/My Data é';
    $sample['disk_size_gb'] = $sample['disk_pct'] = null;
    [$rows] = mp_agent_volumes([$mount => $sample], [], null, 'macos');
    return $rows[0]['drive'] === $mount && $rows[0]['size_gb'] === null && $rows[0]['used_pct'] === null
        && $rows[0]['free_gb'] == 60 && $rows[0]['live'] === true;
});
volume_case('zero free means 100 percent used', static function () use ($disk) {
    [$rows] = mp_agent_volumes([], [['free_gb' => 0] + $disk], null, 'windows');
    return $rows[0]['used_pct'] == 100;
});
volume_case('40 volumes return 32 rows and a separate count of eight', static function () {
    $disks = array_map(fn($n) => ['drive' => "/disk$n"], range(40, 1));
    [$rows, $extra] = mp_agent_volumes([], $disks, null, 'linux');
    return count($rows) === 32 && $rows[31]['drive'] === '/disk32' && $extra === ['more' => 8];
});

echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
