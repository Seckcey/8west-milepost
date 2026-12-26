<?php
/** Verify the released indexes and exercise the reader with isolated, rehashed fixtures. */
declare(strict_types=1);
require_once __DIR__.'/../lib/help_catalog.php';

const CATALOG_DIR = __DIR__.'/../resources/help';
const CATALOG_VERSION = '0.5.16';
// The release files do not embed a source SHA. These manifest pins identify its exact dist/ bytes.
const CATALOG_SOURCE_COMMIT = 'ff1f5000fbe604c549965a98f05cac893068a024';
const CATALOG_MANIFEST_PINS = [
    'customer' => '05f2a6185bd0877be03c7292e7b818bb2037ed9a14f23e1dcef9454f10f120a4',
    'staff' => '22918691d99762310d62f4e4520c51f3a767918d8361c0afd336caa64e5a0c16',
];

$checks = 0;
function catalog_check(bool $ok, string $label): void {
    global $checks;
    if (!$ok) throw new RuntimeException('FAIL '.$label);
    $checks++;
    echo "PASS $label\n";
}

function catalog_denied(string $name, string $label): void {
    $caught = false;
    ob_start();
    try {
        help_catalog_index($name);
    } catch (HelpCatalogException $e) {
        $caught = $e->reason === 'help_catalog_invalid';
    } finally {
        $output = ob_get_clean();
    }
    catalog_check($caught && $output === '', $label);
}

function catalog_entries(string $dir): array {
    return array_values(array_diff(scandir($dir), ['.', '..']));
}

function catalog_json(array $data): string {
    return json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)."\n";
}

function catalog_write(string $path, string $bytes): void {
    if (file_put_contents($path, $bytes) !== strlen($bytes)) throw new RuntimeException("Could not write $path");
}

/** Even deliberately malformed index bytes get a matching manifest unless the case changes it. */
function catalog_fixture(string $root, string $name, string $bytes, array $manifestChanges = []): void {
    $file = $name.'-index.json';
    $dir = $root.'/'.$name;
    $manifest = [
        'format' => '8west-help-manifest-v1', 'index' => $name, 'version' => CATALOG_VERSION,
        'files' => [$file => ['sha256' => hash('sha256', $bytes), 'bytes' => strlen($bytes)]],
        'hash_format' => 'SHA-256 of the exact LF file bytes',
    ];
    catalog_write($dir.'/'.$file, $bytes);
    catalog_write($dir.'/help-manifest.json', catalog_json(array_replace($manifest, $manifestChanges)));
    help_catalog_use_dir($root);
}

catalog_check(catalog_entries(CATALOG_DIR) === ['customer', 'staff'], 'the release contains exactly two directories');
foreach (CATALOG_MANIFEST_PINS as $name => $pin) {
    $dir = CATALOG_DIR.'/'.$name;
    $expected = [$name.'-index.json', 'help-manifest.json'];
    sort($expected, SORT_STRING);
    catalog_check(is_dir($dir) && !is_link($dir) && catalog_entries($dir) === $expected, "$name has only its two release files");
    foreach ($expected as $file) {
        catalog_check(is_file($dir.'/'.$file) && !is_link($dir.'/'.$file), "$name/$file is a regular file");
    }
    catalog_check(hash_file('sha256', $dir.'/help-manifest.json') === $pin, "$name matches source ".CATALOG_SOURCE_COMMIT);
    catalog_check(help_catalog_index($name)['version'] === CATALOG_VERSION, "$name version is ".CATALOG_VERSION);
}
$customer = help_catalog_index('customer');
$staff = help_catalog_index('staff');
catalog_check(count($customer['articles']) === 63, 'v0.5.16 has 63 customer articles');
$staffCounts = array_count_values(array_column($staff['articles'], 'app'));
ksort($staffCounts);
catalog_check($staffCounts === ['milepost'=>62, 'safeharbor'=>5], 'v0.5.16 has 62 Milepost and 5 Safeharbor desk articles');
catalog_denied('other', 'unknown index name is refused');
catalog_denied('../staff', 'index names cannot select a path');

$passkeys = array_column(help_catalog_search($customer['articles'], 'passkey', 10), null, 'id');
foreach (['id-passkey-add', 'id-passkey-use'] as $id) {
    catalog_check(($passkeys[$id]['title_or_keyword_hit'] ?? false) === true, "$id matches passkey in its title or keywords");
}

$baseRow = ['title'=>'', 'keywords'=>[], 'summary'=>'', 'body'=>['format'=>'text', 'text'=>'']];
$searchRows = [
    ['id'=>'body', 'body'=>['format'=>'blocks', 'blocks'=>[['type'=>'steps', 'items'=>['Needles here.']]]]],
    ['id'=>'summary', 'summary'=>'two needles'],
    ['id'=>'keyword', 'keywords'=>['NEEDLES']],
    ['id'=>'first-title', 'title'=>'Needles'],
    ['id'=>'second-title', 'title'=>'Needle'],
    ['id'=>'all-fields', 'title'=>'Needles', 'keywords'=>['needle'], 'summary'=>'Needles here.', 'body'=>'Needle needle'],
    ['id'=>'infix', 'title'=>'PineNeedle'],
];
$searchRows = array_map(static fn(array $row): array => $row + $baseRow, $searchRows);
$matches = help_catalog_search($searchRows, 'NEEd needle need', 10);
catalog_check(array_column($matches, 'score', 'id') === [
    'all-fields'=>26, 'first-title'=>10, 'second-title'=>10, 'keyword'=>8, 'summary'=>6, 'body'=>2,
], 'distinct prefix tokens score once per field at weights 5, 4, 3 and 1 with stable ties');
catalog_check(array_column($matches, 'title_or_keyword_hit', 'id') === [
    'all-fields'=>true, 'first-title'=>true, 'second-title'=>true, 'keyword'=>true, 'summary'=>false, 'body'=>false,
], 'summary and body matches do not qualify as title or keyword hits');
catalog_check(help_catalog_search($searchRows, 'need', 0) === [] && count(help_catalog_search($searchRows, 'need', 2)) === 2,
    'search honors the result limit');
catalog_check(help_catalog_search_query('  '.str_repeat('é', 101).'  ') === str_repeat('é', 100)
    && help_catalog_search_query("\xff") === '', 'queries are trimmed and capped at 100 valid UTF-8 characters');
catalog_check(help_catalog_search($searchRows, 'n a', 10) === []
    && help_catalog_search($searchRows, 'aa bb cc dd ee ff gg hh needle', 10) === [],
    'one-character words and the ninth distinct token do not score');

$example = array_column($customer['articles'], null, 'id')['id-passkey-add'];
$example['related'] = [];
$staffArticle = array_replace($example, [
    'id'=>'mp-test', 'app'=>'milepost', 'audience'=>['technician', 'msp_admin', 'bookkeeper'], 'anchor'=>'guide',
]);
$customer['articles'] = [$example];
$staff['articles'] = [$staffArticle];
$root = sys_get_temp_dir().'/milepost-help-'.bin2hex(random_bytes(12));
if (!mkdir($root, 0700)) throw new RuntimeException('Could not create catalog fixtures');
try {
    foreach (['customer'=>$customer, 'staff'=>$staff] as $name => $index) {
        if (!mkdir($root.'/'.$name, 0700)) throw new RuntimeException('Could not create fixture directory');
        catalog_fixture($root, $name, catalog_json($index));
    }
    catalog_check(help_catalog_index('customer') === $customer && help_catalog_index('staff') === $staff,
        'both valid fixture indexes load independently, including all three staff audiences');

    $unapproved = $staffArticle;
    unset($unapproved['approval']);
    $otherApp = array_replace($staffArticle, ['id'=>'sh-test', 'app'=>'safeharbor']);
    foreach ([
        ['customer', [array_replace($example, ['audience'=>['employee', 'technician']])], 'staff audience in customer index'],
        ['staff', [array_replace($staffArticle, ['audience'=>['msp_admin', 'viewer']])], 'customer audience in staff index'],
        ['staff', [$staffArticle + ['extra'=>true]], 'extra article key'],
        ['staff', [$unapproved], 'missing approval'],
        ['staff', [array_replace($staffArticle, ['approval'=>['approved_by'=>'unknown', 'verdict'=>'OK']])], 'unknown approver'],
        ['staff', [array_replace($staffArticle, ['audience'=>['technician', 'technician']])], 'duplicate audience'],
        ['staff', [array_replace($staffArticle, ['legacy_guide'=>true])], 'staff legacy guide'],
        ['staff', [array_replace($staffArticle, ['order'=>'1'])], 'wrong article field type'],
        ['staff', [array_replace($staffArticle, ['keywords'=>(object)[]])], 'object in place of a list'],
        ['staff', [array_replace($staffArticle, ['body'=>['format'=>'blocks', 'blocks'=>[['type'=>'steps', 'items'=>[]]]]])], 'empty steps'],
        ['staff', [array_replace($staffArticle, ['body'=>['format'=>'text', 'text'=>str_repeat('é', 3001)]])], 'body over 6000 bytes'],
        ['staff', [array_replace($staffArticle, ['related'=>['missing']])], 'unknown related ID'],
        ['staff', [$staffArticle, $otherApp], 'duplicate staff anchor across apps'],
        ['staff', [array_replace($staffArticle, ['id'=>'help-q'])], 'reserved staff article ID'],
    ] as [$name, $articles, $label]) {
        $index = $name === 'staff' ? $staff : $customer;
        $index['articles'] = $articles;
        catalog_fixture($root, $name, catalog_json($index));
        catalog_denied($name, $label);
    }

    $bytes = catalog_json($staff);
    $filename = 'staff-index.json';
    $meta = ['sha256'=>hash('sha256', $bytes), 'bytes'=>strlen($bytes)];
    foreach ([
        'extra manifest key'=>['extra'=>true],
        'wrong manifest format'=>['format'=>'other'],
        'wrong manifest index'=>['index'=>'customer'],
        'manifest version differs from index'=>['version'=>'0.2.1'],
        'wrong hash format'=>['hash_format'=>'other'],
        'wrong manifest filename'=>['files'=>['customer-index.json'=>$meta]],
        'incorrect byte count'=>['files'=>[$filename=>array_replace($meta, ['bytes'=>strlen($bytes) + 1])]],
    ] as $label => $changes) {
        catalog_fixture($root, 'staff', $bytes, $changes);
        catalog_denied('staff', $label);
    }
    foreach ([['format'=>'other'], ['index'=>'customer'], ['articles'=>(object)[]], ['extra'=>true]] as $changes) {
        catalog_fixture($root, 'staff', catalog_json(array_replace($staff, $changes)));
        catalog_denied('staff', 'invalid index '.array_key_first($changes).' is refused');
    }

    catalog_fixture($root, 'staff', str_replace("\n", "\r\n", $bytes));
    catalog_denied('staff', 'CRLF index is refused even with a matching hash and byte count');
    catalog_fixture($root, 'staff', $bytes);
    $manifestPath = $root.'/staff/help-manifest.json';
    catalog_write($manifestPath, str_replace("\n", "\r\n", file_get_contents($manifestPath)));
    catalog_denied('staff', 'CRLF manifest is refused');

    catalog_fixture($root, 'staff', $bytes);
    catalog_check(help_catalog_index('staff') === $staff, 'valid staff index loads before the integrity check');
    catalog_write($root.'/staff/'.$filename, str_replace('mp-test', 'mp-tEst', $bytes));
    catalog_check(help_catalog_index('staff') === $staff, 'request cache retains the validated staff index');
    help_catalog_use_dir($root);
    catalog_denied('staff', 'one changed byte with the same length is refused on the next load');
} finally {
    help_catalog_use_dir(null);
    foreach (['customer', 'staff'] as $name) {
        foreach ([$name.'-index.json', 'help-manifest.json'] as $file) {
            $path = $root.'/'.$name.'/'.$file;
            if (is_file($path)) unlink($path);
        }
        if (is_dir($root.'/'.$name)) rmdir($root.'/'.$name);
    }
    rmdir($root);
}
echo "$checks help catalog checks passed\n";
