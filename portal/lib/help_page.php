<?php
declare(strict_types=1);

require_once __DIR__.'/help_catalog.php';

function mp_help_audiences(array $user): array
{
    return match ($user['role'] ?? null) {
        'tech' => ['technician'],
        'admin' => ['technician', 'msp_admin'],
        default => [],
    };
}

/** Visible articles keyed by article ID, in section order and then catalog display order. */
function mp_help_set(array $user, ?bool &$available = null): array
{
    $available = true;
    $audiences = mp_help_audiences($user);
    if ($audiences === []) return [];

    try {
        $staff = help_catalog_index('staff');
        $customer = help_catalog_index('customer');
    } catch (HelpCatalogException) {
        $available = false;
        return [];
    }

    // The loader verifies each index independently. Their IDs share one page, even across roles.
    $occupiedIds = array_merge(['help-q', 'help-results'], array_column($staff['articles'], 'id'));
    if (array_intersect($occupiedIds, array_column($customer['articles'], 'id'))) {
        $available = false;
        return [];
    }

    $sections = ['milepost' => [], 'desk' => [], 'customer' => []];
    foreach ($staff['articles'] as $row) {
        if (!in_array($row['app'], ['milepost', 'safeharbor'], true) || !array_intersect($row['audience'], $audiences)) continue;
        $sections[$row['app'] === 'milepost' ? 'milepost' : 'desk'][] = $row;
    }
    foreach ($customer['articles'] as $row) {
        if (!$row['legacy_guide']) $sections['customer'][] = $row;
    }

    $set = [];
    foreach ($sections as $section => $rows) {
        usort($rows, static fn(array $a, array $b): int => $a['order'] <=> $b['order']);
        foreach ($rows as $row) {
            $id = $row['id'];
            $set[$id] = $row + ['href' => 'help.php#'.$id, 'section' => $section];
        }
    }
    return $set;
}

function mp_help_link(array $user, string $articleId, bool $newTab = false): string
{
    $row = mp_help_set($user)[$articleId] ?? null;
    if ($row === null) return '';
    $label = e('Help: '.$row['title']);
    $target = $newTab ? ' target="_blank" rel="noopener"' : '';
    return '<a class="mp-help-link"'.$target.' href="'.e($row['href']).'" aria-label="'.$label.'" title="'.$label.'">?</a>';
}

/** Adapt the output of mp_help_link() for a page where the guide is the only header action. */
function mp_help_link_action(string $helpLink): ?Closure
{
    if ($helpLink === '') return null;
    return static function () use ($helpLink): void { echo $helpLink; };
}

function mp_help_inline(string $text): string
{
    return preg_replace_callback('/\*\*([^*]+)\*\*|`([^`]+)`/u',
        static fn(array $m): string => $m[1] !== '' ? '<strong>'.$m[1].'</strong>' : '<code>'.$m[2].'</code>', e($text));
}

function mp_help_body_html(array $body): string
{
    if ($body['format'] === 'text') return '<p>'.mp_help_inline($body['text']).'</p>';
    $html = '';
    foreach ($body['blocks'] as $block) {
        if ($block['type'] === 'paragraph') {
            $html .= '<p>'.mp_help_inline($block['text']).'</p>';
        } else {
            $html .= '<ol>';
            foreach ($block['items'] as $item) $html .= '<li>'.mp_help_inline($item).'</li>';
            $html .= '</ol>';
        }
    }
    return $html;
}

function mp_help_customer_audience(array $audiences): string
{
    if (count($audiences) === 3) return 'For everyone';
    $names = in_array('owner_admin', $audiences, true) ? ['owners', 'admins'] : [];
    if (in_array('employee', $audiences, true)) $names[] = 'employees';
    if (in_array('viewer', $audiences, true)) $names[] = 'viewers';
    $last = array_pop($names);
    return 'For '.($names ? implode(', ', $names).' and ' : '').$last;
}
