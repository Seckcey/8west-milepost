<?php
/**
 * Administrators' adjustments to a client's automatic network map: positions, labels, types,
 * hidden devices, decisions on inferred links, manual links, the layout lock and "reviewed".
 *
 * Edits live in network_map_edits, keyed to the stable node identity (a managed record's id, or
 * a MAC) or to the stable link key, so the map builder can rebuild as often as it likes without
 * wiping one: the builder never writes this table. Edits are applied when a map is shown
 * (network_map_apply_edits), never written into the saved map.
 *
 * Every action is validated against the saved map before anything is stored. Node and link keys
 * must exist on that map, text is cleaned and capped, and counts are bounded. This file is pure;
 * storage (fenced on the map version the person saw, through the tenancy seam) is in
 * network_map_edits_store.php, and the caller audits with bounded detail only.
 */
declare(strict_types=1);
require_once __DIR__ . '/network_map_build.php';

const MP_NETWORK_MAP_LABEL_MAX = 64;
const MP_NETWORK_MAP_NOTE_MAX = 200;
const MP_NETWORK_MAP_MAX_MANUAL_LINKS = 64;
const MP_NETWORK_MAP_MAX_MANUAL_NODES = 64;
const MP_NETWORK_MAP_MAX_LINK_MEDIA = 384;
const MP_NETWORK_MAP_EDIT_LOAD_MAX = 2000;
const MP_NETWORK_MAP_CANVAS_MAX = 4000;
/** The actions a person (or an accepted Westy proposal) can take, and nothing else. */
const MP_NETWORK_MAP_EDIT_ACTIONS = ['rename', 'set_type', 'hide', 'unhide', 'confirm_link', 'reject_link', 'undo_link',
    'add_link', 'remove_link', 'save_positions', 'reset_positions', 'lock', 'unlock', 'mark_reviewed'];
/** The only actions Westy may suggest. An administrator accepts each one; Westy never edits a map itself. */
const MP_NETWORK_MAP_SUGGESTABLE_ACTIONS = ['confirm_link', 'reject_link', 'add_link'];

final class NetworkMapEditRefused extends RuntimeException
{
    public function __construct(string $message, public readonly int $status = 422) { parent::__construct($message); }
}

/** Make a fresh key for a device added by a person. */
function network_map_manual_node_key(): string
{
    throw new RuntimeException('not implemented: network_map_manual_node_key');
}

/** Identify a media choice by its unordered pair of device keys. */
function network_map_media_subject(string $a, string $b): string
{
    throw new RuntimeException('not implemented: network_map_media_subject');
}

/** Alias or key → the node's current key, for every node on the saved map. */
function network_map_node_index(array $map): array
{
    $index = [];
    foreach (is_array($map['nodes'] ?? null) ? $map['nodes'] : [] as $node) {
        if (!is_array($node) || !is_string($node['key'] ?? null)) continue;
        foreach (array_merge([$node['key']], is_array($node['aliases'] ?? null) ? $node['aliases'] : []) as $alias) {
            if (is_string($alias)) $index[$alias] = $node['key'];
        }
    }
    return $index;
}

function network_map_edit_node(array $map, mixed $raw): string
{
    $index = network_map_node_index($map);
    if (!is_string($raw) || strlen($raw) > 96 || !isset($index[$raw])) throw new NetworkMapEditRefused('That device is not on this map. Reload and try again.');
    return $index[$raw];
}

function network_map_edit_link(array $map, mixed $raw, bool $inferredOnly): array
{
    foreach (is_array($map['links'] ?? null) ? $map['links'] : [] as $link) {
        if (is_array($link) && is_string($raw) && ($link['key'] ?? null) === $raw) {
            if ($inferredOnly && ($link['class'] ?? '') !== 'inferred') throw new NetworkMapEditRefused('Only an inferred link can be confirmed or rejected.');
            return $link;
        }
    }
    throw new NetworkMapEditRefused('That link is not on this map. Reload and try again.');
}

/** Cleaned person-typed text; '' when nothing printable is left. */
function network_map_edit_text(mixed $raw, int $max, string $what): string
{
    if (!is_string($raw)) throw new NetworkMapEditRefused('Enter ' . $what . '.');
    if (mb_strlen($raw) > $max * 2 || strlen($raw) > $max * 8) throw new NetworkMapEditRefused(ucfirst($what) . ' can be at most ' . $max . ' characters.');
    $clean = snmp_topology_text($raw, $max + 1);
    if (mb_strlen($clean) > $max) throw new NetworkMapEditRefused(ucfirst($what) . ' can be at most ' . $max . ' characters.');
    return $clean;
}

/**
 * Validate one action against the saved map and the current edits, and return the writes it makes:
 * a list of ['op' => 'set'|'delete', 'kind' => edit kind, 'subject' => key, 'value' => array|null].
 * $positions is the current drawn layout (node key → [x, y]) used by "lock"; $random makes new ids.
 */
function network_map_edit_plan(array $map, array $edits, string $action, array $input, int $now, array $positions = [], ?callable $random = null): array
{
    $byKind = [];
    foreach ($edits as $edit) $byKind[$edit['kind']][$edit['subject']] = $edit;
    $set = static fn(string $kind, string $subject, array $value): array => ['op' => 'set', 'kind' => $kind, 'subject' => $subject, 'value' => $value];
    $delete = static fn(string $kind, string $subject): array => ['op' => 'delete', 'kind' => $kind, 'subject' => $subject, 'value' => null];
    switch ($action) {
        case 'rename':
            $node = network_map_edit_node($map, $input['node'] ?? null);
            $label = network_map_edit_text($input['label'] ?? null, MP_NETWORK_MAP_LABEL_MAX, 'a name');
            return [$label === '' ? $delete('node_label', $node) : $set('node_label', $node, ['label' => $label])];
        case 'set_type':
            $node = network_map_edit_node($map, $input['node'] ?? null);
            $type = $input['type'] ?? null;
            if ($type === 'auto') return [$delete('node_type', $node)];
            if (!network_map_node_type_valid($type)) throw new NetworkMapEditRefused('Choose a device type from the list.');
            return [$set('node_type', $node, ['type' => $type])];
        case 'hide':
            return [$set('node_hidden', network_map_edit_node($map, $input['node'] ?? null), ['hidden' => true])];
        case 'unhide':
            $subject = is_string($input['node'] ?? null) ? $input['node'] : '';
            if (!isset($byKind['node_hidden'][$subject])) throw new NetworkMapEditRefused('That device is not hidden.');
            return [$delete('node_hidden', $subject)];
        case 'confirm_link':
        case 'reject_link':
            $link = network_map_edit_link($map, $input['link'] ?? null, true);
            return [$set('link_decision', $link['key'], ['decision' => $action === 'confirm_link' ? 'confirm' : 'reject'])];
        case 'undo_link':
            $subject = is_string($input['link'] ?? null) ? $input['link'] : '';
            if (!isset($byKind['link_decision'][$subject])) throw new NetworkMapEditRefused('There is no decision on that link to undo.');
            return [$delete('link_decision', $subject)];
        case 'add_link':
            $from = network_map_edit_node($map, $input['from'] ?? null);
            $to = network_map_edit_node($map, $input['to'] ?? null);
            if ($from === $to) throw new NetworkMapEditRefused('Choose two different devices.');
            $note = network_map_edit_text($input['note'] ?? '', MP_NETWORK_MAP_NOTE_MAX, 'a note');
            $manual = $byKind['manual_link'] ?? [];
            if (count($manual) >= MP_NETWORK_MAP_MAX_MANUAL_LINKS) throw new NetworkMapEditRefused('This map already has ' . MP_NETWORK_MAP_MAX_MANUAL_LINKS . ' manual links.');
            foreach ($manual as $edit) {
                $pair = [$edit['value']['from'] ?? '', $edit['value']['to'] ?? '']; sort($pair);
                $want = [$from, $to]; sort($want);
                if ($pair === $want) throw new NetworkMapEditRefused('These two devices already have a manual link.');
            }
            $id = 'm' . bin2hex(($random ?? static fn(int $n): string => random_bytes($n))(8));
            return [$set('manual_link', $id, ['from' => $from, 'to' => $to, 'note' => $note])];
        case 'remove_link':
            $subject = is_string($input['link'] ?? null) ? $input['link'] : '';
            if (!isset($byKind['manual_link'][$subject])) throw new NetworkMapEditRefused('That manual link is not on this map.');
            return [$delete('manual_link', $subject)];
        case 'save_positions':
            $raw = $input['positions'] ?? null;
            if (is_string($raw)) {
                if (strlen($raw) > 32768) throw new NetworkMapEditRefused('Too many positions in one save.');
                try { $raw = json_decode($raw, true, 4, JSON_THROW_ON_ERROR); }
                catch (Throwable $e) { throw new NetworkMapEditRefused('The layout could not be read.'); }
            }
            if (!is_array($raw) || $raw === [] || count($raw) > MP_NETWORK_MAP_MAX_NODES + MP_NETWORK_MAP_MAX_GHOSTS) throw new NetworkMapEditRefused('The layout could not be read.');
            $ops = [];
            foreach ($raw as $key => $point) {
                $node = network_map_edit_node($map, (string)$key);
                if (!is_array($point) || !array_is_list($point) || count($point) !== 2) throw new NetworkMapEditRefused('The layout could not be read.');
                foreach ($point as $coordinate) {
                    if (!is_int($coordinate) || $coordinate < 0 || $coordinate > MP_NETWORK_MAP_CANVAS_MAX) throw new NetworkMapEditRefused('A device was moved outside the map.');
                }
                $ops[$node] = $set('node_position', $node, ['x' => $point[0], 'y' => $point[1]]);
            }
            return array_values($ops);
        case 'reset_positions':
            return array_map(static fn(string $subject): array => $delete('node_position', $subject), array_keys($byKind['node_position'] ?? []));
        case 'lock':
            $ops = [];
            $index = network_map_node_index($map);
            foreach ($positions as $key => $point) {
                if (!isset($index[$key]) || isset($byKind['node_position'][$index[$key]])) continue;
                $ops[] = $set('node_position', $index[$key], ['x' => max(0, min(MP_NETWORK_MAP_CANVAS_MAX, (int)$point[0])), 'y' => max(0, min(MP_NETWORK_MAP_CANVAS_MAX, (int)$point[1]))]);
            }
            $ops[] = $set('layout_lock', '', ['locked' => true]);
            return $ops;
        case 'unlock':
            return [$delete('layout_lock', '')];
        case 'mark_reviewed':
            return [$set('reviewed', '', ['at' => gmdate('Y-m-d\TH:i:s\Z', $now)])];
    }
    // Anything not named above, including every action outside MP_NETWORK_MAP_EDIT_ACTIONS.
    throw new NetworkMapEditRefused('That change is not available.');
}

/**
 * Apply stored edits to a saved map for showing it. Pure. Edits whose device or link is no longer on
 * the map are kept in storage but have no effect; nothing here can add a device the map lacks.
 */
function network_map_apply_edits(array $map, array $edits): array
{
    $index = network_map_node_index($map);
    $labels = []; $types = []; $hidden = []; $positions = []; $decisions = []; $manual = []; $locked = false; $reviewed = null;
    foreach ($edits as $edit) {
        $value = is_array($edit['value'] ?? null) ? $edit['value'] : [];
        $subject = (string)($edit['subject'] ?? '');
        $node = $index[$subject] ?? null;
        switch ($edit['kind'] ?? '') {
            case 'node_label':
                $label = snmp_topology_text($value['label'] ?? '', MP_NETWORK_MAP_LABEL_MAX);
                if ($node !== null && $label !== '') $labels[$node] = $label;
                break;
            case 'node_type':
                if ($node !== null && network_map_node_type_valid($value['type'] ?? null)) $types[$node] = $value['type'];
                break;
            case 'node_hidden':
                if ($node !== null && ($value['hidden'] ?? false) === true) $hidden[$node] = $subject;
                break;
            case 'node_position':
                $x = $value['x'] ?? null; $y = $value['y'] ?? null;
                if ($node !== null && is_int($x) && is_int($y)) $positions[$node] = [max(0, min(MP_NETWORK_MAP_CANVAS_MAX, $x)), max(0, min(MP_NETWORK_MAP_CANVAS_MAX, $y))];
                break;
            case 'link_decision':
                if (in_array($value['decision'] ?? null, ['confirm', 'reject'], true)) $decisions[$subject] = $value['decision'];
                break;
            case 'manual_link':
                if (preg_match('/^m[0-9a-f]{16}$/D', $subject) === 1 && count($manual) < MP_NETWORK_MAP_MAX_MANUAL_LINKS) $manual[$subject] = $value;
                break;
            case 'layout_lock':
                $locked = $locked || ($value['locked'] ?? false) === true;
                break;
            case 'reviewed':
                $at = network_map_ts($value['at'] ?? null);
                if ($at !== null) $reviewed = gmdate('Y-m-d\TH:i:s\Z', $at);
                break;
        }
    }
    $nodes = []; $hiddenNodes = [];
    foreach ($map['nodes'] as $node) {
        $key = $node['key'];
        if (isset($hidden[$key])) {
            $hiddenNodes[] = ['key' => $key, 'subject' => $hidden[$key], 'name' => $labels[$key] ?? $node['name'], 'type' => $types[$key] ?? $node['type'], 'state' => $node['state']];
            continue;
        }
        $node['auto_name'] = $node['name'];
        $node['auto_type'] = $node['type'];
        if (isset($labels[$key])) $node['name'] = $labels[$key];
        if (isset($types[$key])) $node['type'] = $types[$key];
        $node['pos'] = $positions[$key] ?? null;
        $nodes[$key] = $node;
    }
    $links = []; $rejected = [];
    foreach ($map['links'] as $link) {
        if (!isset($nodes[$link['from']], $nodes[$link['to']])) continue;
        $decision = $link['class'] === 'inferred' ? ($decisions[$link['key']] ?? null) : null;
        if ($decision === 'reject') {
            $rejected[] = ['key' => $link['key'], 'from' => $link['from'], 'to' => $link['to'], 'basis' => $link['basis']];
            continue;
        }
        $link['confirmed_by_person'] = $decision === 'confirm';
        if ($decision === 'confirm') $link['class'] = 'manual';
        $links[] = $link;
    }
    $manualLinks = [];
    foreach ($manual as $subject => $value) {
        $from = $index[$value['from'] ?? ''] ?? null; $to = $index[$value['to'] ?? ''] ?? null;
        $note = snmp_topology_text($value['note'] ?? '', MP_NETWORK_MAP_NOTE_MAX);
        $manualLinks[] = ['key' => $subject, 'from' => $from, 'to' => $to, 'note' => $note, 'shown' => $from !== null && $to !== null && $from !== $to && isset($nodes[$from], $nodes[$to])];
        if ($from === null || $to === null || $from === $to || !isset($nodes[$from], $nodes[$to])) continue;
        [$a, $b] = strcmp($from, $to) < 0 ? [$from, $to] : [$to, $from];
        $links[] = ['key' => $subject, 'from' => $a, 'to' => $b, 'class' => 'manual', 'sources' => ['manual'], 'state' => 'present',
            'medium' => '', 'from_port' => '', 'to_port' => '', 'parent' => '', 'basis' => $note, 'last_seen_at' => null,
            'confirmed_by_person' => false, 'manual' => true];
    }
    $map['nodes'] = array_values($nodes);
    $map['links'] = $links;
    $map['state'] = $map['nodes'] === [] ? 'no_nodes' : ($links === [] ? 'no_links' : 'links');
    $map['counts']['inferred'] = count(array_filter($links, static fn(array $l): bool => $l['class'] === 'inferred'));
    $map['counts']['links'] = count($links);
    $map['edits'] = ['locked' => $locked, 'reviewed_at' => $reviewed, 'hidden' => $hiddenNodes, 'rejected' => $rejected,
        'manual' => $manualLinks, 'positions' => count($positions)];
    return $map;
}
