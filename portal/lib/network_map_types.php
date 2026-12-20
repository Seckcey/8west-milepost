<?php
/**
 * The one shared definition of what an automatic network map can contain: device types, markers,
 * link classes, link states and media. The builder only emits these keys. The drawing, the page
 * legend and Westy's legend all read their names, meanings, icons and line patterns from here, so
 * they cannot disagree.
 */
declare(strict_types=1);

const MP_NETWORK_MAP_MODEL_VERSION = 1;

/**
 * Device types, in drawing priority order (rank). Discovery uses explicit fields, never a name.
 * The additional types after unknown are chosen by a person. Icons are 16x16 stroke paths.
 */
const MP_NETWORK_MAP_NODE_TYPES = [
    'gateway'      => ['label' => 'Gateway or router', 'rank' => 0,
        'icon' => 'M8 1.5a6.5 6.5 0 1 0 0 13a6.5 6.5 0 1 0 0-13M1.5 8h13M8 1.5c2.2 2.2 2.2 10.8 0 13M8 1.5c-2.2 2.2-2.2 10.8 0 13'],
    'firewall'     => ['label' => 'Firewall', 'rank' => 1,
        'icon' => 'M1.5 2.5h13v11h-13zM1.5 6.2h13M1.5 9.8h13M5.5 2.5v3.7M10.5 6.2v3.6M5.5 9.8v3.7'],
    'switch'       => ['label' => 'Switch', 'rank' => 2,
        'icon' => 'M1 4.5h14v7H1zM3.5 8h1.2M6 8h1.2M8.5 8h1.2M11 8h1.2'],
    'access_point' => ['label' => 'Access point', 'rank' => 3,
        'icon' => 'M1.8 6.2a8.8 8.8 0 0 1 12.4 0M4.1 8.7a5.4 5.4 0 0 1 7.8 0M6.4 11.1a2.1 2.1 0 0 1 3.2 0M8 13.6v.1'],
    'server'       => ['label' => 'Server', 'rank' => 4,
        'icon' => 'M2.5 1.5h11v5.5h-11zM2.5 9h11v5.5h-11zM5 4.2v.1M5 11.7v.1'],
    'printer'      => ['label' => 'Printer', 'rank' => 5,
        'icon' => 'M4 6V1.5h8V6M1.5 6h13v6h-2.5M4 12H1.5V6M4 9.5h8v5H4z'],
    'computer'     => ['label' => 'Computer', 'rank' => 6,
        'icon' => 'M1.5 2h13v8.5h-13zM5.5 14h5M8 10.5V14'],
    'phone_tablet' => ['label' => 'Phone or tablet', 'rank' => 7,
        'icon' => 'M4.5 1h7v14h-7zM7.2 12.6h1.6'],
    'unknown'      => ['label' => 'Unmanaged or unknown device', 'rank' => 8,
        'icon' => 'M8 1.5a6.5 6.5 0 1 0 0 13a6.5 6.5 0 1 0 0-13M6 6.1a2 2 0 1 1 2.8 1.8c-.6.3-.8.7-.8 1.3M8 11.3v.1'],
    'internet'     => ['label' => 'Internet', 'rank' => 9,
        'icon' => 'M4 12.5a3 3 0 0 1-.5-6A4.5 4.5 0 0 1 12.3 6a3.3 3.3 0 0 1-.6 6.5H4z'],
    'modem'        => ['label' => 'Modem', 'rank' => 10,
        'icon' => 'M2 8.5l2-5h8l2 5v4H2zM2 8.5h12M4.5 10.5h.2M7 10.5h.2M10 10.5h2'],
    'nas'          => ['label' => 'Network storage (NAS)', 'rank' => 11,
        'icon' => 'M2 2h12v12H2zM5 2v12M8 2v12M11 2v12M3.5 4v1M6.5 4v1M9.5 4v1M12.5 4v1'],
    'laptop'       => ['label' => 'Laptop', 'rank' => 12,
        'icon' => 'M3 2.5h10V11H3zM3 11l-2 2.5h14L13 11'],
    'camera'       => ['label' => 'Camera', 'rank' => 13,
        'icon' => 'M1.5 5h3l1-2h5l1 2h3v8h-13zM11 8.8a3 3 0 1 1-6 0a3 3 0 1 1 6 0'],
    'voip_phone'   => ['label' => 'VoIP phone', 'rank' => 14,
        'icon' => 'M2 2.5h3V6L3.8 7a11 11 0 0 0 5.2 5.2l1-1.2h3.5v3C7 15 1 9 2 2.5zM8 2h6v5H8z'],
    'ups'          => ['label' => 'Battery backup (UPS)', 'rank' => 15,
        'icon' => 'M3 3h10v11H3zM6 3V1h4v2M9 5L6 9h4l-3 3'],
    'tv_display'   => ['label' => 'TV or display', 'rank' => 16,
        'icon' => 'M1.5 3h13v9h-13zM5 12l-2 2M11 12l2 2M4 7l2-2'],
    'iot'          => ['label' => 'IoT device', 'rank' => 17,
        'icon' => 'M3.5 3.5h9v9h-9zM6 6h4v4H6zM6 1v2.5M10 1v2.5M6 12.5V15M10 12.5V15M1 6h2.5M1 10h2.5M12.5 6H15M12.5 10H15'],
];

/** Markers drawn on a device as well as its type: a text badge, and the words in its note. */
const MP_NETWORK_MAP_MARKERS = [
    'new'      => ['label' => 'New since last look', 'meaning' => 'First seen after the map was last marked reviewed.', 'badge' => 'NEW'],
    'not_seen' => ['label' => 'Not seen since', 'meaning' => 'No source reports this device any more. It stays until someone hides it.', 'badge' => 'GONE'],
];

/**
 * What a link is. Strongest first; a link that several sources report takes the strongest class.
 * Each class has its own dash pattern (`dash`, an SVG stroke-dasharray; '' is solid) as well as its
 * colour, so the line types never differ by colour alone.
 */
const MP_NETWORK_MAP_LINK_CLASSES = [
    'confirmed' => ['label' => 'Confirmed', 'meaning' => 'Both ends report it, or UniFi reports the uplink.', 'strength' => 3, 'dash' => ''],
    'reported'  => ['label' => 'Reported', 'meaning' => 'One end reports it.', 'strength' => 2, 'dash' => '10 4'],
    'manual'    => ['label' => 'Manual', 'meaning' => 'Added or confirmed by a person.', 'strength' => 1, 'dash' => '12 4 2 4'],
    'inferred'  => ['label' => 'Inferred', 'meaning' => 'Worked out from addresses, not confirmed. Never used for alerts or actions.', 'strength' => 0, 'dash' => '2 5'],
];

/** Whether a link is still seen. A missing link is drawn in its state's pattern; a stale one keeps its class's. */
const MP_NETWORK_MAP_LINK_STATES = [
    'present' => ['label' => 'Current', 'meaning' => 'Seen in the latest data.', 'dash' => null],
    // A stale link keeps its class's own pattern (so confirmed and reported stay distinct), drawn faded
    // and marked "stale" in words.
    'stale'   => ['label' => 'Stale', 'meaning' => 'Its source has not refreshed recently. Drawn faded and marked “stale”.', 'dash' => null, 'marker' => 'stale'],
    'missing' => ['label' => 'Missing', 'meaning' => 'No longer seen.', 'dash' => '14 6'],
];

/** Only where a source says so. `glyph` is drawn on the line; a medium with no glyph is not drawn. */
const MP_NETWORK_MAP_MEDIA = [
    'wired'    => ['label' => 'Wired', 'meaning' => 'UniFi reports a wired connection.', 'glyph' => null],
    'wireless' => ['label' => 'Wireless', 'meaning' => 'UniFi reports a wireless connection.',
        'glyph' => 'M2.5 6.5a7.8 7.8 0 0 1 11 0M4.6 9a4.8 4.8 0 0 1 6.8 0M7 11.5a1.5 1.5 0 0 1 2 0'],
];

/**
 * Where each link came from, in plain words. 'subnet' and 'unifi_client_ip' are the only inferred bases.
 */
const MP_NETWORK_MAP_LINK_SOURCES = [
    'unifi_uplink'    => 'From UniFi (device uplink)',
    'lldp'            => 'From LLDP',
    'unifi_client'    => 'From UniFi (connected client)',
    'unifi_client_ip' => 'Inferred: UniFi client with the same address',
    'subnet'          => 'Inferred: same subnet as the gateway',
    'manual'          => 'Added by a person',
];

/** Media shown in the designer, separate from the discovery source's medium. */
const MP_NETWORK_MAP_MEDIA_KINDS = [
    'fiber' => ['label' => 'Fiber', 'glyph' => 'M1 8h6l5-5M7 8h8M7 8l5 5', 'class' => 'nm-media-fiber'],
    'copper' => ['label' => 'Copper', 'glyph' => 'M1 6h14M1 10h14M4 4v8M12 4v8', 'class' => 'nm-media-copper'],
    'wireless' => ['label' => 'Wireless', 'glyph' => MP_NETWORK_MAP_MEDIA['wireless']['glyph'], 'class' => 'nm-media-wireless'],
    'unknown' => ['label' => 'Unknown', 'glyph' => null, 'class' => 'nm-media-unknown'],
];

/** What each node source is called on the page. */
const MP_NETWORK_MAP_NODE_SOURCES = [
    'unifi' => 'UniFi',
    'snmp'  => 'Saved SNMP device',
    'agent' => 'Milepost agent',
    'lldp'  => 'Seen over LLDP',
    'lan'   => 'Network scan',
    'manual' => 'Added by a person',
];

/**
 * Vendor object identifiers (sysObjectID prefixes) that name a device type outright. Deliberately
 * short: a vendor prefix only, never a name, address or port guess.
 */
const MP_NETWORK_MAP_SNMP_TYPE_PREFIXES = [
    '1.3.6.1.4.1.12356.101.' => 'firewall',     // Fortinet FortiGate
    '1.3.6.1.4.1.12356.106.' => 'switch',       // Fortinet FortiSwitch
    '1.3.6.1.4.1.12356.120.' => 'access_point', // Fortinet FortiAP
    '1.3.6.1.4.1.25461.'     => 'firewall',     // Palo Alto Networks
    '1.3.6.1.4.1.8741.'      => 'firewall',     // SonicWall
    '1.3.6.1.4.1.2620.'      => 'firewall',     // Check Point
];

function network_map_node_type_valid(mixed $type): bool
{
    return is_string($type) && array_key_exists($type, MP_NETWORK_MAP_NODE_TYPES);
}

/** The dash pattern a link is drawn with: its state's when stale or missing, otherwise its class's. */
function network_map_link_dash(string $class, string $state): string
{
    $stateDash = MP_NETWORK_MAP_LINK_STATES[$state]['dash'] ?? null;
    return is_string($stateDash) ? $stateDash : (string)(MP_NETWORK_MAP_LINK_CLASSES[$class]['dash'] ?? '');
}
