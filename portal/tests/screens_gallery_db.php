<?php
/**
 * Screens gallery — the SQLite stand-in for Milepost's MySQL database. TEST TOOLING ONLY.
 *
 * Two jobs, both used only by portal/tests/screens_gallery.mjs inside a disposable copy of the portal:
 *
 *  1. BUILD (CLI): read db/schema.sql + every db/migrations/*.sql in filename order and fold them into
 *     one table model (CREATE / ALTER / RENAME / DROP, including the ALTERs that migrations wrap in
 *     dynamic SQL), then write a SQLite database with those tables and an `information_schema`
 *     side database that answers the "is this table/column installed?" probes the pages make.
 *        php screens_gallery_db.php build <portal-dir> <out.sqlite> <out-information-schema.sqlite>
 *
 *  2. RUNTIME: mp_gallery_pdo() returns a PDO subclass whose prepare/query/exec pass each statement
 *     through mp_gallery_sql(), a small MySQL-to-SQLite dialect shim (INTERVAL arithmetic,
 *     ON DUPLICATE KEY UPDATE, SHOW TABLES, FOR UPDATE, GROUP_CONCAT … SEPARATOR, MySQL functions).
 *     Production SQL is never edited: the shim only rewrites the statement text the copy hands to
 *     SQLite at run time. A statement the shim cannot express fails exactly as it would, and the
 *     gallery records the screen as "cannot render on SQLite" with the error.
 *
 * Nothing here can reach MySQL, the network, or production. Triggers, stored procedures, foreign keys,
 * CHECK constraints and NOT NULL are deliberately dropped: the gallery renders pages, it does not
 * prove database invariants (the MySQL suites do that).
 */
declare(strict_types=1);

// ───────────────────────────── schema model ─────────────────────────────

/** Remove comments outside string literals. */
function mpg_strip_comments(string $sql): string
{
    $out = '';
    $n = strlen($sql);
    for ($i = 0; $i < $n; $i++) {
        $c = $sql[$i];
        if ($c === "'" || $c === '"' || $c === '`') {
            $j = $i + 1;
            while ($j < $n) {
                if ($sql[$j] === '\\' && $c !== '`') { $j += 2; continue; }
                if ($sql[$j] === $c) {
                    if ($j + 1 < $n && $sql[$j + 1] === $c) { $j += 2; continue; }
                    break;
                }
                $j++;
            }
            $out .= substr($sql, $i, $j - $i + 1);
            $i = $j;
            continue;
        }
        if ($c === '-' && ($sql[$i + 1] ?? '') === '-' && (($sql[$i + 2] ?? ' ') === ' ' || ($sql[$i + 2] ?? '') === "\t" || ($sql[$i + 2] ?? "\n") === "\n" || ($sql[$i + 2] ?? '') === "\r")) {
            while ($i < $n && $sql[$i] !== "\n") $i++;
            $out .= "\n";
            continue;
        }
        if ($c === '#') {
            while ($i < $n && $sql[$i] !== "\n") $i++;
            $out .= "\n";
            continue;
        }
        if ($c === '/' && ($sql[$i + 1] ?? '') === '*') {
            $end = strpos($sql, '*/', $i + 2);
            $i = $end === false ? $n : $end + 1;
            $out .= ' ';
            continue;
        }
        $out .= $c;
    }
    return $out;
}

/** Split on a delimiter outside quotes and parentheses-insensitive (statements). */
function mpg_split_statements(string $sql, string $delimiter = ';'): array
{
    $parts = [];
    $buf = '';
    $n = strlen($sql);
    $dl = strlen($delimiter);
    for ($i = 0; $i < $n; $i++) {
        $c = $sql[$i];
        if ($c === "'" || $c === '"' || $c === '`') {
            $j = $i + 1;
            while ($j < $n) {
                if ($sql[$j] === '\\' && $c !== '`') { $j += 2; continue; }
                if ($sql[$j] === $c) {
                    if ($j + 1 < $n && $sql[$j + 1] === $c) { $j += 2; continue; }
                    break;
                }
                $j++;
            }
            $buf .= substr($sql, $i, $j - $i + 1);
            $i = $j;
            continue;
        }
        if (substr($sql, $i, $dl) === $delimiter) {
            if (trim($buf) !== '') $parts[] = trim($buf);
            $buf = '';
            $i += $dl - 1;
            continue;
        }
        $buf .= $c;
    }
    if (trim($buf) !== '') $parts[] = trim($buf);
    return $parts;
}

/** Split on top-level commas (outside quotes and parentheses). */
function mpg_split_commas(string $s): array
{
    $parts = [];
    $buf = '';
    $depth = 0;
    $n = strlen($s);
    for ($i = 0; $i < $n; $i++) {
        $c = $s[$i];
        if ($c === "'" || $c === '"' || $c === '`') {
            $j = $i + 1;
            while ($j < $n) {
                if ($s[$j] === '\\' && $c !== '`') { $j += 2; continue; }
                if ($s[$j] === $c) {
                    if ($j + 1 < $n && $s[$j + 1] === $c) { $j += 2; continue; }
                    break;
                }
                $j++;
            }
            $buf .= substr($s, $i, $j - $i + 1);
            $i = $j;
            continue;
        }
        if ($c === '(') $depth++;
        if ($c === ')') $depth--;
        if ($c === ',' && $depth === 0) { $parts[] = trim($buf); $buf = ''; continue; }
        $buf .= $c;
    }
    if (trim($buf) !== '') $parts[] = trim($buf);
    return $parts;
}

function mpg_ident(string $s): string
{
    $s = trim($s);
    $s = trim($s, '`"');
    if (str_contains($s, '.')) $s = substr($s, strrpos($s, '.') + 1);
    return trim($s, '`"');
}

/** Read the identifier at the start of $s; returns [name, rest]. */
function mpg_take_ident(string $s): array
{
    $s = ltrim($s);
    if ($s === '') return ['', ''];
    if ($s[0] === '`') {
        $end = strpos($s, '`', 1);
        return [substr($s, 1, $end - 1), substr($s, $end + 1)];
    }
    if (preg_match('/^([A-Za-z0-9_$.]+)(.*)$/s', $s, $m)) {
        return [mpg_ident($m[1]), $m[2]];
    }
    return ['', $s];
}

/** Column list "(a, `b`(10), c DESC)" → ['a','b','c']. */
function mpg_cols(string $list): array
{
    $list = trim($list);
    if (str_starts_with($list, '(')) $list = substr($list, 1, strrpos($list, ')') - 1);
    $out = [];
    foreach (mpg_split_commas($list) as $part) {
        [$name] = mpg_take_ident($part);
        if ($name !== '') $out[] = $name;
    }
    return $out;
}

final class MpgSchema
{
    /** @var array<string, array{cols: array<string, string>, pk: string[], unique: array<string, string[]>, indexes: array<string, string[]>, auto: ?string}> */
    public array $tables = [];
    /** @var string[] */
    public array $notes = [];
    /** @var string[] ALTERs that ran before their table existed (filename order differs from apply order). */
    public array $deferred = [];

    public function apply(string $stmt): void
    {
        $s = trim($stmt);
        if ($s === '') return;
        if (preg_match('/^CREATE\s+(?:TEMPORARY\s+)?TABLE\s+(IF\s+NOT\s+EXISTS\s+)?(`[^`]+`|[\w.]+)\s*(.*)$/is', $s, $m)) {
            $name = mpg_ident($m[2]);
            $rest = trim($m[3]);
            if ($m[1] !== '' && isset($this->tables[$name])) return;
            if (preg_match('/^LIKE\s+(`[^`]+`|[\w.]+)/i', $rest, $lm)) {
                $src = mpg_ident($lm[1]);
                if (isset($this->tables[$src])) $this->tables[$name] = $this->tables[$src];
                return;
            }
            if (!str_starts_with($rest, '(')) { $this->notes[] = "skipped CREATE TABLE $name (no column list)"; return; }
            $depth = 0; $end = 0; $len = strlen($rest);
            for ($i = 0; $i < $len; $i++) {
                $c = $rest[$i];
                if ($c === "'" ) { $j = $i + 1; while ($j < $len && !($rest[$j] === "'" && ($rest[$j - 1] !== '\\'))) $j++; $i = $j; continue; }
                if ($c === '(') $depth++;
                if ($c === ')') { $depth--; if ($depth === 0) { $end = $i; break; } }
            }
            $body = substr($rest, 1, $end - 1);
            $table = ['cols' => [], 'pk' => [], 'unique' => [], 'indexes' => [], 'auto' => null];
            foreach (mpg_split_commas($body) as $def) $this->tableItem($table, $def, $name);
            $this->tables[$name] = $table;
            return;
        }
        if (preg_match('/^ALTER\s+(?:IGNORE\s+)?TABLE\s+(`[^`]+`|[\w.]+)\s*(.*)$/is', $s, $m)) {
            $name = mpg_ident($m[1]);
            if (!isset($this->tables[$name])) { $this->deferred[] = $s; return; }
            foreach (mpg_split_commas($m[2]) as $clause) $this->alterClause($name, $clause);
            return;
        }
        if (preg_match('/^RENAME\s+TABLE\s+(.*)$/is', $s, $m)) {
            foreach (mpg_split_commas($m[1]) as $pair) {
                if (preg_match('/^(`[^`]+`|[\w.]+)\s+TO\s+(`[^`]+`|[\w.]+)$/is', trim($pair), $pm)) {
                    $from = mpg_ident($pm[1]); $to = mpg_ident($pm[2]);
                    if (isset($this->tables[$from])) { $this->tables[$to] = $this->tables[$from]; unset($this->tables[$from]); }
                }
            }
            return;
        }
        if (preg_match('/^DROP\s+(?:TEMPORARY\s+)?TABLE\s+(?:IF\s+EXISTS\s+)?(.*)$/is', $s, $m)) {
            foreach (mpg_split_commas($m[1]) as $t) unset($this->tables[mpg_ident($t)]);
            return;
        }
        if (preg_match('/^CREATE\s+(UNIQUE\s+)?INDEX\s+(`[^`]+`|\w+)\s+ON\s+(`[^`]+`|[\w.]+)\s*(\(.*\))/is', $s, $m)) {
            $t = mpg_ident($m[3]);
            if (isset($this->tables[$t])) $this->tables[$t][$m[1] !== '' ? 'unique' : 'indexes'][mpg_ident($m[2])] = mpg_cols($m[4]);
            return;
        }
        // SET/SELECT/INSERT/UPDATE/PREPARE/… : not schema. Dynamic DDL is extracted by the caller.
    }

    private function tableItem(array &$table, string $def, string $tableName): void
    {
        $d = trim($def);
        if ($d === '') return;
        if (preg_match('/^(?:CONSTRAINT\s+(?:`[^`]+`|\w+)\s+)?PRIMARY\s+KEY\s*(?:USING\s+\w+\s*)?(\(.*\))/is', $d, $m)) {
            $table['pk'] = mpg_cols($m[1]);
            return;
        }
        if (preg_match('/^(?:CONSTRAINT\s+(?:`[^`]+`|\w+)\s+)?UNIQUE\s+(?:KEY|INDEX)?\s*(`[^`]+`|\w+)?\s*(\(.*\))/is', $d, $m)) {
            $cols = mpg_cols($m[2]);
            $table['unique'][($m[1] ?? '') !== '' ? mpg_ident($m[1]) : 'uq_' . $tableName . '_' . implode('_', $cols)] = $cols;
            return;
        }
        if (preg_match('/^(?:KEY|INDEX)\s+(`[^`]+`|\w+)\s*(\(.*\))/is', $d, $m)) {
            $table['indexes'][mpg_ident($m[1])] = mpg_cols($m[2]);
            return;
        }
        if (preg_match('/^(KEY|INDEX|FULLTEXT|SPATIAL|CONSTRAINT|FOREIGN\s+KEY|CHECK)\b/i', $d)) return;
        [$col, $rest] = mpg_take_ident($d);
        if ($col === '') return;
        $table['cols'][$col] = trim($rest);
        if (preg_match('/\bAUTO_INCREMENT\b/i', $rest)) $table['auto'] = $col;
        if (preg_match('/\bPRIMARY\s+KEY\b/i', $rest)) $table['pk'] = [$col];
        elseif (preg_match('/\bUNIQUE\b/i', $rest)) $table['unique']['uq_' . $tableName . '_' . $col] = [$col];
    }

    private function alterClause(string &$name, string $clause): void
    {
        $c = trim($clause);
        $t = &$this->tables[$name];
        if ($c === '') return;
        if (preg_match('/^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?\((.*)\)\s*$/is', $c, $m) && !preg_match('/^ADD\s+(PRIMARY|UNIQUE|INDEX|KEY|CONSTRAINT|FOREIGN|FULLTEXT|SPATIAL|CHECK)/i', $c)) {
            foreach (mpg_split_commas($m[1]) as $def) $this->tableItem($t, $def, $name);
            return;
        }
        if (preg_match('/^ADD\s+(?:CONSTRAINT\s+(?:`[^`]+`|\w+)\s+)?PRIMARY\s+KEY\s*(\(.*\))/is', $c, $m)) { $t['pk'] = mpg_cols($m[1]); return; }
        if (preg_match('/^ADD\s+(?:CONSTRAINT\s+(?:`[^`]+`|\w+)\s+)?UNIQUE\s+(?:KEY|INDEX)?\s*(?:IF\s+NOT\s+EXISTS\s+)?(`[^`]+`|\w+)?\s*(\(.*\))/is', $c, $m)) {
            $cols = mpg_cols($m[2]);
            $t['unique'][($m[1] ?? '') !== '' ? mpg_ident($m[1]) : 'uq_' . $name . '_' . implode('_', $cols)] = $cols;
            return;
        }
        if (preg_match('/^ADD\s+(?:INDEX|KEY)\s+(?:IF\s+NOT\s+EXISTS\s+)?(`[^`]+`|\w+)\s*(\(.*\))/is', $c, $m)) {
            $t['indexes'][mpg_ident($m[1])] = mpg_cols($m[2]);
            return;
        }
        if (preg_match('/^ADD\s+(INDEX|KEY|FULLTEXT|SPATIAL|CONSTRAINT|FOREIGN|CHECK)\b/i', $c)) return;
        if (preg_match('/^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(.*)$/is', $c, $m)) {
            $def = preg_replace('/\s+(FIRST|AFTER\s+(`[^`]+`|\w+))\s*$/i', '', trim($m[1]));
            [$col] = mpg_take_ident($def);
            if ($col !== '' && isset($t['cols'][$col])) return;
            $this->tableItem($t, $def, $name);
            return;
        }
        if (preg_match('/^DROP\s+PRIMARY\s+KEY/i', $c)) { $t['pk'] = []; return; }
        if (preg_match('/^DROP\s+(?:INDEX|KEY)\s+(?:IF\s+EXISTS\s+)?(`[^`]+`|\w+)/i', $c, $m)) { unset($t['unique'][mpg_ident($m[1])], $t['indexes'][mpg_ident($m[1])]); return; }
        if (preg_match('/^DROP\s+(FOREIGN\s+KEY|CHECK|CONSTRAINT)\b/i', $c)) return;
        if (preg_match('/^DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?(`[^`]+`|\w+)/i', $c, $m)) {
            $col = mpg_ident($m[1]);
            unset($t['cols'][$col]);
            foreach ($t['unique'] as $k => $cols) if (in_array($col, $cols, true)) unset($t['unique'][$k]);
            foreach ($t['indexes'] as $k => $cols) if (in_array($col, $cols, true)) unset($t['indexes'][$k]);
            return;
        }
        if (preg_match('/^MODIFY\s+(?:COLUMN\s+)?(.*)$/is', $c, $m)) {
            $def = preg_replace('/\s+(FIRST|AFTER\s+(`[^`]+`|\w+))\s*$/i', '', trim($m[1]));
            [$col, $rest] = mpg_take_ident($def);
            if ($col !== '') $t['cols'][$col] = trim($rest);
            if (preg_match('/\bAUTO_INCREMENT\b/i', $rest)) $t['auto'] = $col;
            return;
        }
        if (preg_match('/^CHANGE\s+(?:COLUMN\s+)?(`[^`]+`|\w+)\s+(.*)$/is', $c, $m)) {
            $old = mpg_ident($m[1]);
            $def = preg_replace('/\s+(FIRST|AFTER\s+(`[^`]+`|\w+))\s*$/i', '', trim($m[2]));
            [$new, $rest] = mpg_take_ident($def);
            $this->renameCol($t, $old, $new);
            $t['cols'][$new] = trim($rest);
            return;
        }
        if (preg_match('/^RENAME\s+COLUMN\s+(`[^`]+`|\w+)\s+TO\s+(`[^`]+`|\w+)/i', $c, $m)) { $this->renameCol($t, mpg_ident($m[1]), mpg_ident($m[2])); return; }
        if (preg_match('/^RENAME\s+(?:INDEX|KEY)\s+(`[^`]+`|\w+)\s+TO\s+(`[^`]+`|\w+)/i', $c, $m)) {
            $o = mpg_ident($m[1]);
            if (isset($t['unique'][$o])) { $t['unique'][mpg_ident($m[2])] = $t['unique'][$o]; unset($t['unique'][$o]); }
            if (isset($t['indexes'][$o])) { $t['indexes'][mpg_ident($m[2])] = $t['indexes'][$o]; unset($t['indexes'][$o]); }
            return;
        }
        if (preg_match('/^RENAME\s+(?:TO|AS)?\s*(`[^`]+`|[\w.]+)/i', $c, $m)) {
            $to = mpg_ident($m[1]);
            $this->tables[$to] = $t; unset($this->tables[$name]); $name = $to;
            return;
        }
        if (preg_match('/^ALTER\s+(?:COLUMN\s+)?(`[^`]+`|\w+)\s+SET\s+DEFAULT\s+(.*)$/is', $c, $m)) {
            $col = mpg_ident($m[1]);
            if (isset($t['cols'][$col])) $t['cols'][$col] = preg_replace('/\bDEFAULT\s+(\'(?:[^\'\\\\]|\\\\.|\'\')*\'|\S+)/i', '', $t['cols'][$col]) . ' DEFAULT ' . trim($m[2]);
            return;
        }
        // ENGINE=, CONVERT TO CHARACTER SET, ALGORITHM=, LOCK=, ALTER … DROP DEFAULT, ORDER BY: no effect here.
    }

    private function renameCol(array &$t, string $old, string $new): void
    {
        if ($old === $new || !isset($t['cols'][$old])) return;
        $cols = [];
        foreach ($t['cols'] as $k => $v) $cols[$k === $old ? $new : $k] = $v;
        $t['cols'] = $cols;
        $t['pk'] = array_map(fn ($c) => $c === $old ? $new : $c, $t['pk']);
        foreach ($t['unique'] as $k => $cs) $t['unique'][$k] = array_map(fn ($c) => $c === $old ? $new : $c, $cs);
        foreach ($t['indexes'] as $k => $cs) $t['indexes'][$k] = array_map(fn ($c) => $c === $old ? $new : $c, $cs);
        if ($t['auto'] === $old) $t['auto'] = $new;
    }
}

/** MySQL column definition → [sqlite type, default clause or '', mysql type text, nullable]. */
function mpg_column_sqlite(string $def): array
{
    $type = '';
    if (preg_match('/^\s*([A-Za-z]+(?:\s+(?:UNSIGNED|SIGNED|ZEROFILL|VARYING|PRECISION))*\s*(?:\((?:[^()\']|\'(?:[^\'\\\\]|\\\\.|\'\')*\')*\))?(?:\s+(?:UNSIGNED|SIGNED|ZEROFILL))*)/i', $def, $m)) $type = trim($m[1]);
    $u = strtoupper($type);
    $base = strtoupper((string)preg_replace('/[^A-Za-z].*$/s', '', $type));
    $affinity = match (true) {
        str_contains($base, 'INT') || $base === 'BOOL' || $base === 'BOOLEAN' || $base === 'BIT' || $base === 'YEAR' => 'INTEGER',
        in_array($base, ['DECIMAL', 'NUMERIC', 'FLOAT', 'DOUBLE', 'REAL'], true) => 'REAL',
        in_array($base, ['BLOB', 'TINYBLOB', 'MEDIUMBLOB', 'LONGBLOB', 'BINARY', 'VARBINARY'], true) => 'BLOB',
        default => 'TEXT',
    };
    $default = '';
    if (preg_match('/\bDEFAULT\s+(\'(?:[^\'\\\\]|\\\\.|\'\')*\'|"(?:[^"\\\\]|\\\\.)*"|-?\d+(?:\.\d+)?|NULL|TRUE|FALSE|CURRENT_TIMESTAMP(?:\s*\(\s*\d*\s*\))?|NOW\s*\(\s*\d*\s*\)|b\'[01]+\'|\((?:[^()]|\([^()]*\))*\))/i', $def, $m)) {
        $v = $m[1];
        if (preg_match('/^(CURRENT_TIMESTAMP|NOW)/i', $v)) $default = 'DEFAULT CURRENT_TIMESTAMP';
        elseif (preg_match('/^b\'([01]+)\'$/i', $v, $bm)) $default = 'DEFAULT ' . bindec($bm[1]);
        elseif ($v[0] === '"') $default = "DEFAULT '" . str_replace("'", "''", stripcslashes(substr($v, 1, -1))) . "'";
        elseif ($v[0] === "'") $default = "DEFAULT '" . str_replace("'", "''", str_replace(["\\'", "''"], ["'", "'"], substr($v, 1, -1))) . "'";
        elseif ($v[0] === '(') {
            $inner = trim(substr($v, 1, -1));
            if (preg_match('/^\'(?:[^\'\\\\]|\\\\.|\'\')*\'$|^-?\d+(\.\d+)?$/', $inner)) $default = 'DEFAULT (' . $inner . ')';
        } else $default = 'DEFAULT ' . strtoupper($v) === 'DEFAULT TRUE' ? 'DEFAULT 1' : 'DEFAULT ' . (strtoupper($v) === 'FALSE' ? '0' : $v);
    }
    if (preg_match('/\bDEFAULT\s+TRUE\b/i', $def)) $default = 'DEFAULT 1';
    if (preg_match('/\bDEFAULT\s+FALSE\b/i', $def)) $default = 'DEFAULT 0';
    $nullable = !preg_match('/\bNOT\s+NULL\b/i', $def);
    return [$affinity, $default, $type, $nullable];
}

/** Pull executable DDL out of migration control flow: procedure bodies and dynamic-SQL strings. */
function mpg_ddl_statements(string $file): array
{
    $sql = mpg_strip_comments((string)file_get_contents($file));
    $stmts = [];
    // DELIMITER blocks: keep their bodies (procedures/triggers) for DDL extraction only.
    $chunks = preg_split('/^\s*DELIMITER\s+(\S+)\s*$/mi', $sql, -1, PREG_SPLIT_DELIM_CAPTURE) ?: [$sql];
    $delimiter = ';';
    for ($i = 0; $i < count($chunks); $i++) {
        if ($i % 2 === 1) { $delimiter = $chunks[$i]; continue; }
        foreach (mpg_split_statements($chunks[$i], $delimiter) as $s) $stmts[] = $s;
    }
    $out = [];
    foreach ($stmts as $s) {
        $trim = ltrim($s);
        if (preg_match('/^CREATE\s+(DEFINER\s*=\s*\S+\s+)?(PROCEDURE|TRIGGER|FUNCTION|EVENT|VIEW)\b/i', $trim)) {
            if (preg_match('/^CREATE\s+(DEFINER\s*=\s*\S+\s+)?PROCEDURE\b/i', $trim)) {
                // Statements inside BEGIN … END that are plain DDL, plus quoted dynamic DDL.
                $body = preg_replace('/^.*?\bBEGIN\b/is', '', $trim);
                foreach (mpg_split_statements((string)$body, ';') as $inner) {
                    $inner = trim($inner);
                    // Unwrap guarded tenant settings additions without replaying unrelated conditional branches.
                    if (preg_match('/^IF\s+NOT\s+EXISTS\s*\(.*?\)\s+THEN\s+(ALTER\s+TABLE\s+`?tenant_settings`?\s+ADD\s+COLUMN\b.*)$/is', $inner, $ddl)) {
                        $inner = $ddl[1];
                    }
                    if (preg_match('/^(ALTER\s+TABLE|CREATE\s+TABLE|RENAME\s+TABLE|CREATE\s+(UNIQUE\s+)?INDEX|DROP\s+TABLE)\b/i', $inner)) $out[] = $inner;
                    foreach (mpg_quoted_ddl($inner) as $q) $out[] = $q;
                }
            }
            continue;
        }
        if (preg_match('/^(SET|SELECT|PREPARE)\b/i', $trim)) {
            foreach (mpg_quoted_ddl($trim) as $q) $out[] = $q;
            continue;
        }
        $out[] = $trim;
    }
    return $out;
}

/** DDL text inside single-quoted strings of a dynamic-SQL statement. */
function mpg_quoted_ddl(string $s): array
{
    $out = [];
    if (!preg_match_all("/'((?:[^'\\\\]|\\\\.|'')*)'/s", $s, $m)) return $out;
    foreach ($m[1] as $raw) {
        $text = str_replace(["''", "\\'"], ["'", "'"], $raw);
        if (preg_match('/^\s*(ALTER\s+TABLE|CREATE\s+TABLE|RENAME\s+TABLE|CREATE\s+(UNIQUE\s+)?INDEX)\b/i', $text)) $out[] = trim($text);
    }
    return $out;
}

function mpg_build(string $portal, string $outDb, string $outInfo): array
{
    $files = glob($portal . '/db/migrations/*.sql') ?: [];
    sort($files, SORT_STRING);
    array_unshift($files, $portal . '/db/schema.sql');
    $schema = new MpgSchema();
    foreach ($files as $file) {
        foreach (mpg_ddl_statements($file) as $stmt) {
            try { $schema->apply($stmt); } catch (Throwable $e) { $schema->notes[] = basename($file) . ': ' . $e->getMessage(); }
        }
    }
    $late = $schema->deferred;
    $schema->deferred = [];
    foreach ($late as $stmt) $schema->apply($stmt);
    foreach ($schema->deferred as $stmt) $schema->notes[] = 'ALTER of a table no migration creates: ' . substr($stmt, 0, 80);
    @unlink($outDb); @unlink($outInfo);
    $pdo = new PDO('sqlite:' . $outDb, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $info = new PDO('sqlite:' . $outInfo, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $info->exec('CREATE TABLE TABLES (TABLE_CATALOG TEXT DEFAULT \'def\', TABLE_SCHEMA TEXT, TABLE_NAME TEXT, TABLE_TYPE TEXT, ENGINE TEXT, TABLE_ROWS INTEGER, TABLE_COLLATION TEXT, TABLE_COMMENT TEXT);
        CREATE TABLE COLUMNS (TABLE_CATALOG TEXT DEFAULT \'def\', TABLE_SCHEMA TEXT, TABLE_NAME TEXT, COLUMN_NAME TEXT, ORDINAL_POSITION INTEGER, COLUMN_DEFAULT TEXT, IS_NULLABLE TEXT, DATA_TYPE TEXT, CHARACTER_MAXIMUM_LENGTH INTEGER, NUMERIC_PRECISION INTEGER, COLUMN_TYPE TEXT, COLUMN_KEY TEXT, EXTRA TEXT, CHARACTER_SET_NAME TEXT, COLLATION_NAME TEXT, COLUMN_COMMENT TEXT, GENERATION_EXPRESSION TEXT);
        CREATE TABLE STATISTICS (TABLE_CATALOG TEXT DEFAULT \'def\', TABLE_SCHEMA TEXT, TABLE_NAME TEXT, NON_UNIQUE INTEGER, INDEX_SCHEMA TEXT, INDEX_NAME TEXT, SEQ_IN_INDEX INTEGER, COLUMN_NAME TEXT, INDEX_TYPE TEXT, SUB_PART INTEGER DEFAULT NULL, IS_VISIBLE TEXT DEFAULT \'YES\');
        CREATE TABLE TABLE_CONSTRAINTS (CONSTRAINT_CATALOG TEXT, CONSTRAINT_SCHEMA TEXT, CONSTRAINT_NAME TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, CONSTRAINT_TYPE TEXT);
        CREATE TABLE KEY_COLUMN_USAGE (CONSTRAINT_SCHEMA TEXT, CONSTRAINT_NAME TEXT, TABLE_SCHEMA TEXT, TABLE_NAME TEXT, COLUMN_NAME TEXT, ORDINAL_POSITION INTEGER, REFERENCED_TABLE_NAME TEXT, REFERENCED_COLUMN_NAME TEXT);
        CREATE TABLE REFERENTIAL_CONSTRAINTS (CONSTRAINT_SCHEMA TEXT, CONSTRAINT_NAME TEXT, TABLE_NAME TEXT, REFERENCED_TABLE_NAME TEXT);
        CREATE TABLE TRIGGERS (TRIGGER_SCHEMA TEXT, TRIGGER_NAME TEXT, EVENT_OBJECT_TABLE TEXT, ACTION_STATEMENT TEXT);
        CREATE TABLE ROUTINES (ROUTINE_SCHEMA TEXT, ROUTINE_NAME TEXT, ROUTINE_TYPE TEXT);
        CREATE TABLE CHECK_CONSTRAINTS (CONSTRAINT_SCHEMA TEXT, CONSTRAINT_NAME TEXT, CHECK_CLAUSE TEXT);
        CREATE TABLE SCHEMATA (SCHEMA_NAME TEXT, DEFAULT_CHARACTER_SET_NAME TEXT, DEFAULT_COLLATION_NAME TEXT);
        INSERT INTO SCHEMATA VALUES (\'main\', \'utf8mb4\', \'utf8mb4_0900_ai_ci\');');
    $errors = [];
    $insT = $info->prepare('INSERT INTO TABLES (TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE, ENGINE, TABLE_ROWS, TABLE_COLLATION, TABLE_COMMENT) VALUES (\'main\', ?, \'BASE TABLE\', \'InnoDB\', 0, \'utf8mb4_0900_ai_ci\', \'\')');
    $insC = $info->prepare('INSERT INTO COLUMNS (TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, ORDINAL_POSITION, COLUMN_DEFAULT, IS_NULLABLE, DATA_TYPE, CHARACTER_MAXIMUM_LENGTH, COLUMN_TYPE, COLUMN_KEY, EXTRA, CHARACTER_SET_NAME, COLLATION_NAME, COLUMN_COMMENT) VALUES (\'main\',?,?,?,?,?,?,?,?,?,?,\'utf8mb4\',\'utf8mb4_0900_ai_ci\',\'\')');
    $insS = $info->prepare('INSERT INTO STATISTICS (TABLE_SCHEMA, TABLE_NAME, NON_UNIQUE, INDEX_SCHEMA, INDEX_NAME, SEQ_IN_INDEX, COLUMN_NAME, INDEX_TYPE) VALUES (\'main\',?,?,\'main\',?,?,?,\'BTREE\')');
    foreach ($schema->tables as $name => $t) {
        $defs = [];
        $singleAutoPk = $t['auto'] !== null && $t['pk'] === [$t['auto']];
        $pos = 0;
        foreach ($t['cols'] as $col => $def) {
            [$aff, $default, $mysqlType, $nullable] = mpg_column_sqlite($def);
            if ($singleAutoPk && $col === $t['auto']) $defs[] = '"' . $col . '" INTEGER PRIMARY KEY AUTOINCREMENT';
            else $defs[] = '"' . $col . '" ' . $aff . ($default !== '' ? ' ' . $default : '');
            $pos++;
            $dataType = strtolower((string)preg_replace('/[^A-Za-z].*$/s', '', $mysqlType));
            $maxLen = preg_match('/^\w+\((\d+)\)/', $mysqlType, $lm) ? (int)$lm[1] : null;
            $defaultValue = null;
            if (preg_match('/\bDEFAULT\s+\'((?:[^\'\\\\]|\\\\.|\'\')*)\'/i', $def, $dm)) $defaultValue = str_replace("''", "'", $dm[1]);
            elseif (preg_match('/\bDEFAULT\s+(-?\d+(?:\.\d+)?|CURRENT_TIMESTAMP)/i', $def, $dm)) $defaultValue = $dm[1];
            $key = in_array($col, $t['pk'], true) ? 'PRI' : '';
            if ($key === '') foreach ($t['unique'] as $cols) if ($cols[0] === $col) $key = 'UNI';
            $insC->execute([$name, $col, $pos, $defaultValue, $nullable ? 'YES' : 'NO', $dataType, $maxLen, strtolower($mysqlType), $key, $t['auto'] === $col ? 'auto_increment' : '']);
        }
        if (!$singleAutoPk && $t['pk'] !== []) $defs[] = 'PRIMARY KEY (' . implode(', ', array_map(fn ($c) => '"' . $c . '"', $t['pk'])) . ')';
        try {
            $pdo->exec('CREATE TABLE "' . $name . '" (' . implode(', ', $defs) . ')');
        } catch (Throwable $e) {
            $errors[] = "$name: " . $e->getMessage();
            continue;
        }
        $insT->execute([$name]);
        foreach ($t['pk'] as $i => $c) $insS->execute([$name, 0, 'PRIMARY', $i + 1, $c]);
        foreach ($t['unique'] as $idx => $cols) {
            $cols = array_values(array_filter($cols, fn ($c) => isset($t['cols'][$c])));
            if ($cols === []) continue;
            try {
                $pdo->exec('CREATE UNIQUE INDEX "' . $name . '__' . $idx . '" ON "' . $name . '" (' . implode(', ', array_map(fn ($c) => '"' . $c . '"', $cols)) . ')');
                foreach ($cols as $i => $c) $insS->execute([$name, 0, $idx, $i + 1, $c]);
            } catch (Throwable $e) { $errors[] = "$name.$idx: " . $e->getMessage(); }
        }
        // Preserve the run ledger's named indexes for its real storage-readiness probes.
        // This is still a render fixture; SQLite does not qualify MySQL locks or constraints.
        foreach (in_array($name, ['jobs','script_runs','script_run_targets'], true) ? $t['indexes'] : [] as $idx => $cols) {
            if (!$cols || array_diff($cols, array_keys($t['cols']))) continue;
            try {
                $pdo->exec('CREATE INDEX "' . $name . '__' . $idx . '" ON "' . $name . '" (' . implode(', ', array_map(fn ($c) => '"' . $c . '"', $cols)) . ')');
                foreach ($cols as $i => $c) $insS->execute([$name, 1, $idx, $i + 1, $c]);
            } catch (Throwable $e) { $errors[] = "$name.$idx: " . $e->getMessage(); }
        }
    }
    return ['tables' => count($schema->tables), 'notes' => $schema->notes, 'errors' => $errors];
}

// ───────────────────────────── runtime dialect shim ─────────────────────────────

/** Replace string literals with placeholders; MySQL "double" strings become SQLite 'single' ones. */
function mpg_protect(string $sql, array &$lits): string
{
    $out = '';
    $n = strlen($sql);
    for ($i = 0; $i < $n; $i++) {
        $c = $sql[$i];
        if ($c === "'" || $c === '"') {
            $j = $i + 1; $val = '';
            while ($j < $n) {
                $d = $sql[$j];
                if ($d === '\\' && $j + 1 < $n) {
                    $e = $sql[$j + 1];
                    $val .= match ($e) { 'n' => "\n", 'r' => "\r", 't' => "\t", '0' => "\0", 'Z' => "\x1a", '\\' => '\\', "'" => "'", '"' => '"', default => '\\' . $e };
                    $j += 2; continue;
                }
                if ($d === $c) {
                    if ($j + 1 < $n && $sql[$j + 1] === $c) { $val .= $c; $j += 2; continue; }
                    break;
                }
                $val .= $d; $j++;
            }
            $lits[] = "'" . str_replace("'", "''", $val) . "'";
            $out .= "\x01" . (count($lits) - 1) . "\x01";
            $i = $j;
            continue;
        }
        if ($c === '`') {
            $j = strpos($sql, '`', $i + 1);
            if ($j === false) $j = $n - 1;
            $out .= '"' . substr($sql, $i + 1, $j - $i - 1) . '"';
            $i = $j;
            continue;
        }
        if ($c === '-' && ($sql[$i + 1] ?? '') === '-' && preg_match('/\s/', $sql[$i + 2] ?? ' ')) {
            while ($i < $n && $sql[$i] !== "\n") $i++;
            $out .= ' ';
            continue;
        }
        if ($c === '/' && ($sql[$i + 1] ?? '') === '*') {
            $end = strpos($sql, '*/', $i + 2);
            $i = $end === false ? $n : $end + 1;
            $out .= ' ';
            continue;
        }
        $out .= $c;
    }
    return $out;
}

/** Find the index of the parenthesis that closes the one at $open. */
function mpg_close_paren(string $s, int $open): int
{
    $depth = 0;
    $n = strlen($s);
    for ($i = $open; $i < $n; $i++) {
        if ($s[$i] === '(') $depth++;
        elseif ($s[$i] === ')') { $depth--; if ($depth === 0) return $i; }
    }
    return -1;
}

function mpg_unit_modifier(string $value, string $unit, string $sign): string
{
    $u = strtoupper($unit);
    $factor = 1;
    $name = match ($u) {
        'MICROSECOND' => 'seconds', 'SECOND' => 'seconds', 'MINUTE' => 'minutes', 'HOUR' => 'hours',
        'DAY' => 'days', 'WEEK' => 'days', 'MONTH' => 'months', 'QUARTER' => 'months', 'YEAR' => 'years', default => 'days',
    };
    if ($u === 'WEEK') $factor = 7;
    if ($u === 'QUARTER') $factor = 3;
    $v = $factor === 1 ? '(' . $value . ')' : '((' . $value . ')*' . $factor . ')';
    if ($u === 'MICROSECOND') $v = '((' . $value . ')/1000000.0)';
    return "('" . $sign . "' || " . $v . " || ' " . $name . "')";
}

const MPG_OPERAND = '(?:\w+\s*\(\s*\)|\?|:\w+|\x01\d+\x01|[\w."]+(?:\.[\w"]+)*)';
const MPG_IVALUE = '(\?|:\w+|-?\d+(?:\.\d+)?|\x01\d+\x01|[\w."]+|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))';
const MPG_UNITS = '(MICROSECOND|SECOND|MINUTE|HOUR|DAY|WEEK|MONTH|QUARTER|YEAR)S?';

function mpg_translate_code(string $s): string
{
    // Statement-level forms.
    if (preg_match('/^\s*SHOW\s+(?:FULL\s+)?TABLES(?:\s+(?:FROM|IN)\s+\S+)?(?:\s+LIKE\s+(\x01\d+\x01|\?))?\s*$/is', $s, $m)) {
        return "SELECT name AS Tables_in_main FROM sqlite_master WHERE type='table'" . (isset($m[1]) && $m[1] !== '' ? ' AND name LIKE ' . $m[1] : '');
    }
    if (preg_match('/^\s*SHOW\s+(?:FULL\s+)?(?:COLUMNS|FIELDS)\s+(?:FROM|IN)\s+("?[\w]+"?)(?:\s+(?:FROM|IN)\s+\S+)?(?:\s+LIKE\s+(\x01\d+\x01|\?))?\s*$/is', $s, $m)) {
        $t = trim($m[1], '"');
        return "SELECT name AS Field, type AS Type, CASE WHEN \"notnull\" THEN 'NO' ELSE 'YES' END AS \"Null\", CASE WHEN pk THEN 'PRI' ELSE '' END AS \"Key\", dflt_value AS \"Default\", '' AS Extra FROM pragma_table_info('" . $t . "')" . (isset($m[2]) && $m[2] !== '' ? ' WHERE name LIKE ' . $m[2] : '');
    }
    if (preg_match('/^\s*SHOW\s+(?:INDEX|INDEXES|KEYS)\s+(?:FROM|IN)\s+("?[\w]+"?)(?:\s+WHERE\s+(.*))?$/is', $s, $m)) {
        $t = trim($m[1], '"');
        $sql = "SELECT * FROM (SELECT '" . $t . "' AS \"Table\", CASE WHEN il.\"unique\" THEN 0 ELSE 1 END AS Non_unique, CASE WHEN il.origin='pk' THEN 'PRIMARY' ELSE il.name END AS Key_name, ii.seqno+1 AS Seq_in_index, ii.name AS Column_name FROM pragma_index_list('" . $t . "') il JOIN pragma_index_info(il.name) ii)";
        return $sql . (isset($m[2]) && $m[2] !== '' ? ' WHERE ' . $m[2] : '');
    }
    if (preg_match('/^\s*SHOW\s+/i', $s)) return 'SELECT 1 WHERE 0';
    if (preg_match('/^\s*(SET\s+(?:SESSION\s+|GLOBAL\s+|@@)?\w|SET\s+NAMES|LOCK\s+TABLES|UNLOCK\s+TABLES|DO\s+)/i', $s)) return 'SELECT 1 WHERE 0';
    if (preg_match('/^\s*TRUNCATE\s+(?:TABLE\s+)?(.*)$/is', $s, $m)) return 'DELETE FROM ' . $m[1];

    // Row locking and optimizer hints have no SQLite meaning (one writer, no lock reads).
    $s = preg_replace('/\bFOR\s+UPDATE(\s+(SKIP\s+LOCKED|NOWAIT))?\b|\bLOCK\s+IN\s+SHARE\s+MODE\b|\bFOR\s+SHARE\b/i', '', $s);
    $s = preg_replace('/\b(SQL_CALC_FOUND_ROWS|SQL_NO_CACHE|SQL_CACHE|HIGH_PRIORITY|LOW_PRIORITY|DELAYED)\b/i', '', $s);
    $s = preg_replace('/\bSTRAIGHT_JOIN\b/i', 'JOIN', $s);
    $s = preg_replace('/\b(USE|FORCE|IGNORE)\s+(INDEX|KEY)\s*(FOR\s+\w+(\s+BY)?\s*)?\([^)]*\)/i', '', $s);
    $s = preg_replace('/\bFROM\s+DUAL\b/i', '', $s);
    $s = preg_replace('/\bCOLLATE\s+"?\w+"?/i', '', $s);
    $s = preg_replace('/\bINSERT\s+IGNORE\b/i', 'INSERT OR IGNORE', $s);
    $s = preg_replace('/\bREPLACE\s+INTO\b/i', 'REPLACE INTO', $s);
    $s = preg_replace('/\bLAST_INSERT_ID\s*\(\s*\)/i', 'last_insert_rowid()', $s);
    $s = preg_replace('/\bROW_COUNT\s*\(\s*\)/i', 'changes()', $s);
    $s = preg_replace('/\bCURRENT_TIMESTAMP\s*\(\s*\d*\s*\)/i', 'CURRENT_TIMESTAMP', $s);
    $s = preg_replace('/\b(UTC_TIMESTAMP|UTC_DATE|CURDATE|CURTIME|UTC_TIME)\b(?!\s*\()/i', '$1()', $s);
    $s = preg_replace('/\bRAND\s*\(\s*\)/i', '(abs(random()) / 9223372036854775807.0)', $s);
    $s = preg_replace('/<=>/', ' IS ', $s);
    $s = preg_replace('/\bDIV\b/i', '/', $s);
    $s = preg_replace('/\bIF\s*\(/i', 'iif(', $s);
    $s = preg_replace('/\bLEFT\s*\(/i', 'mpg_left(', $s);
    $s = preg_replace('/\bRIGHT\s*\(/i', 'mpg_right(', $s);
    $s = preg_replace('/\bJSON_ARRAYAGG\s*\(/i', 'json_group_array(', $s);
    $s = preg_replace('/\bJSON_OBJECTAGG\s*\(/i', 'json_group_object(', $s);
    $s = preg_replace('/\bAS\s+(UNSIGNED|SIGNED)(\s+INTEGER|\s+INT)?\b/i', 'AS INTEGER', $s);
    $s = preg_replace('/\bAS\s+(CHAR|VARCHAR|NCHAR)\s*(\(\s*\d+\s*\))?(\s+CHARACTER\s+SET\s+\w+)?/i', 'AS TEXT', $s);
    $s = preg_replace('/\bAS\s+(DATETIME|DATE|TIME|JSON)\s*(\(\s*\d+\s*\))?(?=\s*\))/i', 'AS TEXT', $s);
    $s = preg_replace('/\bAS\s+(DECIMAL|DOUBLE|FLOAT)\s*(\([\d\s,]*\))?/i', 'AS REAL', $s);
    $s = preg_replace('/\bAS\s+BINARY\s*(\(\s*\d+\s*\))?/i', 'AS BLOB', $s);
    $s = preg_replace('/\bBINARY\s+(?=[\w"(\x01?])/i', '', $s);
    $s = preg_replace('/\b(TIMESTAMPDIFF|TIMESTAMPADD)\s*\(\s*' . MPG_UNITS . '\s*,/i', "\$1('\$2',", $s);
    $s = preg_replace('/\bEXTRACT\s*\(\s*' . MPG_UNITS . '\s+FROM\s+/i', "mpg_extract('\$1', ", $s);
    // MySQL's default LIKE escape character is the backslash; SQLite has none unless asked.
    $s = preg_replace('/\bLIKE\s+(\?|:\w+|\x01\d+\x01|CONCAT\s*\((?:[^()]|\([^()]*\))*\))(?!\s*ESCAPE)/i', "LIKE \$1 ESCAPE '\\'", $s);

    // DATE_SUB / DATE_ADD / ADDDATE / SUBDATE (x, INTERVAL v UNIT) → datetime(x, modifier).
    while (preg_match('/\b(DATE_SUB|DATE_ADD|SUBDATE|ADDDATE)\s*\(/i', $s, $m, PREG_OFFSET_CAPTURE)) {
        $start = $m[0][1];
        $open = $start + strlen($m[0][0]) - 1;
        $close = mpg_close_paren($s, $open);
        if ($close < 0) break;
        $inner = substr($s, $open + 1, $close - $open - 1);
        $args = mpg_split_commas($inner);
        $sign = in_array(strtoupper($m[1][0]), ['DATE_SUB', 'SUBDATE'], true) ? '-' : '+';
        $rep = 'datetime(' . ($args[0] ?? 'NULL') . ')';
        if (isset($args[1]) && preg_match('/^INTERVAL\s+' . MPG_IVALUE . '\s+' . MPG_UNITS . '$/is', trim($args[1]), $im)) {
            $rep = 'datetime(' . $args[0] . ', ' . mpg_unit_modifier($im[1], $im[2], $sign) . ')';
        } elseif (isset($args[1])) {
            $rep = 'datetime(' . $args[0] . ", '" . $sign . "' || (" . $args[1] . ") || ' days')";
        }
        $s = substr($s, 0, $start) . $rep . substr($s, $close + 1);
    }
    // x ± INTERVAL v UNIT
    $s = preg_replace_callback('/(' . MPG_OPERAND . ')\s*([-+])\s*INTERVAL\s+' . MPG_IVALUE . '\s+' . MPG_UNITS . '\b/i',
        fn ($m) => 'datetime(' . $m[1] . ', ' . mpg_unit_modifier($m[3], $m[4], $m[2]) . ')', $s);
    // INTERVAL v UNIT + x
    $s = preg_replace_callback('/INTERVAL\s+' . MPG_IVALUE . '\s+' . MPG_UNITS . '\s*\+\s*(' . MPG_OPERAND . ')/i',
        fn ($m) => 'datetime(' . $m[3] . ', ' . mpg_unit_modifier($m[1], $m[2], '+') . ')', $s);

    // GROUP_CONCAT([DISTINCT] x [ORDER BY …] [SEPARATOR 'y']) → group_concat(x, 'y' ORDER BY …)
    $offset = 0;
    while (preg_match('/\bGROUP_CONCAT\s*\(/i', $s, $m, PREG_OFFSET_CAPTURE, $offset)) {
        $start = $m[0][1];
        $open = $start + strlen($m[0][0]) - 1;
        $close = mpg_close_paren($s, $open);
        if ($close < 0) break;
        $inner = substr($s, $open + 1, $close - $open - 1);
        $sep = null;
        if (preg_match('/^(.*)\s+SEPARATOR\s+(\x01\d+\x01)\s*$/is', $inner, $sm)) { $inner = $sm[1]; $sep = $sm[2]; }
        $order = '';
        if (preg_match('/^(.*?)\s+(ORDER\s+BY\s+.*)$/is', $inner, $om)) { $inner = $om[1]; $order = ' ' . $om[2]; }
        $distinct = (bool)preg_match('/^\s*DISTINCT\s+/i', $inner);
        if ($distinct) { $inner = preg_replace('/^\s*DISTINCT\s+/i', '', $inner); $order = ''; }
        $rep = 'group_concat(' . ($distinct ? 'DISTINCT ' : '') . $inner . (!$distinct ? ', ' . ($sep ?? "','") : '') . $order . ')';
        $s = substr($s, 0, $start) . $rep . substr($s, $close + 1);
        $offset = $start + strlen($rep);
    }

    // ON DUPLICATE KEY UPDATE → upsert. MySQL 8 row aliases (VALUES (…) AS new) become excluded.
    if (preg_match('/\bON\s+DUPLICATE\s+KEY\s+UPDATE\b/i', $s)) {
        $alias = null;
        if (preg_match('/\)\s+AS\s+("?\w+"?)(\s*\([^)]*\))?\s+ON\s+DUPLICATE\s+KEY\s+UPDATE/i', $s, $am)) {
            $alias = trim($am[1], '"');
            $s = preg_replace('/\)\s+AS\s+"?' . preg_quote($alias, '/') . '"?(\s*\([^)]*\))?\s+(ON\s+DUPLICATE\s+KEY\s+UPDATE)/i', ') $2', $s);
        }
        [$head, $tail] = preg_split('/\bON\s+DUPLICATE\s+KEY\s+UPDATE\b/i', $s, 2);
        $tail = preg_replace('/\bVALUES\s*\(\s*"?(\w+)"?\s*\)/i', 'excluded."$1"', $tail);
        if ($alias !== null) $tail = preg_replace('/\b' . preg_quote($alias, '/') . '\.("?\w+"?)/', 'excluded.$1', $tail);
        if (preg_match('/\bSELECT\b/i', $head) && !preg_match('/\bWHERE\b/i', substr($head, (int)strripos($head, 'SELECT')))) $head .= ' WHERE 1';
        $s = $head . ' ON CONFLICT DO UPDATE SET ' . $tail;
    }

    // MySQL's / is real division; SQLite's is integer division on integers.
    $s = preg_replace('/(?<![\/*])\/(?![\/*])/', '* 1.0 /', $s);
    return $s;
}

function mp_gallery_sql(string $sql): string
{
    static $cache = [];
    if (isset($cache[$sql])) return $cache[$sql];
    $lits = [];
    $code = mpg_protect($sql, $lits);
    $code = mpg_translate_code($code);
    $out = preg_replace_callback('/\x01(\d+)\x01/', fn ($m) => $lits[(int)$m[1]], $code);
    if (count($cache) > 4000) $cache = [];
    return $cache[$sql] = $out;
}

/** Turn SQLite's "no such table/column" into the SQLSTATEs the portal's installed-checks expect. */
function mpg_rethrow(PDOException $e, string $sql): never
{
    $msg = $e->getMessage();
    $state = null; $code = 0;
    if (str_contains($msg, 'no such table')) { $state = '42S02'; $code = 1146; }
    elseif (str_contains($msg, 'no such column') || str_contains($msg, 'has no column named')) { $state = '42S22'; $code = 1054; }
    elseif (str_contains($msg, 'UNIQUE constraint failed')) { $state = '23000'; $code = 1062; }
    if ($state === null) throw $e;
    $new = new PDOException('SQLSTATE[' . $state . ']: ' . $msg . ' [gallery sqlite]', 0, $e);
    $ref = new ReflectionProperty(Exception::class, 'code');
    $ref->setValue($new, $state);
    $new->errorInfo = [$state, $code, $msg];
    throw $new;
}

final class MpGalleryStatement extends PDOStatement
{
    protected function __construct() {}

    public function execute(?array $params = null): bool
    {
        try {
            if ($params !== null) {
                // MySQL coerces false to 0; SQLite would store an empty string.
                foreach ($params as $k => $v) if (is_bool($v)) $params[$k] = $v ? 1 : 0;
            }
            return parent::execute($params);
        } catch (PDOException $e) {
            mpg_rethrow($e, $this->queryString);
        }
    }
}

final class MpGalleryPdo extends PDO
{
    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        $sql = mp_gallery_sql($query);
        mpg_log_sql($query, $sql);
        try { return parent::prepare($sql, $options); } catch (PDOException $e) { mpg_note_failure($query, $sql, $e); mpg_rethrow($e, $sql); }
    }

    public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false
    {
        $sql = mp_gallery_sql($query);
        mpg_log_sql($query, $sql);
        try {
            return $fetchMode === null ? parent::query($sql) : parent::query($sql, $fetchMode, ...$fetchModeArgs);
        } catch (PDOException $e) { mpg_note_failure($query, $sql, $e); mpg_rethrow($e, $sql); }
    }

    public function exec(string $statement): int|false
    {
        $parts = mpg_split_statements($statement);
        $total = 0;
        foreach ($parts as $part) {
            $sql = mp_gallery_sql($part);
            mpg_log_sql($part, $sql);
            try { $total += (int)parent::exec($sql); } catch (PDOException $e) { mpg_note_failure($part, $sql, $e); mpg_rethrow($e, $sql); }
        }
        return $total;
    }
    // ATTR_DRIVER_NAME honestly reports "sqlite": the portal already carries SQLite branches for its
    // hermetic tests (PRAGMA table_info instead of SHOW COLUMNS, and similar), and they apply here.
}

function mpg_log_sql(string $original, string $translated): void
{
    // Off by default; MP_GALLERY_SQL_LOG names a file inside the disposable copy.
    $log = getenv('MP_GALLERY_SQL_LOG');
    if ($log) @file_put_contents($log, $original . "\n=> " . $translated . "\n\n", FILE_APPEND);
}

/** Record statements SQLite refused, so the gallery can say why a screen did not render. */
function mpg_note_failure(string $original, string $translated, Throwable $e): void
{
    $dir = getenv('MP_GALLERY_FAILURES');
    if (!$dir) return;
    $line = json_encode([
        'uri' => $_SERVER['REQUEST_URI'] ?? '',
        'error' => $e->getMessage(),
        'sql' => mb_substr(preg_replace('/\s+/', ' ', $original) ?? '', 0, 600),
    ], JSON_UNESCAPED_SLASHES);
    @file_put_contents($dir, $line . "\n", FILE_APPEND);
}

function mpg_dt(mixed $v): ?int
{
    if ($v === null || $v === '') return null;
    if (is_int($v) || (is_string($v) && preg_match('/^\d{9,}$/', $v))) return (int)$v;
    $t = strtotime((string)$v . (preg_match('/[zZ]|[+-]\d\d:?\d\d$/', (string)$v) ? '' : ' UTC'));
    return $t === false ? null : $t;
}

function mpg_register(PDO $pdo): void
{
    $now = fn () => gmdate('Y-m-d H:i:s');
    foreach (['NOW', 'UTC_TIMESTAMP', 'SYSDATE', 'LOCALTIMESTAMP'] as $f) $pdo->sqliteCreateFunction($f, $now, -1);
    $pdo->sqliteCreateFunction('CURDATE', fn () => gmdate('Y-m-d'), 0);
    $pdo->sqliteCreateFunction('UTC_DATE', fn () => gmdate('Y-m-d'), 0);
    $pdo->sqliteCreateFunction('CURTIME', fn () => gmdate('H:i:s'), -1);
    $pdo->sqliteCreateFunction('UTC_TIME', fn () => gmdate('H:i:s'), -1);
    $pdo->sqliteCreateFunction('UNIX_TIMESTAMP', fn ($v = null) => func_num_args() === 0 ? time() : mpg_dt($v), -1);
    $pdo->sqliteCreateFunction('FROM_UNIXTIME', fn ($v, $fmt = null) => $v === null ? null : ($fmt === null ? gmdate('Y-m-d H:i:s', (int)$v) : mpg_date_format(gmdate('Y-m-d H:i:s', (int)$v), $fmt)), -1);
    $pdo->sqliteCreateFunction('DATE_FORMAT', 'mpg_date_format', 2);
    $pdo->sqliteCreateFunction('DATEDIFF', fn ($a, $b) => ($x = mpg_dt($a)) === null || ($y = mpg_dt($b)) === null ? null : (int)floor((strtotime(gmdate('Y-m-d', $x) . ' UTC') - strtotime(gmdate('Y-m-d', $y) . ' UTC')) / 86400), 2);
    $pdo->sqliteCreateFunction('TIMESTAMPDIFF', function ($unit, $a, $b) {
        $x = mpg_dt($a); $y = mpg_dt($b);
        if ($x === null || $y === null) return null;
        $d = $y - $x;
        return match (strtoupper((string)$unit)) {
            'SECOND' => $d, 'MINUTE' => intdiv($d, 60), 'HOUR' => intdiv($d, 3600), 'DAY' => intdiv($d, 86400),
            'WEEK' => intdiv($d, 604800), 'MONTH' => intdiv($d, 2592000), 'YEAR' => intdiv($d, 31536000), default => $d,
        };
    }, 3);
    $pdo->sqliteCreateFunction('TIMESTAMPADD', function ($unit, $n, $t) {
        $x = mpg_dt($t); if ($x === null) return null;
        $mul = ['SECOND' => 1, 'MINUTE' => 60, 'HOUR' => 3600, 'DAY' => 86400, 'WEEK' => 604800][strtoupper((string)$unit)] ?? 86400;
        return gmdate('Y-m-d H:i:s', $x + (int)$n * $mul);
    }, 3);
    $pdo->sqliteCreateFunction('mpg_extract', function ($unit, $v) {
        $x = mpg_dt($v); if ($x === null) return null;
        return (int)gmdate(['YEAR' => 'Y', 'MONTH' => 'n', 'DAY' => 'j', 'HOUR' => 'G', 'MINUTE' => 'i', 'SECOND' => 's'][strtoupper((string)$unit)] ?? 'j', $x);
    }, 2);
    foreach (['YEAR' => 'Y', 'MONTH' => 'n', 'DAY' => 'j', 'DAYOFMONTH' => 'j', 'HOUR' => 'G', 'MINUTE' => 'i', 'SECOND' => 's', 'WEEKDAY' => 'N', 'DAYOFWEEK' => 'w'] as $f => $fmt) {
        $pdo->sqliteCreateFunction($f, function ($v) use ($f, $fmt) {
            $x = mpg_dt($v); if ($x === null) return null;
            $r = (int)gmdate($fmt, $x);
            if ($f === 'WEEKDAY') return $r - 1;
            if ($f === 'DAYOFWEEK') return $r + 1;
            return $r;
        }, 1);
    }
    $pdo->sqliteCreateFunction('ADDTIME', fn ($v, $t) => ($x = mpg_dt($v)) === null || $t === null ? null : gmdate('Y-m-d H:i:s', $x + strtotime("1970-01-01 $t UTC")), 2);
    $pdo->sqliteCreateFunction('TO_DAYS', fn ($v) => ($x = mpg_dt($v)) === null ? null : intdiv($x, 86400) + 719528, 1);
    $pdo->sqliteCreateFunction('TIME_TO_SEC', fn ($v) => $v === null ? null : array_sum(array_map(fn ($p, $m) => (int)$p * $m, explode(':', (string)$v) + [0, 0, 0], [3600, 60, 1])), 1);
    $pdo->sqliteCreateFunction('SEC_TO_TIME', fn ($v) => $v === null ? null : sprintf('%02d:%02d:%02d', intdiv((int)$v, 3600), intdiv((int)$v % 3600, 60), (int)$v % 60), 1);
    $pdo->sqliteCreateFunction('GREATEST', fn (...$a) => in_array(null, $a, true) ? null : max($a), -1);
    $pdo->sqliteCreateFunction('LEAST', fn (...$a) => in_array(null, $a, true) ? null : min($a), -1);
    $pdo->sqliteCreateFunction('FIELD', function ($needle, ...$list) { foreach ($list as $i => $v) if ((string)$v === (string)$needle) return $i + 1; return 0; }, -1);
    $pdo->sqliteCreateFunction('FIND_IN_SET', fn ($n, $set) => $n === null || $set === null ? null : ((int)array_search((string)$n, explode(',', (string)$set), true) + (in_array((string)$n, explode(',', (string)$set), true) ? 1 : 0)), 2);
    $pdo->sqliteCreateFunction('SUBSTRING_INDEX', function ($s, $d, $c) {
        if ($s === null) return null;
        $parts = explode((string)$d, (string)$s); $c = (int)$c;
        return $c >= 0 ? implode((string)$d, array_slice($parts, 0, $c)) : implode((string)$d, array_slice($parts, $c));
    }, 3);
    $pdo->sqliteCreateFunction('LPAD', fn ($s, $n, $p = ' ') => $s === null ? null : mb_substr(str_pad((string)$s, (int)$n, (string)$p, STR_PAD_LEFT), -(int)$n), -1);
    $pdo->sqliteCreateFunction('RPAD', fn ($s, $n, $p = ' ') => $s === null ? null : mb_substr(str_pad((string)$s, (int)$n, (string)$p, STR_PAD_RIGHT), 0, (int)$n), -1);
    $pdo->sqliteCreateFunction('mpg_left', fn ($s, $n) => $s === null ? null : mb_substr((string)$s, 0, (int)$n), 2);
    $pdo->sqliteCreateFunction('mpg_right', fn ($s, $n) => $s === null ? null : ((int)$n === 0 ? '' : mb_substr((string)$s, -(int)$n)), 2);
    $pdo->sqliteCreateFunction('CHAR_LENGTH', fn ($s) => $s === null ? null : mb_strlen((string)$s), 1);
    $pdo->sqliteCreateFunction('CHARACTER_LENGTH', fn ($s) => $s === null ? null : mb_strlen((string)$s), 1);
    $pdo->sqliteCreateFunction('LOCATE', fn ($n, $h, $p = 1) => $h === null ? null : (($r = mb_strpos((string)$h, (string)$n, max(0, (int)$p - 1))) === false ? 0 : $r + 1), -1);
    $pdo->sqliteCreateFunction('MD5', fn ($s) => $s === null ? null : md5((string)$s), 1);
    $pdo->sqliteCreateFunction('SHA1', fn ($s) => $s === null ? null : sha1((string)$s), 1);
    $pdo->sqliteCreateFunction('SHA2', fn ($s, $b = 256) => $s === null ? null : hash('sha' . ((int)$b ?: 256), (string)$s), -1);
    $pdo->sqliteCreateFunction('UUID', fn () => sprintf('%04x%04x-%04x-4%03x-%04x-%04x%04x%04x', random_int(0, 0xffff), random_int(0, 0xffff), random_int(0, 0xffff), random_int(0, 0xfff), random_int(0x8000, 0xbfff), random_int(0, 0xffff), random_int(0, 0xffff), random_int(0, 0xffff)), 0);
    $pdo->sqliteCreateFunction('TO_BASE64', fn ($s) => $s === null ? null : base64_encode((string)$s), 1);
    $pdo->sqliteCreateFunction('FROM_BASE64', fn ($s) => $s === null ? null : base64_decode((string)$s), 1);
    $pdo->sqliteCreateFunction('ANY_VALUE', fn ($v) => $v, 1);
    $pdo->sqliteCreateFunction('DATABASE', fn () => 'main', 0);
    $pdo->sqliteCreateFunction('SCHEMA', fn () => 'main', 0);
    $pdo->sqliteCreateFunction('VERSION', fn () => '8.0.46-gallery-sqlite', 0);
    $pdo->sqliteCreateFunction('CONNECTION_ID', fn () => 1, 0);
    $pdo->sqliteCreateFunction('GET_LOCK', fn ($n, $t = 0) => 1, -1);
    $pdo->sqliteCreateFunction('RELEASE_LOCK', fn ($n) => 1, 1);
    $pdo->sqliteCreateFunction('RELEASE_ALL_LOCKS', fn () => 0, 0);
    $pdo->sqliteCreateFunction('IS_FREE_LOCK', fn ($n) => 1, 1);
    $pdo->sqliteCreateFunction('IS_USED_LOCK', fn ($n) => null, 1);
    $pdo->sqliteCreateFunction('SLEEP', fn ($n) => 0, 1);
    $pdo->sqliteCreateFunction('regexp', fn ($p, $s) => $s === null || $p === null ? null : (int)(@preg_match('~' . str_replace('~', '\~', (string)$p) . '~iu', (string)$s) === 1), 2);
    $pdo->sqliteCreateFunction('REGEXP_LIKE', fn ($s, $p, $m = 'i') => $s === null ? null : (int)(@preg_match('~' . str_replace('~', '\~', (string)$p) . '~u' . (str_contains((string)$m, 'c') ? '' : 'i'), (string)$s) === 1), -1);
    $pdo->sqliteCreateFunction('REGEXP_REPLACE', fn ($s, $p, $r) => $s === null ? null : preg_replace('~' . str_replace('~', '\~', (string)$p) . '~u', (string)$r, (string)$s), 3);
    $pdo->sqliteCreateFunction('JSON_UNQUOTE', function ($v) {
        if ($v === null) return null;
        $s = (string)$v;
        if (strlen($s) >= 2 && $s[0] === '"') { $d = json_decode($s); return is_string($d) ? $d : $s; }
        return $s;
    }, 1);
    $pdo->sqliteCreateFunction('JSON_CONTAINS', function ($doc, $cand, $path = null) {
        if ($doc === null || $cand === null) return null;
        $d = json_decode((string)$doc, true); $c = json_decode((string)$cand, true);
        if ($path !== null) foreach (array_slice(explode('.', ltrim((string)$path, '$')), 1) as $k) $d = is_array($d) ? ($d[$k] ?? null) : null;
        if (is_array($d) && array_is_list($d)) return (int)(is_array($c) ? !array_diff(array_map('json_encode', $c), array_map('json_encode', $d)) : in_array($c, $d, false));
        return (int)($d == $c);
    }, -1);
    $pdo->sqliteCreateFunction('JSON_LENGTH', function ($doc, $path = null) {
        if ($doc === null) return null;
        $d = json_decode((string)$doc, true);
        return is_array($d) ? count($d) : 1;
    }, -1);
    $pdo->sqliteCreateFunction('JSON_KEYS', fn ($doc) => $doc === null ? null : json_encode(array_keys((array)json_decode((string)$doc, true))), 1);
    $pdo->sqliteCreateFunction('JSON_OVERLAPS', fn ($a, $b) => (int)(bool)array_intersect((array)json_decode((string)$a, true), (array)json_decode((string)$b, true)), 2);
    $pdo->sqliteCreateFunction('INET_ATON', fn ($s) => $s === null ? null : ip2long((string)$s), 1);
    $pdo->sqliteCreateFunction('INET_NTOA', fn ($n) => $n === null ? null : long2ip((int)$n), 1);
    foreach (['FLOOR' => 'floor', 'CEIL' => 'ceil', 'CEILING' => 'ceil', 'SQRT' => 'sqrt', 'LN' => 'log', 'EXP' => 'exp'] as $f => $fn) {
        $pdo->sqliteCreateFunction($f, fn ($v) => $v === null ? null : (in_array($fn, ['floor', 'ceil'], true) ? (int)$fn((float)$v) : $fn((float)$v)), 1);
    }
    $pdo->sqliteCreateFunction('POW', fn ($a, $b) => $a === null || $b === null ? null : pow((float)$a, (float)$b), 2);
    $pdo->sqliteCreateFunction('POWER', fn ($a, $b) => $a === null || $b === null ? null : pow((float)$a, (float)$b), 2);
    $pdo->sqliteCreateFunction('LOG', fn (...$a) => count($a) === 2 ? log((float)$a[1], (float)$a[0]) : log((float)$a[0]), -1);
    $pdo->sqliteCreateFunction('LOG10', fn ($v) => $v === null ? null : log10((float)$v), 1);
    $pdo->sqliteCreateFunction('MOD', fn ($a, $b) => $a === null || $b === null || (float)$b == 0.0 ? null : fmod((float)$a, (float)$b), 2);
    $pdo->sqliteCreateFunction('TRUNCATE', fn ($v, $d) => $v === null ? null : floor((float)$v * 10 ** (int)$d) / 10 ** (int)$d, 2);
    $pdo->sqliteCreateFunction('SIGN', fn ($v) => $v === null ? null : ((float)$v <=> 0), 1);
    $pdo->sqliteCreateFunction('BIT_LENGTH', fn ($s) => $s === null ? null : strlen((string)$s) * 8, 1);
    $pdo->sqliteCreateFunction('OCTET_LENGTH', fn ($s) => $s === null ? null : strlen((string)$s), 1);
    $pdo->sqliteCreateFunction('SPACE', fn ($n) => str_repeat(' ', max(0, (int)$n)), 1);
    $pdo->sqliteCreateFunction('REVERSE', fn ($s) => $s === null ? null : strrev((string)$s), 1);
    $pdo->sqliteCreateFunction('UCASE', fn ($s) => $s === null ? null : mb_strtoupper((string)$s), 1);
    $pdo->sqliteCreateFunction('LCASE', fn ($s) => $s === null ? null : mb_strtolower((string)$s), 1);
    $pdo->sqliteCreateFunction('MID', fn ($s, $p, $l = null) => $s === null ? null : mb_substr((string)$s, (int)$p - 1, $l === null ? null : (int)$l), -1);
    $pdo->sqliteCreateFunction('STR_TO_DATE', fn ($s, $f) => $s === null ? null : (($t = strtotime((string)$s . ' UTC')) === false ? null : gmdate('Y-m-d H:i:s', $t)), 2);
    $pdo->sqliteCreateFunction('CONVERT_TZ', fn ($v, $a, $b) => $v, 3);
    $pdo->sqliteCreateFunction('LAST_DAY', fn ($v) => ($x = mpg_dt($v)) === null ? null : gmdate('Y-m-t', $x), 1);
    $pdo->sqliteCreateFunction('BIT_COUNT', fn ($v) => $v === null ? null : substr_count(decbin((int)$v), '1'), 1);
}

function mpg_date_format($v, $fmt): ?string
{
    $x = mpg_dt($v);
    if ($x === null || $fmt === null) return null;
    $map = ['%Y' => 'Y', '%y' => 'y', '%m' => 'm', '%c' => 'n', '%d' => 'd', '%e' => 'j', '%H' => 'H', '%k' => 'G', '%h' => 'h', '%I' => 'h', '%l' => 'g',
        '%i' => 'i', '%s' => 's', '%S' => 's', '%p' => 'A', '%M' => 'F', '%b' => 'M', '%W' => 'l', '%a' => 'D', '%j' => 'z', '%T' => 'H:i:s', '%u' => 'W', '%v' => 'W', '%x' => 'o', '%%' => '%'];
    $out = '';
    $f = (string)$fmt;
    for ($i = 0; $i < strlen($f); $i++) {
        if ($f[$i] === '%' && $i + 1 < strlen($f)) {
            $k = substr($f, $i, 2);
            $out .= isset($map[$k]) ? gmdate($map[$k], $x) : $f[$i + 1];
            $i++;
        } else $out .= $f[$i];
    }
    return $out;
}

/** The connection a gallery copy's db() returns. */
function mp_gallery_pdo(string $file, string $infoFile): PDO
{
    $pdo = new MpGalleryPdo('sqlite:' . $file, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_STATEMENT_CLASS => [MpGalleryStatement::class, []],
        PDO::ATTR_TIMEOUT => 10,
    ]);
    mpg_register($pdo);
    $pdo->exec("ATTACH DATABASE '" . str_replace("'", "''", $infoFile) . "' AS information_schema");
    $pdo->exec('PRAGMA busy_timeout = 10000');
    // Keep the seed's "online a minute ago" computers online however long the run takes.
    if ($pdo->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='gallery_fresh'")->fetchColumn()) {
        $pdo->exec("UPDATE agents SET last_seen_at = datetime('now', '-' || (SELECT seen_secs FROM gallery_fresh f WHERE f.agent_id = agents.id) || ' seconds'),
            rt_last_connect_at = datetime('now', '-' || (SELECT seen_secs FROM gallery_fresh f WHERE f.agent_id = agents.id) || ' seconds')
            WHERE id IN (SELECT agent_id FROM gallery_fresh)");
        $pdo->exec("UPDATE agent_metrics_latest SET sampled_at = datetime('now', '-45 seconds') WHERE agent_id IN (SELECT agent_id FROM gallery_fresh)");
        // A UniFi inventory counts as current for 15 minutes after its last refresh.
        if ($pdo->query("SELECT 1 FROM unifi_connections LIMIT 1")->fetchColumn()) {
            $pdo->exec("UPDATE unifi_connections SET last_attempt_at = datetime('now', '-2 minutes'), last_success_at = datetime('now', '-2 minutes') WHERE is_enabled = 1");
            $pdo->exec("UPDATE unifi_accounts SET last_attempt_at = datetime('now', '-2 minutes'), last_success_at = datetime('now', '-2 minutes')");
        }
        // Remote-access readiness is judged on the age of the last RustDesk status report.
        $pdo->exec("UPDATE agents SET rustdesk_status_json = json_set(rustdesk_status_json, '$.status_received_at', strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-40 seconds'))
            WHERE id IN (SELECT agent_id FROM gallery_fresh) AND json_valid(rustdesk_status_json) AND json_extract(rustdesk_status_json, '$.status_received_at') IS NOT NULL");
    }
    return $pdo;
}

if (PHP_SAPI === 'cli' && realpath($argv[0] ?? '') === __FILE__) {
    if (($argv[1] ?? '') === 'build' && isset($argv[2], $argv[3], $argv[4])) {
        $r = mpg_build(rtrim($argv[2], '/\\'), $argv[3], $argv[4]);
        echo json_encode($r, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
        exit($r['errors'] === [] ? 0 : 1);
    }
    if (($argv[1] ?? '') === 'translate') {
        echo mp_gallery_sql(stream_get_contents(STDIN)), "\n";
        exit(0);
    }
    fwrite(STDERR, "usage: php screens_gallery_db.php build <portal-dir> <out.sqlite> <out-info.sqlite>\n");
    exit(2);
}
