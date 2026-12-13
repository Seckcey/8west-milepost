<?php
/**
 * Milepost — Phase 6.3: Westy remote diagnostics — the read-only probe classifier (PURE).
 *
 * westy_probe_classify() is the policy chokepoint that decides whether a PowerShell probe Westy
 * wants to run on a managed device is READ-ONLY (may run immediately at every permission level)
 * or not (mutating/unknown — per-action approval, and only `yolo` runs it unprompted). It exists
 * because the diagnostics loop executes whatever the provider returns: the model is TOLD to emit
 * read-only probes, but this function is the enforcement, not the prompt. A misclassification in
 * the "read_only" direction auto-runs a mutation on a customer machine, so every doubt resolves
 * toward prompting:
 *
 *   - FAIL CLOSED. `read_only` requires BOTH zero mutating hits AND at least one recognized
 *     read-only construct. Anything else is `unknown`, and `unknown` is treated exactly like
 *     `mutating` by the permission layer (spec §2). Empty input, garbage, and prose are `unknown`.
 *   - PURE + CONSERVATIVE. No I/O, no DB, no network, no parsing-and-executing — string/token
 *     analysis only. Over-flagging costs a human an approval click; under-flagging runs a
 *     mutation. The pattern list therefore errs toward flagging.
 *   - Hits are AUDIT metadata (the probe row stores class + the full script body anyway). They
 *     name the matched CONSTRUCT (`verb:Set-Service`, `new-object-type:Net.WebClient`,
 *     `pattern:netsh`), never a secret: strings/comments are scrubbed before matching.
 *
 * The string scrubber (westy_probe_scrub) removes comments and string-literal contents BEFORE
 * analysis so that `Write-Output "pre-check"` does not trip the verb scan on the hyphenated word
 * inside the label, while `"$(Set-Service ...)"` still classifies mutating — PowerShell evaluates
 * `$()` subexpressions inside double quotes, so their contents are spliced back into the analysed
 * text. Single-quoted strings are verbatim in PowerShell and drop out whole.
 *
 * Relationship to script_audit.php: that module is a review AID over stored library scripts
 * (signals prompt a human glance). This one is an EXECUTION GATE on generated text; it shares the
 * same case-insensitive pattern conventions (the encoded-command trio is byte-identical to
 * script_audit.php:99, per spec §2), but it also enforces the spec's VERB ALLOWLIST, which the
 * audit catalogue does not.
 *
 * Deliberate, documented extensions beyond the spec's literal pattern list (all flag MORE, never
 * less — the fail-closed direction):
 *   - .NET instance/static mutators (.SetValue/.Kill/.Delete/.Create/.Write…/.Append… with `()`):
 *     `(Get-Process x).Kill()` contains no Verb-Noun token and would otherwise slip the verb scan.
 *   - cmd.exe-era mutator words and PowerShell aliases (rm/del/kill/mv/sc/taskkill/net stop...):
 *     aliases bypass the Verb-Noun scan by construction.
 * Known residual gaps (accepted, recorded honestly): `[Type]::new()` constructors, dot-sourcing
 * (`. .\x.ps1`), and provider-path writes via in-memory objects fetched through allowed cmdlets
 * are not separately detected; the permission layer's unknown==mutating rule plus the human
 * approval card remain the backstop, and `yolo` is an explicit, audited user choice.
 *
 * This module requires nothing and is required by the diagnostics loop; the hermetic suite
 * (portal/tests/westy_probe_policy_test.php) pins the contract, including the four probes from
 * the 2026-09-01 PTSERVER reference session.
 */
declare(strict_types=1);

/**
 * The spec §2 verb allowlist: a cmdlet-shaped `Verb-Noun` token is read-only only when its verb
 * is in this set. `New` and `Start` are deliberately ABSENT — they are special-cased in
 * westy_probe_classify() (New-* only for known-inert objects, Start-* only for Start-Sleep).
 */
function westy_probe_verb_allowlist(): array
{
    return [
        'get' => true, 'resolve' => true, 'test' => true, 'measure' => true,
        'select' => true, 'sort' => true, 'group' => true, 'compare' => true,
        'format' => true, 'out' => true, 'write' => true,
        'convertto' => true, 'convertfrom' => true,
        'where' => true, 'foreach' => true, 'read' => true, 'find' => true,
    ];
}

/**
 * The known-inert `New-Object` type names (spec §2: Object, Guid, Random, Diagnostics.Stopwatch),
 * lowercased and with any leading `System.` stripped so `New-Object System.Random` normalizes to
 * `random`. `psobject` is included because bare `New-Object` IS a PSObject — refusing the explicit
 * spelling while allowing the bare one would be theatre. `New-Guid` is handled by noun, not here.
 */
function westy_probe_inert_new_types(): array
{
    return [
        'object' => true, 'psobject' => true, 'guid' => true,
        'random' => true, 'diagnostics.stopwatch' => true,
    ];
}

/**
 * The explicit mutating-construct catalogue (spec §2), case-insensitive, applied to the SCRUBBED
 * script. Keyed like the script_audit catalogue so hits are stable audit tokens. Several entries
 * (Set-Content, Invoke-WebRequest, Stop-Service, ...) are ALSO caught by the verb allowlist — the
 * patterns exist so the hit names a fixed construct even when the verb scan fires first.
 */
function westy_probe_mutating_patterns(): array
{
    return [
        // Direct .NET mutation calls. Spec: [IO.File]::Create/Write/Delete/Append, registry SetValue.
        // Extended to the instance/static mutators that bypass the Verb-Noun scan entirely.
        'dotnet-mutation' => [
            '/(?:\.|::)\s*(?:SetValue|Kill|Delete|Create|CreateDirectory|CreateFile|Write|WriteLine|WriteAllText|WriteAllLines|Append|AppendLine|AppendAllText)\s*\(/i',
        ],
        // Dynamic execution. iex pattern is the script_audit.php convention (never mid-word).
        'invoke-expression' => ['/\bInvoke-Expression\b/i'],
        'iex-alias'         => ['/(?<![A-Za-z])iex(?![A-Za-z])/i'],
        // The call operator. In scrubbed code a bare `&` can ONLY be invocation/chain/background —
        // PowerShell bitwise-and is -band, and string/comment `&`s are already gone.
        'call-operator'     => ['/&/'],
        // Download cradles: a diagnostic probe has no legitimate remote-fetch need (spec §2).
        // Start-BitsTransfer needs no pattern — the Start-* special case catches it.
        'web-invoke'        => ['/\bInvoke-(?:WebRequest|RestMethod)\b/i'],
        'download-cradle'   => ['/(?<![A-Za-z])(?:DownloadString|DownloadFile|curl|wget)(?![A-Za-z])/i'],
        // Obfuscation — byte-identical to script_audit.php:99 per spec §2.
        'encoded-command'   => ['/-EncodedCommand\b/i', '/\s-enc\b/i', '/FromBase64String/i'],
        // Legacy shell mutators. Lookbehind keeps `$msg`/`.msg`/property shapes from tripping.
        'shutdown'          => ['/(?<![\w$.])shutdown\b/i'],
        'msg'               => ['/(?<![\w$.])msg\b/i'],
        'msiexec'           => ['/(?<![\w$.])msiexec\b/i'],
        'winget'            => ['/(?<![\w$.])winget\b/i'],
        'netsh'             => ['/(?<![\w$.])netsh\b/i'],
        'net-command'       => ['/\bnet\s+(?:user|localgroup|stop|start)\b/i'],
        'reg-add-delete'    => ['/\breg\s+(?:add|delete)\b/i'],
        'sc-exe'            => ['/(?<![\w$.])sc\.exe\b/i'],
        'schtasks'          => ['/(?<![\w$.])schtasks\b/i'],
        'taskkill'          => ['/(?<![\w$.])taskkill\b/i'],
        // Alias words that bypass the Verb-Noun scan (Remove-Item/Stop-Process/Copy-Item/...).
        'shell-alias'       => ['/(?<![\w$.])(?:rm|del|erase|rd|ri|rmdir|kill|mv|cp|copy|move|md|mkdir|sc)\b/i'],
        // Content writes that the verb allowlist would otherwise wave through (`Out` is a read
        // verb per spec, so Out-File needs this explicit line; the rest are belt-and-suspenders).
        'out-file'          => ['/\bOut-File\b/i'],
        'set-content'       => ['/\bSet-Content\b/i'],
        'add-content'       => ['/\bAdd-Content\b/i'],
        'set-execution-policy' => ['/\bSet-ExecutionPolicy\b/i'],
        'set-mppreference'  => ['/\bSet-MpPreference\b/i'],
    ];
}

/**
 * Scrub a script for analysis: strip block/line comments and string-literal CONTENTS, splicing
 * back only the inside of `$( )` subexpressions (the one part of a string that executes). A `#`
 * opens a line comment only at a token boundary (start, or after whitespace/;/{/(/|/& ) — inside
 * a token it is data, exactly PowerShell's rule, and misreading it would hide code from the scan.
 * Backtick escapes the next character. Conservative on malformed input: an unterminated string or
 * block comment consumes the rest (PowerShell does the same), and an unbalanced `$(` keeps its
 * remainder in play rather than dropping it.
 */
function westy_probe_scrub(string $script): string
{
    $out = '';
    $len = strlen($script);
    $i = 0;
    $state = 'code';   // code | squote | dquote
    while ($i < $len) {
        $c = $script[$i];
        if ($state === 'code') {
            if ($c === '`') { $out .= ' '; $i += 2; continue; }
            if ($c === '<' && $i + 1 < $len && $script[$i + 1] === '#') {
                $end = strpos($script, '#>', $i + 2);
                $i = ($end === false) ? $len : $end + 2;
                $out .= ' ';
                continue;
            }
            if ($c === '#'
                && ($i === 0 || strpos(" \t\r\n;{(|&", $script[$i - 1]) !== false)) {
                while ($i < $len && $script[$i] !== "\n") { $i++; }
                continue;
            }
            if ($c === "'") { $state = 'squote'; $out .= ' '; $i++; continue; }
            if ($c === '"') { $state = 'dquote'; $out .= ' '; $i++; continue; }
            $out .= $c;
            $i++;
            continue;
        }
        if ($state === 'squote') {
            if ($c === "'" && $i + 1 < $len && $script[$i + 1] === "'") { $i += 2; continue; }
            if ($c === "'") { $state = 'code'; $i++; continue; }
            $i++;
            continue;
        }
        // dquote
        if ($c === '`') { $i += 2; continue; }
        if ($c === '"') { $state = 'code'; $i++; continue; }
        if ($c === '$' && $i + 1 < $len && $script[$i + 1] === '(') {
            $depth = 1;
            $j = $i + 2;
            while ($j < $len && $depth > 0) {
                if ($script[$j] === '(') { $depth++; }
                elseif ($script[$j] === ')') { $depth--; }
                $j++;
            }
            $innerLen = $j - ($i + 2) - ($depth === 0 ? 1 : 0);
            $out .= ' ' . westy_probe_scrub(substr($script, $i + 2, max(0, $innerLen))) . ' ';
            $i = $j;
            continue;
        }
        $i++;
        continue;
    }
    return $out;
}

/**
 * Extra ceiling on free-form automatic work. Inspect copies only, since the original
 * bytes are also the approval identity. Return fixed reasons, never command contents.
 */
function westy_probe_power_risk(string $script): array
{
    try {
        // Bound both the scan and the recursive subexpression handling in the scrubber.
        if (strlen($script) > 8192 || str_contains($script, "\0") || preg_match('//u', $script) !== 1) {
            return ['unreadable'];
        }
        $match = static function (string $pattern, string $text): bool {
            $result = preg_match($pattern, $text);
            if ($result === false) throw new RuntimeException('Probe pattern failed');
            return $result === 1;
        };
        $text = preg_replace(
            ['/[`^]\h*+\R\h*+/u', '/[`^]/', '/[\p{Pd}\x{2212}]/u', '/\h++/u'],
            ['', '', '-', ' '], $script
        );
        if ($text === null || trim($text) === '' || substr_count($text, '$(') > 64) return ['unreadable'];
        // Keep literal boundaries for event-log searches, but join split command names.
        $joined = preg_replace('/(?<=\w)["\']++(?=\w)/', '', $text);
        if ($joined === null) return ['unreadable'];
        $code = westy_probe_scrub($joined);
        $raw = str_replace(['"', "'", '“', '”', '‘', '’'], '', $text);
        if (trim($raw) === '' || trim($code) === '') return ['unreadable'];

        // Reuse the classifier's patterns directly. Its ordinary hit list does not
        // distinguish a failed PCRE match from an absent hit.
        $patterns = westy_probe_mutating_patterns();
        foreach (['encoded-command','invoke-expression','iex-alias','web-invoke','download-cradle',
                  'schtasks','msiexec','winget','shutdown'] as $name) {
            foreach ($patterns[$name] as $pattern) {
                if ($match($pattern, $code) || ($name !== 'shutdown' && $match($pattern, $raw))) return [$name];
            }
        }
        if ($match('~\b(?:shutdown|reboot|at)\b~i', $code)
            || $match('~(?:[&/\\\\]|\.\s)\s*+(?:shutdown|reboot|at)\b|\bshutdown(?:\.exe)?\s*[-/]|\bshutdown\.exe\b|\.\s*(?:reboot|shutdown)\s*\(~i', $raw)
            || $match('~\b(?:psshutdown|logoff|tsdiscon|rwinsta|reset\s+session|rundll32|(?:restart|stop)\s*-\s*computer)\b~i', $raw)
            || $match('~\b(?:win32shutdown(?:tracker)?|setsuspendstate|exitwindowsex|initiatesystemshutdown(?:ex)?[aw]?|initiateshutdown[aw]?|ntshutdownsystem|powrprof)\b~i', $raw)
            || $match('~[-/]\s*(?:autoreboot|forcerestart|restart)\b~i', $raw)) {
            return ['power'];
        }
        if ($match('~\b(?:mdsched|systemreset|rstrui|changepk|slui|(?:restore|rename|add|remove)\s*-\s*computer)\b~i', $raw)
            || ($match('~\breagentc\b~i', $raw) && $match('~[-/]boottore\b~i', $raw))
            || ($match('~\bpowercfg\b~i', $raw)
                && !$match('~^\s*(?:&\s*)?(?:[^;&|\r\n]*[/\\\\])?powercfg(?:\.exe)?\s+[-/](?:a|availablesleepstates|q|query|list|l|getactivescheme|requests|lastwake|waketimers)\s*$~iD', $raw))) {
            return ['system-change'];
        }
        if ($match('~\b(?:csrss|wininit|winlogon|lsass|smss|services|rpcss|dcomlaunch)\b~i', $raw)
            && $match('~\b(?:stop\s*-\s*(?:process|service)|restart\s*-\s*service|taskkill|kill|spps|spsv|(?:sc|net1?)(?:\.exe)?\s+(?:\S+\s+)?stop)\b|\.kill\s*\(~i', $raw)) {
            return ['critical-stop'];
        }
        // A literal system path is common for DISM. A computed target, script or
        // interpolated path can conceal the entire command.
        $targets = preg_replace('~\$env:\w++(?=[/\\\\])~i', 'root', $raw);
        if ($targets === null) return ['unreadable'];
        if ($match('~(?:&|\.\s)\s*+(?:[$({\[]|<#)~', $targets)
            || $match('~(?:&|\.\s)[^\r\n;&|$]*+\$~', $targets)
            || $match('~\.(?:ps1|bat|cmd|vbs|js)\b|(?:^|[;&|\r\n])\h*start\b(?!-)~i', $raw)
            || $match('~\b(?:start\s*-\s*(?:process|job|threadjob|bitstransfer)|invoke\s*-\s*(?:item|command|cimmethod|wmimethod|expression|webrequest|restmethod))\b~i', $raw)
            || $match('~\b(?:wmic|add\s*-\s*type|dllimport|(?:set|new)\s*-\s*alias|(?:import|install)\s*-\s*module|iwr|irm|icm|ii|saps|sajb|sal|nal|ipmo)\b~i', $raw)
            || $match('~\.\s*(?:invokemethod|invoke)\s*\(|\[\s*(?:system\.)?diagnostics\.process\s*\]\s*::\s*start\b|\bscriptblock\s*\]\s*::\s*create\b|-\s*comobject\b~i', $raw)
            || $match('~\b(?:wscript|cscript|mshta)\b|(?:^|[;&|({\r\n/\\\\])\h*(?:cmd|powershell|pwsh)\b~i', $raw)
            || $match('~(?<![\w-])(?:cmd|powershell|pwsh)(?:\.exe)?\s*[-/]~i', $raw)) {
            return ['indirect-execution'];
        }
        if ($match('~-\s*scheduledtask\w*|\bnew\s*-\s*service\b|\bsc(?:\.exe)?\s+(?:\S+\s+)?(?:create|config)\b~i', $raw)
            || $match('~\b(?:register\s*-\s*(?:wmievent|cimindicationevent|objectevent)|managementeventwatcher|root[/\\\\]subscription|__eventfilter|__filtertoconsumerbinding|\w*eventconsumer)\b~i', $raw)) {
            return ['deferred-execution'];
        }
        $write = $match('~\b(?:(?:set|add|new|copy|move|rename|remove|clear)\s*-\s*(?:item(?:property)?|content)|out\s*-\s*file|reg(?:\.exe)?\s+(?:add|copy|import|restore|delete))\b~i', $raw)
            || $match('~\b(?:copy|move|cp|mv|ni|sp|sc|ac|xcopy|robocopy)\b|(?:\.|::)(?:setvalue|createsubkey|write\w*|append\w*|create|copy|move|save)\s*\(|>~i', $raw);
        if ($write && $match('~[/\\\\](?:runonce(?:ex)?|run|services)\b|\b(?:commonstartup|startup)\b~i', $raw)) {
            return ['startup-write'];
        }
        // A later command may resolve a newly written file even without its extension.
        if (($write || str_contains($text, '@"') || str_contains($text, "@'"))
            && $match('~[;\r\n|&]\h*+\S~', $raw)) {
            return ['written-command'];
        }
        if ($match('~\b(?:install\s*-\s*windowsfeature|add\s*-\s*windows(?:capability|package)|(?:enable|disable)\s*-\s*windowsoptionalfeature)\b~i', $raw)
            || $match('~\b(?:wusa|\w+\s*-\s*(?:wu\w*|windowsupdate\w*)|usoclient|wuauclt|microsoft\.update|pswindowsupdate)\b~i', $raw)
            || ($match('~\bdism\b~i', $raw) && $match('~[-/]\s*\w+\s*-\s*\w*(?:feature|package|capabilit|edition)~i', $raw))) {
            return ['installer'];
        }
        return [];
    } catch (Throwable) {
        return ['unreadable'];
    }
}

/**
 * The type argument of a `New-Object` token, given the text immediately AFTER the token. Returns
 * '' for bare `New-Object` (an inert PSObject) and for `-Property` without a type (also PSObject);
 * returns the normalized (lowercased, `System.` stripped) type name otherwise — including a
 * `-SomethingElse` parameter token (e.g. `-ComObject`), which is NOT a type and therefore fails
 * closed as an unrecognized hit upstream.
 */
function westy_probe_new_object_type(string $after): string
{
    if (!preg_match('/^\s+(\S+)/', $after, $m)) { return ''; }
    $t = $m[1];
    if (strtolower($t) === '-typename') {
        if (preg_match('/^\s+\S+\s+([A-Za-z_][A-Za-z0-9_.]*)/', $after, $m2)) {
            $t = $m2[1];
        } else {
            return '-typename';   // -TypeName with no readable value: unrecognized => fail closed
        }
    } elseif (strtolower($t) === '-property') {
        return '';
    } elseif ($t[0] === '-') {
        return strtolower($t);
    } elseif (!preg_match('/^[A-Za-z_][A-Za-z0-9_.]*/', $t, $m3)) {
        return '';   // |, ;, ), newline, ... — no type argument at all
    } else {
        $t = $m3[0];
    }
    $t = strtolower($t);
    if (strpos($t, 'system.') === 0) { $t = substr($t, 7); }
    return $t;
}

/**
 * PURE: classify a PowerShell probe body for the Phase 6.3 diagnostics permission model.
 *
 * @return array{class:string,hits:array} exactly:
 *   ['class' => 'read_only'|'mutating'|'unknown', 'hits' => [...matched constructs...]]
 * `hits` is empty for read_only; for unknown it names WHY ('empty-input' /
 * 'no-recognized-readonly-construct'). Callers MUST treat unknown exactly like mutating.
 */
function westy_probe_classify(string $script): array
{
    $clean = westy_probe_scrub($script);
    if (trim($clean) === '') {
        return ['class' => 'unknown', 'hits' => ['empty-input']];
    }

    $hits = [];
    foreach (westy_probe_mutating_patterns() as $key => $patterns) {
        foreach ($patterns as $re) {
            if (preg_match($re, $clean) === 1) { $hits[] = 'pattern:' . $key; break; }
        }
    }

    $allowed = westy_probe_verb_allowlist();
    $inertNew = westy_probe_inert_new_types();
    $recognized = 0;
    if (preg_match_all('/\b([A-Za-z][A-Za-z]*)-([A-Za-z][A-Za-z0-9]*)\b/', $clean, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $tok) {
            $verb  = strtolower($tok[1][0]);
            $noun  = strtolower($tok[2][0]);
            $token = $tok[0][0];
            if (isset($allowed[$verb])) { $recognized++; continue; }
            if ($verb === 'new') {
                if ($noun === 'guid') { $recognized++; continue; }
                if ($noun === 'object') {
                    $type = westy_probe_new_object_type(substr($clean, $tok[0][1] + strlen($token)));
                    if ($type === '' || isset($inertNew[$type])) { $recognized++; continue; }
                    $hits[] = 'new-object-type:' . $type;
                    continue;
                }
                $hits[] = 'verb:' . $token;
                continue;
            }
            if ($verb === 'start' && $noun === 'sleep') { $recognized++; continue; }
            $hits[] = 'verb:' . $token;
        }
    }

    if ($hits !== []) {
        return ['class' => 'mutating', 'hits' => array_values(array_unique($hits))];
    }
    if ($recognized > 0) {
        return ['class' => 'read_only', 'hits' => []];
    }
    // Fail closed: nothing mutating matched, but nothing recognizably read-only did either —
    // prose, garbage, alias-only, or pure assignment scripts all land here, and the permission
    // layer treats this exactly like mutating.
    return ['class' => 'unknown', 'hits' => ['no-recognized-readonly-construct']];
}
