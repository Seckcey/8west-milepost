<?php
/**
 * Milepost — Phase 6.3: Westy Remote Diagnostics, SESSION + PROBE seam (spec
 * docs/PHASE_6_3_WESTY_DIAGNOSTICS.md §4/§5). This is the loop's state layer; the loop DRIVER
 * (gates, provider turns, dispatch) is portal/public/api/assistant_diag.php.
 *
 * WHY THIS FILE IS SHAPED THIS WAY
 *
 * - ONE PROMPT CONSTANT. WESTY_DIAG_SYSTEM_PROMPT is the diagnostics persona + probe contract,
 *   the only place that text lives (spec §6: prompt text perturbs the assistant approval
 *   fingerprint — the intended fail-closed staleness on the Approvals page — so the text must
 *   have exactly one home and never be edited casually). Device context is deliberately NOT in
 *   the constant: it is per-session data and rides the user turn.
 * - PURE POLICY, INJECTED PDO. The permission matrix, schema, turn normalization, excerpt cap and
 *   transcript folding are pure functions (hermetically testable). Every DB function takes its
 *   PDO; nothing here calls db()/cfg().
 * - TENANCY. westy_diag_sessions carries tenant_id and IS registered in tenant_scoped_tables():
 *   every read/write goes through tenant_prepare() with the EXPLICIT tenant the endpoint resolved
 *   (no ambient session fallback inside a lib). westy_diag_probes has NO tenant_id column
 *   (spec §5) — it inherits tenancy through its session row, exactly the T-0 §3.1 doctrine that
 *   keeps jobs/alerts out of the seam registry, so probe SQL uses the raw handle and is only ever
 *   reached after a tenant-scoped session fetch. The endpoint is the only caller and always
 *   fetches the session first.
 * - PARALLEL-SLICE SEAMS. The probe classifier (spec §2, lib/westy_probe_policy.php) and the
 *   permission store (spec §3, lib/westy_perm.php) are built in parallel. They load defensively
 *   below; the endpoint refuses closed via westy_diag_dependencies_ready() when either is absent.
 *   The permission getter is westy_permission_level(PDO, int): a FRESH read every call, 'ask' on
 *   anything unrecognized, and — deliberately — a LOUD failure while the §5 migration is unapplied
 *   (westy_perm.php header); this wrapper never swallows that into a guessed level.
 * - FRESH LEVEL, NEVER THE SNAPSHOT. sessions.permission_snapshot records the level at start for
 *   display/audit only. The gate input is ALWAYS westy_diag_fresh_level() — a user flipping
 *   yolo→ask mid-session gets ask semantics on the very next probe (spec §3).
 * - AUDIT VOCABULARY. 'assistant_diag' rows mark PROVIDER TURNS only and are the rate-budget
 *   evidence (counted like chat turns, spec §7). 'assistant_diag_start' (level recorded — every
 *   level, yolo required by §3), 'assistant_diag_exec' (level+class+job+hash) and
 *   'assistant_diag_abort' are NOT rate-counted: an approval, an execution, or the kill switch
 *   must never be blocked by budget. Details are bounded metadata — never message bodies.
 * - CAP COUNTS PROPOSALS. westy_diag_probe_count() counts every probe row, denied and pending
 *   included. The attempt budget excludes only native deliveries proved never to have started.
 *
 * MIGRATION NOTES (portal/db/migrations/2026-09-02_westy_diagnostics.sql, a parallel slice):
 * the §5 column list had no home for two things this driver must persist, so the migration
 * carries them beyond the verbatim list — westy_diag_sessions.report MEDIUMTEXT NULL (§4 step 3
 * "store report") and westy_diag_probes.explanation VARCHAR(2000) (the §4 step-2 schema field the
 * session-UI contract renders per probe and on the approval card). The migration's
 * UNIQUE(session_id, seq) key is load-bearing for the resume path: seq is re-derived as
 * count+1, and the key turns a poll/advance race into a loud refusal instead of a doubled probe.
 */
declare(strict_types=1);
require_once __DIR__ . '/computer_clock.php';
require_once __DIR__ . '/capabilities.php';   // mp_agent_job_decision — pure registry, zero deps

// Parallel-slice seams (spec §2/§3). function_exists-first keeps this lib loadable while those
// slices land, and lets the hermetic test pin the contract with stubs; the endpoint hard-refuses
// when they are absent at runtime.
if (!function_exists('westy_probe_classify') && is_file(__DIR__ . '/westy_probe_policy.php')) {
    require_once __DIR__ . '/westy_probe_policy.php';
}
if (!function_exists('westy_permission_level') && is_file(__DIR__ . '/westy_perm.php')) {
    require_once __DIR__ . '/westy_perm.php';
}

/** Spec §4: the loop's hard probe cap per session. */
const WESTY_DIAG_MAX_PROBES = 8;

/** Spec §7: the portal-enforced transcript excerpt budget per probe result (8 KB; the 1 MB job output cap stays the outer bound). */
const WESTY_DIAG_EXCERPT_BYTES = 8192;

/** Follow-up Q&A cap per closed session — bounded provider spend per session, the same discipline as the 8-probe cap. */
const WESTY_DIAG_MAX_FOLLOWUPS = 20;

/** The saved result of a command that never began on the computer. */
const WESTY_DIAG_NOT_STARTED = 'Not started. The computer never acknowledged this command.';

/** The technician's follow-up question bound — the same 2000 characters as the problem statement. */
const WESTY_DIAG_FOLLOWUP_QUESTION_CHARS = 2000;

/** Westy's follow-up answer bound — the same 8192 characters as the final report. */
const WESTY_DIAG_FOLLOWUP_ANSWER_CHARS = 8192;

/**
 * THE diagnostics system prompt — one constant, edited never-casually (spec §6 fingerprint
 * consequence; see the file header). Probe contract: one probe per turn, PowerShell 5.1, under
 * 60 seconds, compact self-capped output, read-only by default, evidence-bound hypotheses, a
 * plain-English final report, and JSON-only responses.
 */
const WESTY_DIAG_SYSTEM_PROMPT =
    'You are Westy, the diagnostics engine of Milepost (an RMM for Windows fleets), investigating '
  . 'ONE managed Windows device through its agent job channel. A technician described the problem. '
  . 'You run the loop: form a hypothesis, run ONE PowerShell probe, read its result, repeat — at '
  . 'most 8 probes — then finish with a plain-English report. Rules: (1) probe_script is ONE '
  . 'self-contained Windows PowerShell 5.1 script that finishes in under 60 seconds and prints '
  . 'only compact evidence (a few KB at most). Strongly prefer read-only cmdlets (Get-*, Test-*, '
  . 'Measure-*). Never download anything, never use encoded or obfuscated payloads, and never '
  . 'change device state unless the change is essential to the diagnosis — a mutating script is '
  . 'shown to the technician for explicit approval first, and a denied script must never be '
  . 'proposed again. (2) hypothesis says what you expect the probe to show and why, based ONLY on '
  . 'the problem statement and the evidence gathered so far — never invent command output, device '
  . 'facts, or results. explanation is one plain sentence for the technician. (3) When the evidence '
  . 'identifies the root cause, or the probe budget is nearly spent, set done=true, leave '
  . 'probe_script null, and write report: what you found, the most likely root cause, and the '
  . 'recommended fix in plain English a junior technician can act on. You DIAGNOSE and RECOMMEND '
  . 'only — the human performs any fix through the portal\'s normal gated flows. (4) Respond ONLY '
  . 'with the requested structured JSON.';

/** The prompt, wrapped to match the ai_system_prompt() idiom; the constant above is the single source. */
function westy_diag_system_prompt(): string
{
    return WESTY_DIAG_SYSTEM_PROMPT;
}

/**
 * THE follow-up system prompt — one constant, edited never-casually. A follow-up turn happens only
 * AFTER a session closed 'done': the provider gets the problem, the device grounding, the full
 * probe transcript, the delivered report, and the prior Q&A, and must answer from that evidence
 * alone. The schema (westy_diag_followup_schema()) has NO probe_script field — a closed session
 * never re-opens the probe budget or the permission matrix; more checks mean a new session.
 */
const WESTY_DIAG_FOLLOWUP_SYSTEM_PROMPT =
    'You are Westy, the diagnostics engine of Milepost (an RMM for Windows fleets). A diagnostic '
  . 'session on ONE managed Windows device is COMPLETE: the technician\'s problem statement, the '
  . 'device grounding, the full probe transcript (hypotheses and result excerpts, including probes '
  . 'that were denied or never ran), and your final report are below. The technician now asks a '
  . 'follow-up question. Rules: (1) Answer from the evidence in this transcript and the report — '
  . 'never invent command output, device facts, or results. If the evidence cannot answer the '
  . 'question, say so plainly and suggest what a NEW diagnostic session could check. (2) You cannot '
  . 'run new probes here — never claim you checked anything beyond the transcript. (3) Plain '
  . 'English a junior technician can act on. Concrete commands are fine as recommendations, but any '
  . 'fix is performed by the human through the portal\'s normal gated flows — you DIAGNOSE and '
  . 'RECOMMEND only. (4) Respond ONLY with the requested structured JSON.';

/** The follow-up prompt, wrapped to match the ai_system_prompt() idiom; the constant above is the single source. */
function westy_diag_followup_system_prompt(): string
{
    return WESTY_DIAG_FOLLOWUP_SYSTEM_PROMPT;
}

/**
 * The provider response schema (spec §4 step 2). Kept TINY on purpose: the provider compiles
 * schemas into decoding grammars and refuses oversized ones outright (the 2026-08-07 production
 * lesson documented at westy_chat_schema()). Union-nullable fields carry NO enum (provider-compat,
 * field-found 2026-07-31); the vocabulary is enforced server-side by westy_diag_turn_normalize().
 */
function westy_diag_schema(): array
{
    return [
        'type' => 'object', 'additionalProperties' => false,
        'properties' => [
            'hypothesis'   => ['type' => 'string'],
            'probe_script' => ['type' => ['string', 'null'],'description'=>'For automatic general diagnostics, a JSON-encoded array of command/parameters stages from the provided endpoint command catalog. Otherwise exact PowerShell requiring the current approval policy.'],
            'explanation'  => ['type' => 'string'],
            'done'         => ['type' => 'boolean'],
            'report'       => ['type' => ['string', 'null']],
        ],
        'required' => ['hypothesis', 'probe_script', 'explanation', 'done', 'report'],
    ];
}

/**
 * Normalize + validate one provider turn. Fail-closed: anything malformed is a refusal, never a
 * guess. Column bounds are enforced here so the DB layer never truncates silently. PROSE
 * (hypothesis/explanation/report) truncates at its bound; CODE refuses instead — a truncated
 * script is a DIFFERENT script than the one its sha256 binds, and approving a hash whose body was
 * rewritten by truncation is exactly the mutation spec §4 step 4 exists to prevent.
 *
 * @param mixed $data decoded provider payload
 * @return array{ok:bool, error:?string, turn:?array{hypothesis:string, probe_script:?string,
 *         explanation:string, done:bool, report:?string}}
 */
function westy_diag_turn_normalize($data): array
{
    if (!is_array($data)) return ['ok' => false, 'error' => 'the response was not an object', 'turn' => null];

    $hyp  = mb_substr(trim((string)($data['hypothesis'] ?? '')), 0, 500);
    $expl = mb_substr(trim((string)($data['explanation'] ?? '')), 0, 2000);
    $done = $data['done'] ?? null;
    if (!is_bool($done)) return ['ok' => false, 'error' => 'done was missing or not a boolean', 'turn' => null];

    $script = $data['probe_script'] ?? null;
    if ($script !== null && !is_string($script)) return ['ok' => false, 'error' => 'probe_script was not a string or null', 'turn' => null];
    $report = $data['report'] ?? null;
    if ($report !== null && !is_string($report)) return ['ok' => false, 'error' => 'report was not a string or null', 'turn' => null];

    if ($done) {
        $report = mb_substr(trim((string)$report), 0, 8192);
        if ($report === '') return ['ok' => false, 'error' => 'done=true without a report', 'turn' => null];
        return ['ok' => true, 'error' => null, 'turn' => [
            'hypothesis' => $hyp, 'probe_script' => null, 'explanation' => $expl, 'done' => true, 'report' => $report,
        ]];
    }

    // Outer whitespace is dropped once, here. Everything after this point (the identity match, the
    // stored hash, the approval and the bytes sent to the device) sees the same trimmed script.
    $script = $script === null ? '' : trim($script);
    if ($script === '') return ['ok' => false, 'error' => 'done=false without a probe_script', 'turn' => null];
    if (mb_strlen($script) > 8192) return ['ok' => false, 'error' => 'probe_script exceeded 8192 characters', 'turn' => null];
    if(str_starts_with($script,'[')){
        require_once __DIR__.'/endpoint_shell_policy.php';
        require_once __DIR__.'/westy_crash_checks.php';
        try{$named=westy_crash_check_compile($script);}
        catch(InvalidArgumentException $e){return ['ok'=>false,'error'=>'invalid named check: '.$e->getMessage(),'turn'=>null];}
        try{$script=$named??endpoint_shell_compile(json_decode($script,true,16,JSON_THROW_ON_ERROR));}
        catch(Throwable $e){return ['ok'=>false,'error'=>'invalid diagnostic command pipeline: '.endpoint_shell_rule($e),'turn'=>null];}
        // The length of a script Milepost wrote itself is not one of the model.
        if($named===null&&strlen($script)>8192)return ['ok'=>false,'error'=>'compiled diagnostic pipeline exceeded the limit','turn'=>null];
    }
    if ($hyp === '') return ['ok' => false, 'error' => 'a probe without a stated hypothesis is never run (spec §1 audit trail)', 'turn' => null];
    return ['ok' => true, 'error' => null, 'turn' => [
        'hypothesis' => $hyp, 'probe_script' => $script, 'explanation' => $expl, 'done' => false, 'report' => null,
    ]];
}

/**
 * The follow-up provider response schema. Deliberately TINY (westy_diag_schema() documents why
 * size matters) and probe-free BY CONSTRUCTION: there is no probe_script field to smuggle work
 * through — a follow-up is an answer, never a disguised job.
 */
function westy_diag_followup_schema(): array
{
    return [
        'type' => 'object', 'additionalProperties' => false,
        'properties' => [
            'answer' => ['type' => 'string'],
        ],
        'required' => ['answer'],
    ];
}

/**
 * Normalize + validate one follow-up answer. Fail-closed like westy_diag_turn_normalize(); the
 * answer truncates at the 8192-char report bound (prose, same rule as the report).
 *
 * @param mixed $data decoded provider payload
 * @return array{ok:bool, error:?string, answer:?string}
 */
function westy_diag_followup_normalize($data): array
{
    if (!is_array($data)) return ['ok' => false, 'error' => 'the response was not an object', 'answer' => null];
    $answer = $data['answer'] ?? null;
    if (!is_string($answer)) return ['ok' => false, 'error' => 'answer was missing or not a string', 'answer' => null];
    $answer = mb_substr(trim($answer), 0, WESTY_DIAG_FOLLOWUP_ANSWER_CHARS);
    if ($answer === '') return ['ok' => false, 'error' => 'the answer was empty', 'answer' => null];
    return ['ok' => true, 'error' => null, 'answer' => $answer];
}

/**
 * THE §3 permission matrix, PURE and fail-closed: ask prompts for EVERY probe (read-only
 * included); auto and legacy yolo run read-only and prompt for the rest. `unknown`
 * classifies exactly like `mutating` (spec §2), and any level/class outside the closed vocabulary
 * PROMPTS — absence of a rule is never permission to run. The $level argument is always the FRESH
 * DB read (westy_diag_fresh_level), never the session's snapshot.
 *
 * @return 'run'|'prompt'
 */
function westy_diag_probe_gate(string $level, string $class): string
{
    if ($class === 'read_only' && in_array($level, ['auto', 'yolo'], true)) return 'run';
    // Legacy YOLO never bypasses the exact approval boundary for a changing or unknown action.
    return 'prompt';
}

/** The §4 hard cap, phrased as a predicate so the driver reads like the spec. */
function westy_diag_cap_reached(int $probeCount): bool
{
    return $probeCount >= WESTY_DIAG_MAX_PROBES;
}

/** jobs.status vocabulary (portal/db/schema.sql): terminal means the row can never change again. */
function westy_diag_terminal_status(string $status): bool
{
    return in_array($status, ['done', 'error', 'expired'], true);
}

/**
 * The 8 KB transcript excerpt (spec §7). Byte-bounded WITH the marker inside the budget, cut on a
 * UTF-8 boundary (mb_strcut), so the stored excerpt is always valid and always ≤ 8 KB.
 */
function westy_diag_excerpt(string $output): string
{
    if (strlen($output) <= WESTY_DIAG_EXCERPT_BYTES) return $output;
    $marker = "\n...[truncated]";
    return mb_strcut($output, 0, WESTY_DIAG_EXCERPT_BYTES - strlen($marker), 'UTF-8') . $marker;
}

/**
 * The per-session device grounding, PURE and bounded (≤ 10 alerts, 200 chars each). The DATA
 * fetches live in the endpoint (tenant-validated agent row; alerts inherit tenancy through it,
 * T-0 §3.1); this only formats what it is handed. Failure-to-ground is the caller's empty array —
 * the model then works the problem statement alone rather than inventing device facts.
 */
function westy_diag_device_context(array $agentRow, ?array $alertRows): string
{
    $name = trim((string)($agentRow['display_name'] ?? ''));
    if ($name === '') $name = trim((string)($agentRow['hostname'] ?? ''));
    $os = trim((string)($agentRow['os_name'] ?? '') . ' ' . (string)($agentRow['os_version'] ?? ''));
    $line = 'DEVICE: ' . ($name !== '' ? $name : '(unknown)') . ' (id ' . (int)($agentRow['id'] ?? 0) . ')'
          . ($os !== '' ? ' — ' . $os : '')
          . ', agent ' . ((string)($agentRow['agent_version'] ?? '') !== '' ? (string)$agentRow['agent_version'] : 'unknown');
    $user = trim((string)($agentRow['last_user'] ?? ''));
    if ($user !== '') $line .= ', last signed-in user ' . $user;

    $clock = is_array($agentRow['computer_time'] ?? null) ? $agentRow['computer_time'] : null;
    $lines = [$line, mp_computer_clock_grounding($clock, time())];
    if ($alertRows === null) return implode("\n", $lines);
    $lines[] = 'RECENT ALERTS ON THIS DEVICE (newest first):';
    if (!$alertRows) {
        $lines[] = '(none)';
    } else {
        foreach (array_slice($alertRows, 0, 10) as $a) {
            $lines[] = '- [' . (string)($a['severity'] ?? '?') . '/' . (string)($a['status'] ?? '?') . '] '
                     . mb_substr(trim((string)($a['message'] ?? '')), 0, 200)
                     . ' (opened ' . mp_computer_clock_format($a['opened_at'] ?? null, $clock) . ')';
        }
    }
    return implode("\n", $lines);
}

/**
 * The chronological probe fold — hypotheses, honest dispositions (denied/pending narrated, never
 * silently dropped), and the stored 8 KB result excerpts. Shared by the loop turn and the
 * follow-up turn, so both reason over byte-identical evidence. PURE.
 */
function westy_diag_transcript_fold(array $probes): string
{
    if (!$probes) return '';
    $t = "INVESTIGATION SO FAR (chronological):\n";
    foreach ($probes as $p) {
        $n = (int)($p['seq'] ?? 0);
        $t .= 'Probe ' . $n . ' hypothesis: ' . trim((string)($p['hypothesis'] ?? '')) . "\n";
        $decision = (string)($p['decision'] ?? '');
        if ($decision === 'denied') {
            $t .= 'Probe ' . $n . " was DENIED by the technician and never ran.\n";
            continue;
        }
        if ($decision === 'pending') {
            $t .= 'Probe ' . $n . " is awaiting the technician's approval; it has not run.\n";
            continue;
        }
        $excerpt = (string)($p['result_excerpt'] ?? '');
        $t .= 'Probe ' . $n . " ran. Result excerpt:\n" . ($excerpt !== '' ? $excerpt : '(no output)') . "\n";
    }
    return $t . "\n";
}

/**
 * Fold the session into the ONE user turn (the provider call is stateless — the same fold
 * discipline as assistant_chat history). The transcript is the probes table itself via
 * westy_diag_transcript_fold(). $note carries the driver's one-line steer (denial, budget
 * exhaustion, resume).
 */
function westy_diag_user_turn(array $session, array $probes, string $deviceContext, ?string $note): string
{
    $t = "PROBLEM FROM THE TECHNICIAN:\n" . trim((string)($session['problem'] ?? '')) . "\n\n"
       . $deviceContext . "\n\n";
    $t .= westy_diag_transcript_fold($probes);
    if ($note !== null && trim($note) !== '') $t .= 'NOTE: ' . trim($note) . "\n\n";
    $t .= 'Take the next step: a new hypothesis with one probe_script (read-only PowerShell '
        . 'preferred), or done=true with the final plain-English report.';
    return $t;
}

/**
 * Fold a CLOSED session plus its follow-up history into the ONE follow-up user turn: problem,
 * device grounding, the byte-identical probe transcript, the delivered report, the prior Q&A
 * (so the model never re-litigates a settled answer), then the new question. PURE.
 */
function westy_diag_followup_turn(array $session, array $probes, array $followups, string $deviceContext, string $question): string
{
    $t = "PROBLEM FROM THE TECHNICIAN:\n" . trim((string)($session['problem'] ?? '')) . "\n\n"
       . $deviceContext . "\n\n";
    $t .= westy_diag_transcript_fold($probes);
    $report = trim((string)($session['report'] ?? ''));
    if ($report !== '') $t .= "FINAL REPORT DELIVERED:\n" . $report . "\n\n";
    if ($followups) {
        $t .= "FOLLOW-UP Q&A SO FAR (chronological):\n";
        foreach ($followups as $f) {
            $n = (int)($f['seq'] ?? 0);
            $t .= 'Q' . $n . ': ' . trim((string)($f['question'] ?? '')) . "\n";
            $t .= 'A' . $n . ': ' . trim((string)($f['answer'] ?? '')) . "\n";
        }
        $t .= "\n";
    }
    $t .= "THE TECHNICIAN'S FOLLOW-UP QUESTION:\n" . trim($question) . "\n\n"
        . 'Answer it from the evidence above — no new probes are possible in a follow-up.';
    return $t;
}

/** The probes[] row of the session-UI API contract (portal/public/westy_diag.php header). PURE. */
function westy_diag_probe_public(array $row): array
{
    // Not a failed check: the event query ran, and there was nothing to find.
    $nothing = false;
    if (($row['job_status'] ?? null) === 'error' && str_contains((string)($row['result_excerpt'] ?? ''), 'No events were found')) {
        require_once __DIR__ . '/endpoint_shell_policy.php';
        $nothing = endpoint_shell_found_nothing($row['script'] ?? null, $row['job_status'], $row['job_exit_code'] ?? null, $row['result_excerpt']);
    }
    return [
        'id'             => (int)($row['id'] ?? 0),
        'seq'            => (int)($row['seq'] ?? 0),
        'hypothesis'     => (string)($row['hypothesis'] ?? ''),
        'explanation'    => (string)($row['explanation'] ?? ''),
        'script'         => (string)($row['script'] ?? ''),
        'script_sha256'  => (string)($row['script_sha256'] ?? ''),
        'class'          => (string)($row['class'] ?? 'unknown'),
        'decision'       => (string)($row['decision'] ?? ''),
        'job_id'         => ($row['job_id'] ?? null) !== null ? (int)$row['job_id'] : null,
        'result_excerpt' => $nothing ? ENDPOINT_SHELL_NOTHING : (($row['result_excerpt'] ?? null) !== null ? (string)$row['result_excerpt'] : null),
        // Authorization and provider/output prose are never execution evidence.
        'execution'      => ($row['job_id'] ?? null) === null ? null : [
            'status' => in_array($row['job_status'] ?? null, ['queued','running','done','error','expired','unknown'], true)
                ? $row['job_status'] : 'unavailable',
            'exit_code' => isset($row['job_exit_code']) ? (int)$row['job_exit_code'] : null,
        ] + ($nothing ? ['found_nothing' => true] : []),
    ];
}

/** Read-only UI projection; the driver/provider transcript keeps its original probe rows. */
function westy_diag_public_probes(PDO $pdo, int $tenantId, int $sessionId, int $agentId): array
{
    $st = tenant_prepare($pdo,
        'SELECT p.id,p.seq,p.hypothesis,p.explanation,p.script,p.script_sha256,p.class,p.decision,p.job_id,p.result_excerpt,
                j.status AS job_status,j.exit_code AS job_exit_code
           FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
           LEFT JOIN jobs j ON j.id=p.job_id AND j.agent_id=s.agent_id
          WHERE s.id=? AND s.tenant_id=? AND s.agent_id=? ORDER BY p.seq ASC,p.id ASC');
    $st->execute([$sessionId, $tenantId, $agentId]);
    return array_map('westy_diag_probe_public', $st->fetchAll(PDO::FETCH_ASSOC));
}

/** Display only. Completion of a report does not prove a successful check or recovery. */
function westy_diag_public_outcome(string $status, array $probes): ?string
{
    if ($status !== 'done') return null;
    $completed = 0;
    foreach ($probes as $probe) {
        if (!in_array($probe['decision'] ?? '', ['auto','approved'], true)) continue;
        $execution = $probe['execution'] ?? null;
        if (empty($execution['found_nothing']) && (($execution['status'] ?? '') !== 'done' || ($execution['exit_code'] ?? null) !== 0)) return 'inconclusive';
        $completed++;
    }
    return $completed > 0 ? 'completed' : 'inconclusive';
}

/** The pending-approval card of the same contract: the EXACT script + its sha256 the UI renders and posts back. PURE. */
function westy_diag_pending_card(array $row): array
{
    require_once __DIR__ . '/westy_memory_test.php';
    return [
        'probe_id'      => (int)($row['id'] ?? 0),
        'seq'           => (int)($row['seq'] ?? 0),
        'hypothesis'    => (string)($row['hypothesis'] ?? ''),
        'explanation'   => (string)($row['explanation'] ?? ''),
        'script'        => (string)($row['script'] ?? ''),
        'script_sha256' => (string)($row['script_sha256'] ?? ''),
        'class'         => (string)($row['class'] ?? 'unknown'),
        'memory_test'   => westy_memory_identity((string)($row['script'] ?? '')) === 'schedule',
    ];
}

/** True only when BOTH parallel-slice seams are loaded. The endpoint refuses closed otherwise. */
function westy_diag_dependencies_ready(): bool
{
    return function_exists('westy_probe_classify') && function_exists('westy_permission_level');
}

/**
 * The user's CURRENT permission level. The landed permission slice (lib/westy_perm.php) already
 * implements the §3 rules — fresh DB read on EVERY call, 'ask' on anything unrecognized, and a
 * deliberately LOUD failure while the migration's users.westy_permission column is absent. That
 * throw is propagated, never swallowed: a diagnostics surface without its schema must not guess a
 * level. The absent-function branch exists only so the hermetic suite can load this file alone;
 * the endpoint's westy_diag_dependencies_ready() gate makes it unreachable on the web.
 */
function westy_diag_fresh_level(PDO $pdo, int $uid): string
{
    if (!function_exists('westy_permission_level')) return 'ask';
    $level = westy_permission_level($pdo, $uid);
    return in_array($level, ['ask', 'auto', 'yolo'], true) ? $level : 'ask';
}

/* ── Session persistence (tenant-scoped through the seam; the tenant is an explicit argument —
      this lib never resolves ambient scope itself) ─────────────────────────────────────────── */

/**
 * Mint the session row (status 'active') and return its id. $permSnapshot is display/audit
 * evidence of the level at start — it is NEVER a gate input (see the file header).
 */
function westy_diag_session_create(PDO $pdo, int $tenantId, int $uid, int $agentId, string $problem, string $permSnapshot): int
{
    require_once __DIR__.'/westy_capability_policy.php';
    if(tenant_require()!==$tenantId||!westy_policy_allows($pdo,'diagnostics'))throw new RuntimeException('Computer checks are restricted by the current tenant policy');
    if (!in_array($permSnapshot, ['ask', 'auto', 'yolo'], true)) $permSnapshot = 'ask';
    require_once __DIR__.'/ai_staff.php';
    ai_staff_insert($pdo,
        "INSERT INTO westy_diag_sessions (tenant_id, user_id, agent_id, problem, status, permission_snapshot)
         VALUES (?,?,?,?,'active',?)", [$tenantId, $uid, $agentId, mb_substr($problem, 0, 2000), $permSnapshot],$tenantId);
    $id = (int)$pdo->lastInsertId();
    if ($id <= 0) throw new RuntimeException('westy_diag_session_create: no session id');
    return $id;
}

/** The tenant-scoped session row, or null. This fetch is the tenancy gate for every probe query. */
function westy_diag_session_get(PDO $pdo, int $tenantId, int $sessionId, bool $forShare = false): ?array
{
    $lock = $forShare && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR SHARE' : '';
    $st = tenant_prepare($pdo,
        'SELECT *
           FROM westy_diag_sessions WHERE id = ? AND tenant_id = ?' . $lock, $tenantId);
    $st->execute([$sessionId, $tenantId]);
    $row = $st->fetch();
    return is_array($row) ? $row : null;
}

/**
 * Move an OPEN session between 'active' and 'awaiting_approval'. The WHERE re-asserts the open
 * vocabulary, so a session closed by a concurrent action can never be silently reopened.
 */
function westy_diag_session_set_open(PDO $pdo, int $tenantId, int $sessionId, string $status): bool
{
    if (!in_array($status, ['active', 'awaiting_approval'], true)) {
        throw new InvalidArgumentException('westy_diag_session_set_open: not an open status');
    }
    $st = tenant_prepare($pdo,
        "UPDATE westy_diag_sessions SET status = ?
          WHERE id = ? AND tenant_id = ? AND status IN ('active','awaiting_approval')", $tenantId);
    $st->execute([$status, $sessionId, $tenantId]);
    return $st->rowCount() === 1;
}

/** The queue rule is fixed at admission, even if the device later reports a different OS. */
function westy_diag_close_with_receipt(PDO $pdo, int $tenantId, int $sessionId, callable $close): bool
{
    $inTransaction = $pdo->inTransaction();
    $mysqlTransaction = $inTransaction && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
    if ($mysqlTransaction && $tenantId > 0) {
        // Match the queue tick's lock order even when the caller opened a raw transaction.
        // A legacy diagnostic may still close after its tenant has been suspended.
        $tenant = $pdo->prepare('SELECT id FROM tenants WHERE id=? FOR UPDATE');
        $tenant->execute([$tenantId]);
        if ($tenant->fetchColumn() === false) return false;
    }
    // A caller's repeatable-read snapshot can predate the case and its receipt.
    $session = westy_diag_session_get($pdo, $tenantId, $sessionId, $mysqlTransaction);
    if (empty($session['workflow_key'])) return $close();
    try {
        $lock = $mysqlTransaction ? ' FOR SHARE' : '';
        $item = tenant_query($pdo, "SELECT i.id,i.session_id,i.agent_id,i.queue_id FROM westy_alert_queue_items i
            WHERE i.tenant_id=? AND i.session_id=? AND i.agent_id=? AND i.rule_key='native_failed_services'" . $lock,
            [$tenantId, $sessionId, $session['agent_id']], $tenantId)->fetch(PDO::FETCH_ASSOC);
        if ($item && tenant_query($pdo, 'SELECT queue_id FROM westy_automatic_queue_origins WHERE tenant_id=? AND queue_id=?' . $lock,
            [$tenantId, $item['queue_id']], $tenantId)->fetchColumn() === false) {
            $item = false;
        }
    } catch (Throwable $error) {
        $missingTable = static fn(Throwable $e): bool => $e instanceof PDOException
            && ((int)($e->errorInfo[1] ?? 0) === 1146
                || ((int)($e->errorInfo[1] ?? 0) === 1 && str_contains($e->getMessage(), 'no such table:')));
        $tableAbsent = $missingTable($error);
        $lockWait = $error instanceof PDOException && (int)($error->errorInfo[1] ?? 0) === 1205;
        if (!$tableAbsent && !$lockWait) error_log('[milepost] westy_mac_services_close_lookup_error');
        if (($inTransaction && !$pdo->inTransaction()) || $error instanceof TenantScopeMissing || $error instanceof TenantNotScoped) throw $error;
        if ($tableAbsent) return $close();
        // Serialize with mint and check the independent receipt before closing an unidentified case.
        return mp_active_tenant_write($pdo, $tenantId, static function () use ($pdo, $tenantId, $session, $close, $error, $missingTable): bool {
            try {
                $lock = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR UPDATE' : '';
                $job = tenant_query($pdo, "SELECT j.id FROM native_job_requests r JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id
                    WHERE r.tenant_id=? AND r.agent_id=? AND r.requested_by=? AND r.request_key=? AND r.operation='services'
                    AND j.job_type='macos_operation' AND j.status IN ('queued','running')" . $lock,
                    [$tenantId, $session['agent_id'], $session['user_id'], str_replace('-', '', $session['workflow_key'])], $tenantId)->fetchColumn();
            } catch (PDOException $receiptError) {
                if (!$missingTable($receiptError)) throw $receiptError;
                $job = false;
            }
            if ($job !== false) throw $error;
            return $close();
        });
    }
    if (!$item) return $close();
    if (tenant_require() !== $tenantId) throw new TenantScopeMissing('Mac case ownership changed');
    require_once __DIR__.'/westy_mac_services.php';
    return mp_active_tenant_write($pdo, $tenantId, static function () use ($pdo, $item, $close): bool {
        if (!$close()) return false;
        westy_mac_services_cancel($pdo, $item);
        return true;
    });
}

/**
 * Close an OPEN session (done|aborted|error), stamping closed_at and — for done — the final
 * report. Guarded: only an open session closes, once; a second close is a no-op false, never a
 * rewrite of the terminal record.
 */
function westy_diag_session_close(PDO $pdo, int $tenantId, int $sessionId, string $status, ?string $report,?string $cause=null): bool
{
    if (!in_array($status, ['done', 'aborted', 'error'], true)) {
        throw new InvalidArgumentException('westy_diag_session_close: not a terminal status');
    }
    if ($cause!==null) {
        require_once __DIR__.'/westy_workflow_policy.php';
        if ($status==='done' ? !in_array($cause,['closed:seen_no_action','closed:alert_cleared'],true) : !westy_workflow_escalation_valid($cause))
            throw new InvalidArgumentException('invalid_escalation_cause');
    }
    $writeClose=static function()use($pdo,$tenantId,$sessionId,$status,$report):bool{
        $st = tenant_prepare($pdo,
            "UPDATE westy_diag_sessions SET status = ?, report = ?, closed_at = NOW()
              WHERE id = ? AND tenant_id = ? AND status IN ('active','awaiting_approval')", $tenantId);
        $st->execute([$status, $status === 'done' ? $report : null, $sessionId, $tenantId]);
        return $st->rowCount() === 1;
    };
    // A case can also be closed by takeover or an operator, outside the queue tick.
    $close=static fn()=>westy_diag_close_with_receipt($pdo,$tenantId,$sessionId,$writeClose);
    if($cause===null) {
        if ($status!=='done' || !defined('WESTY_SELF_RECOVERY_RELEASE_REPORT') || $report!==WESTY_SELF_RECOVERY_RELEASE_REPORT
            || tenant_effective()!==$tenantId || !is_file(__DIR__.'/westy_case_log.php')) return $close();
        // Ordinary diagnostics can independently write the release sentence. Keep their actual disposition
        // distinguishable from an older audit-only release if the audit table is later unavailable.
        return mp_active_tenant_write($pdo,$tenantId,static function() use ($pdo,$tenantId,$sessionId,$close):bool {
            if (!$close()) return false;
            $session=westy_diag_session_get($pdo,$tenantId,$sessionId);
            if (!empty($session['workflow_key'])) {
                require_once __DIR__.'/westy_case_log.php';
                westy_case_log_step($pdo,$session['workflow_key'],'session:'.$sessionId.':reported','decision',
                    'Westy completed its diagnostic report.',['system'=>true]);
            }
            return true;
        });
    }
    return mp_active_tenant_write($pdo,$tenantId,static function()use($pdo,$tenantId,$sessionId,$cause,$close):bool{
        if(!$close())return false;
        $agent=tenant_query($pdo,'SELECT agent_id FROM westy_diag_sessions WHERE tenant_id=? AND id=?',[$tenantId,$sessionId],$tenantId)->fetchColumn();
        mp_audit_write($pdo,$tenantId,null,(int)$agent,'westy_session_closed','session='.$sessionId.' cause='.$cause,'',true);
        return true;
    });
}

/* ── Probe persistence (tenancy inherited through the session row — see the file header; the
      seam would refuse these statements as laundering because westy_diag_probes is deliberately
      NOT a scoped table, exactly like jobs/alerts) ─────────────────────────────────────────── */

/**
 * Append the proposed probe row. Probes are BORN 'auto' (about to run) or 'pending' (awaiting an
 * approval card) — 'approved'/'denied' only ever arrive through the guarded westy_diag_probe_decide().
 * The sha256 is computed HERE from the exact stored body, so the hash a card displays and the
 * hash an approval binds can never drift apart.
 *
 * @return array{id:int, script_sha256:string}
 */
function westy_diag_probe_add(PDO $pdo, int $sessionId, int $seq, string $hypothesis, string $explanation, string $script, string $class, string $decision, ?array $terminalReview = null): array
{
    if (!in_array($class, ['read_only', 'mutating', 'unknown'], true)) {
        throw new InvalidArgumentException('westy_diag_probe_add: unknown class');
    }
    if (!in_array($decision, ['auto', 'pending'], true)) {
        throw new InvalidArgumentException('westy_diag_probe_add: a probe is born auto or pending only');
    }
    if ($script === '') {
        throw new InvalidArgumentException('westy_diag_probe_add: empty script');
    }
    $sha = hash('sha256', $script);
    $st = $pdo->prepare(
        'INSERT INTO westy_diag_probes (session_id, seq, hypothesis, explanation, script, script_sha256, class, decision'.($terminalReview===null?'':', terminal_review_json').')
         VALUES (?,?,?,?,?,?,?,?'.($terminalReview===null?'':',?').')'
    );
    $values=[$sessionId, $seq, mb_substr($hypothesis, 0, 500), mb_substr($explanation, 0, 2000), $script, $sha, $class, $decision];
    if($terminalReview!==null)$values[]=json_encode($terminalReview,JSON_THROW_ON_ERROR);
    $st->execute($values);
    $id = (int)$pdo->lastInsertId();
    if ($id <= 0) throw new RuntimeException('westy_diag_probe_add: no probe id');
    return ['id' => $id, 'script_sha256' => $sha];
}

/** Every probe ever proposed in the session, chronological — the §1 audit trail and the transcript. */
function westy_diag_probes_for(PDO $pdo, int $sessionId): array
{
    $st = $pdo->prepare(
        'SELECT id, seq, hypothesis, explanation, script, script_sha256, class, decision, job_id, result_excerpt, created_at, decided_at
           FROM westy_diag_probes WHERE session_id = ? ORDER BY seq ASC, id ASC'
    );
    $st->execute([$sessionId]);
    return $st->fetchAll();
}

/** Proposals so far — the §4 cap input. Denied and pending rows COUNT (see the file header). */
function westy_diag_probe_count(PDO $pdo, int $sessionId,bool $attemptsOnly=false): int
{
    $st = $pdo->prepare('SELECT COUNT(*) FROM westy_diag_probes WHERE session_id = ?');
    $st->execute([$sessionId]);
    $total=(int)$st->fetchColumn();
    if(!$attemptsOnly||$total===0)return $total;
    require_once __DIR__.'/repair_execution.php';
    return $total-count(repair_execution_not_started_probes($pdo,$sessionId));
}

/** The one probe awaiting a human decision, if any (at most one can exist by driver construction). */
function westy_diag_probe_pending(PDO $pdo, int $sessionId): ?array
{
    $st = $pdo->prepare(
        "SELECT id, seq, hypothesis, explanation, script, script_sha256, class, decision, job_id, result_excerpt
           FROM westy_diag_probes WHERE session_id = ? AND decision = 'pending' ORDER BY id DESC LIMIT 1"
    );
    $st->execute([$sessionId]);
    $row = $st->fetch();
    return is_array($row) ? $row : null;
}

/** The probe whose job is still executing (decided to run, job attached, no result ingested yet). */
function westy_diag_probe_executing(PDO $pdo, int $sessionId): ?array
{
    $st = $pdo->prepare(
        "SELECT id, seq, hypothesis, explanation, script, script_sha256, class, decision, job_id, result_excerpt
           FROM westy_diag_probes
          WHERE session_id = ? AND decision IN ('auto','approved') AND job_id IS NOT NULL AND result_excerpt IS NULL
          ORDER BY id DESC LIMIT 1"
    );
    $st->execute([$sessionId]);
    $row = $st->fetch();
    return is_array($row) ? $row : null;
}

/**
 * THE §4 step-4 approval binding. One guarded UPDATE resolves a pending probe, and the WHERE
 * clause IS the security property: the row must still be pending AND its stored sha256 must equal
 * the hash the caller re-validated. A script mutated after the card was shown hashes differently,
 * matches zero rows, and CANNOT be approved or denied — a stale card decides nothing. A malformed
 * hash returns false before the driver is touched.
 */
function westy_diag_probe_decide(PDO $pdo, int $probeId, int $sessionId, string $decision, string $expectedSha): bool
{
    if (!in_array($decision, ['approved', 'denied'], true)) {
        throw new InvalidArgumentException('westy_diag_probe_decide: not a human decision');
    }
    if (preg_match('/^[0-9a-f]{64}$/D', $expectedSha) !== 1) return false;
    $st = $pdo->prepare(
        "UPDATE westy_diag_probes SET decision = ?, decided_at = NOW()
          WHERE id = ? AND session_id = ? AND decision = 'pending' AND script_sha256 = ?"
    );
    $st->execute([$decision, $probeId, $sessionId, $expectedSha]);
    return $st->rowCount() === 1;
}

/** Attach the minted jobs row. Guarded IS NULL: a probe's job link is written once, never moved. */
function westy_diag_probe_attach_job(PDO $pdo, int $probeId, int $jobId): bool
{
    $st = $pdo->prepare('UPDATE westy_diag_probes SET job_id = ? WHERE id = ? AND job_id IS NULL');
    $st->execute([$jobId, $probeId]);
    return $st->rowCount() === 1;
}

/** Store the terminal 8 KB result excerpt. Guarded IS NULL: the ingest is append-once (spec §5). */
function westy_diag_probe_store_result(PDO $pdo, int $probeId, string $excerpt): bool
{
    $st = $pdo->prepare('UPDATE westy_diag_probes SET result_excerpt = ? WHERE id = ? AND result_excerpt IS NULL');
    $st->execute([$excerpt, $probeId]);
    return $st->rowCount() === 1;
}

/**
 * Abort path (spec §7): pending probes are cancelled (recorded 'denied' — the decision ENUM has
 * no cancelled state, and the audit row narrates the abort). Running jobs are untouched here:
 * they finish and are ignored, which the abort response says honestly.
 */
function westy_diag_probe_cancel_pending(PDO $pdo, int $sessionId): int
{
    $st = $pdo->prepare(
        "UPDATE westy_diag_probes SET decision = 'denied', decided_at = NOW()
          WHERE session_id = ? AND decision = 'pending'"
    );
    $st->execute([$sessionId]);
    return $st->rowCount();
}

/**
 * The probe's jobs row, agent-pinned. jobs inherits tenancy through agents (T-0 §3.1 — it is
 * deliberately outside the seam registry); the agent id reaching this query was tenant-validated
 * when the session was fetched/created.
 */
function westy_diag_job_for_probe(PDO $pdo, int $jobId, int $agentId): ?array
{
    $st = $pdo->prepare('SELECT id, status, exit_code, output, finished_at FROM jobs WHERE id = ? AND agent_id = ?');
    $st->execute([$jobId, $agentId]);
    $row = $st->fetch();
    return is_array($row) ? $row : null;
}

/* ── Follow-up persistence (tenancy inherited through the session row — westy_diag_followups is
      deliberately NOT a scoped table, exactly like westy_diag_probes; the session fetch under the
      tenant predicate is the tenancy gate for every follow-up query) ──────────────────────────── */

/**
 * True only when the follow-ups migration (2026-09-04_westy_diag_followups) is applied. The page
 * hides the composer and the endpoint refuses honestly while it is absent — code and migration can
 * deploy in either order without a fatal. A probe query, cached nowhere: an install that LOSES the
 * table mid-request fails loudly on the next real statement, which is the honest direction.
 */
function westy_diag_followups_available(PDO $pdo): bool
{
    try {
        $pdo->query('SELECT 1 FROM westy_diag_followups LIMIT 0');
        return true;
    } catch (Throwable $e) {
        return false;
    }
}

/** Every follow-up in the session, chronological — the Q&A ledger and the follow-up transcript fold. */
function westy_diag_followups_for(PDO $pdo, int $sessionId): array
{
    $st = $pdo->prepare(
        'SELECT id, seq, question, answer, created_at
           FROM westy_diag_followups WHERE session_id = ? ORDER BY seq ASC, id ASC'
    );
    $st->execute([$sessionId]);
    return $st->fetchAll();
}

/** Follow-ups so far — the WESTY_DIAG_MAX_FOLLOWUPS cap input. */
function westy_diag_followup_count(PDO $pdo, int $sessionId): int
{
    $st = $pdo->prepare('SELECT COUNT(*) FROM westy_diag_followups WHERE session_id = ?');
    $st->execute([$sessionId]);
    return (int)$st->fetchColumn();
}

/**
 * Append one answered follow-up. INSERT-only by application contract (the migration header): no
 * UPDATE path exists, so an answered question can never be rewritten. seq is the caller's count+1;
 * the UNIQUE(session_id, seq) key turns a double-submit race into a loud refusal instead of a
 * doubled provider charge. Bounds are re-enforced here so the DB layer never truncates silently.
 *
 * @return int the new follow-up id
 */
function westy_diag_followup_add(PDO $pdo, int $sessionId, int $seq, string $question, string $answer): int
{
    $question = mb_substr(trim($question), 0, WESTY_DIAG_FOLLOWUP_QUESTION_CHARS);
    $answer   = mb_substr(trim($answer), 0, WESTY_DIAG_FOLLOWUP_ANSWER_CHARS);
    if ($question === '') throw new InvalidArgumentException('westy_diag_followup_add: empty question');
    if ($answer === '') throw new InvalidArgumentException('westy_diag_followup_add: empty answer');
    $st = $pdo->prepare(
        'INSERT INTO westy_diag_followups (session_id, seq, question, answer) VALUES (?,?,?,?)'
    );
    $st->execute([$sessionId, $seq, $question, $answer]);
    $id = (int)$pdo->lastInsertId();
    if ($id <= 0) throw new RuntimeException('westy_diag_followup_add: no follow-up id');
    return $id;
}

/** The followups[] row of the session-UI API contract (portal/public/westy_diag.php header). PURE. */
function westy_diag_followup_public(array $row): array
{
    return [
        'id'         => (int)($row['id'] ?? 0),
        'seq'        => (int)($row['seq'] ?? 0),
        'question'   => (string)($row['question'] ?? ''),
        'answer'     => (string)($row['answer'] ?? ''),
        'created_at' => (string)($row['created_at'] ?? ''),
    ];
}
