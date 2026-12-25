<?php
declare(strict_types=1);
/**
 * Is the Bitdefender record with this computer's name this computer, or an old record?
 *
 * A name proves nothing, so a person answers, for one computer, one client company and one record,
 * before an installation exists. "Same computer" then counts like a link in Milepost's own ledger.
 * "Old record" removes the record from every match and from the evidence, so it can never show that a
 * new installation worked. Answers can be changed. An answer starts nothing.
 */
require_once __DIR__ . '/bitdefender_deploy_store.php';

const BD_MATCH_DECISIONS = ['same_computer', 'old_record'];

/** The answers exist but could not be read. Nothing may be matched or verified until they can. */
final class BdMatchAnswersUnavailable extends RuntimeException {}

/** Before the migration ran nobody can have answered anything. */
function bd_match_storage_missing(PDOException $e): bool
{
    return (int)($e->errorInfo[1] ?? 0) === 1146 || str_contains($e->getMessage(), 'no such table');
}

/**
 * The one reader of staff answers: tenant, computer, company and record. "Same computer" counts only for
 * the client it was given for. "Old record" also counts after the computer moved to another client: a move
 * does not make it this computer. An archived computer's answers count for nobody. Before the table exists
 * nobody can have answered; any other failure is not "no answers".
 *
 * $archived: also those of archived computers, for what a computer was before it enrolled again.
 *
 * @return list<array{agent_id:int,company_ref:string,endpoint_ref:string,decision:string,decided_at:string}>
 * @throws BdMatchAnswersUnavailable
 */
function bd_match_decision_rows(PDO $pdo, bool $archived = false): array
{
    try {
        $st = tenant_prepare($pdo, 'SELECT m.agent_id, m.company_ref, m.endpoint_ref, m.decision, m.decided_at FROM bitdefender_match_decisions m
            JOIN agents a ON a.id = m.agent_id AND a.tenant_id = :agent_tenant
            WHERE m.tenant_id = :tenant' . ($archived ? '' : ' AND a.is_archived = 0') . ' AND (a.client_id = m.client_id OR m.decision = \'old_record\')
            ORDER BY m.agent_id, m.company_ref, m.endpoint_ref');
        $st->execute(['tenant' => tenant_require(), 'agent_tenant' => tenant_require()]);
        return array_map(static fn(array $row): array => ['agent_id' => (int)$row['agent_id']] + $row, $st->fetchAll(PDO::FETCH_ASSOC));
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (PDOException $e) {
        if (bd_match_storage_missing($e)) return [];
        throw new BdMatchAnswersUnavailable('Match answers unavailable');
    }
}

/**
 * Staff called this record an old one of this computer. A record can have an answer for each company it was in: "same computer" for the
 * client it has now links it, also in bd_deploy_links_from(). $answers: bd_match_decision_rows()
 */
function bd_match_called_old(array $answers, int $agentId, string $ref): bool
{
    $mine = array_column(array_filter($answers, static fn(array $row): bool => $row['agent_id'] === $agentId && $row['endpoint_ref'] === $ref), 'decision');
    return in_array('old_record', $mine, true) && !in_array('same_computer', $mine, true);
}

/** The answers for one computer, keyed by record. Without a company (the account's own list) every answer counts. */
function bd_match_decisions(PDO $pdo, int $agentId, ?string $companyRef): array
{
    return bd_match_decisions_from(bd_match_decision_rows($pdo), $agentId, $companyRef);
}

/** The same from answers that are already read. */
function bd_match_decisions_from(array $rows, int $agentId, ?string $companyRef): array
{
    $answers = [];
    foreach ($rows as $row) {
        if ($row['agent_id'] === $agentId && ($companyRef === null || $row['company_ref'] === $companyRef)) $answers[$row['endpoint_ref']] = $row['decision'];
    }
    return $answers;
}

/** The clients whose Bitdefender company may list this record: those its installations were approved for, and those staff answered for. */
function bd_match_record_customers(PDO $pdo, int $agentId, string $ref): array
{
    $record = ['tenant' => tenant_require(), 'agent' => $agentId, 'endpoint' => $ref];
    $approved = tenant_prepare($pdo, 'SELECT r.customer_id FROM bitdefender_customer_deployments r
        JOIN bitdefender_deployments d ON d.id = r.deployment_id AND d.tenant_id = r.tenant_id
        WHERE r.tenant_id = :tenant AND d.agent_id = :agent AND d.endpoint_ref = :endpoint');
    $approved->execute($record);
    $answered = tenant_prepare($pdo, 'SELECT c.suite_customer_id FROM bitdefender_match_decisions m
        JOIN clients c ON c.id = m.client_id AND c.tenant_id = m.tenant_id
        WHERE m.tenant_id = :tenant AND m.agent_id = :agent AND m.endpoint_ref = :endpoint AND c.suite_customer_id IS NOT NULL');
    $answered->execute($record);
    return array_values(array_unique([...$approved->fetchAll(PDO::FETCH_COLUMN), ...$answered->fetchAll(PDO::FETCH_COLUMN)]));
}

/**
 * The account's own list names a record differently from a client's list, so an old record rejected there
 * cannot be recognised here. For a computer with a rejected record a person must choose. For a linked
 * $deployment only a choice made after the last rejection still holds.
 */
function bd_match_account_unsure(PDO $pdo, int $agentId, ?array $deployment = null): bool
{
    $rejected = array_column(array_filter(bd_match_decision_rows($pdo),
        static fn(array $row): bool => $row['agent_id'] === $agentId && $row['decision'] === 'old_record'), 'decided_at');
    if ($rejected === [] || ($deployment['match_confidence'] ?? null) !== 'confirmed') return $rejected !== [];
    $st = tenant_prepare($pdo, 'SELECT MAX(occurred_at) FROM bitdefender_deployment_events
        WHERE tenant_id = :tenant AND deployment_id = :deployment AND reason_code = \'match_confirmed\'');
    $st->execute(['tenant' => tenant_require(), 'deployment' => (int)$deployment['id']]);
    return max($rejected) >= (string)$st->fetchColumn();
}

/**
 * What the verdict on a computer's possible records rests on: its name, the answers for it, and which
 * computers own each of those records. An answer about another computer can give or take a record here too.
 * The result survives JSON unchanged, so two of them are compared with ===.
 *
 * @param list<string> $refs the listed records with this computer's name
 * @return array{hostname:string,answers:array<string,string>,owners:array<string,list<int>>}
 */
function bd_match_evidence(PDO $pdo, array $computer, string $companyRef, array $refs): array
{
    $agentId = (int)$computer['id'];
    $answers = bd_match_decisions($pdo, $agentId, $companyRef);
    $links = bd_deploy_ledger_links($pdo, $companyRef);
    $own = array_column(array_filter($links, static fn(array $link): bool => $link['agent_id'] === $agentId), 'endpoint_ref');
    $owners = array_fill_keys([...$refs, ...array_keys($answers), ...$own], []);
    foreach ($links as $link) {
        if (isset($owners[$link['endpoint_ref']])) $owners[$link['endpoint_ref']][] = $link['agent_id'];
    }
    ksort($owners);
    return ['hostname' => (string)($computer['hostname'] ?? ''), 'answers' => $answers, 'owners' => array_map(static function (array $ids): array {
        $ids = array_values(array_unique($ids));
        sort($ids);
        return $ids;
    }, $owners)];
}

/** Keep what an approval was given with, for an installation that starts later. The caller holds the tenant lock. */
function bd_match_save_review(PDO $pdo, string $reviewKey, array $evidence): void
{
    tenant_prepare($pdo, 'INSERT INTO bitdefender_match_reviews (tenant_id, review_key, evidence, created_at) VALUES (:tenant, :review, :evidence, :now)')
        ->execute(['tenant' => tenant_require(), 'review' => $reviewKey, 'evidence' => json_encode($evidence, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), 'now' => bd_utc()]);
}

function bd_match_saved_review(PDO $pdo, string $reviewKey): ?array
{
    try {
        $st = tenant_prepare($pdo, 'SELECT evidence FROM bitdefender_match_reviews WHERE tenant_id = :tenant AND review_key = :review');
        $st->execute(['tenant' => tenant_require(), 'review' => $reviewKey]);
        $evidence = json_decode((string)$st->fetchColumn(), true);
        return is_array($evidence) ? $evidence : null;
    } catch (PDOException $e) {
        if (bd_match_storage_missing($e)) return null;
        throw $e;
    }
}

/**
 * Under the creation locks: does everything the approval rested on still hold? $reviewKey finds what was
 * kept for a start that comes later than its approval. An approval from before anything was kept holds
 * only while nobody answered anything in this company since 'reviewed_at'.
 */
function bd_match_review_holds(PDO $pdo, int $agentId, array $customer, ?string $reviewKey = null): bool
{
    $company = $customer['binding']['company_ref'];
    $seen = $customer['evidence'] ?? ($reviewKey === null ? null : bd_match_saved_review($pdo, $reviewKey));
    if ($seen !== null) {
        $computer = bd_deploy_locked_computer($pdo, $agentId);
        return $computer !== null && bd_match_evidence($pdo, $computer, $company, array_keys($seen['owners'])) === $seen;
    }
    foreach (bd_match_decision_rows($pdo) as $row) {
        if ($row['company_ref'] === $company && $row['decided_at'] >= ($customer['reviewed_at'] ?? '')) return false;
    }
    return true;
}

/**
 * The records that may still say something about this computer: ledger links applied, old records removed.
 * This computer's own earlier link counts only when it was proven, and not at all without $ownLinks.
 * Otherwise the record is a name again.
 */
function bd_match_items(PDO $pdo, int $agentId, array $endpoints, ?string $companyRef, bool $ownLinks = true): array
{
    return bd_match_items_from(bd_deploy_linked_installations($pdo), bd_match_decision_rows($pdo), $agentId, $endpoints, $companyRef, $ownLinks);
}

/** The same from the linked installations and the answers that are already read. */
function bd_match_items_from(array $installations, array $answers, int $agentId, array $endpoints, ?string $companyRef, bool $ownLinks = true): array
{
    $links = array_filter(bd_deploy_links_from($installations, $answers, $companyRef), static fn(array $link): bool => $link['agent_id'] !== $agentId || ($ownLinks && $link['proven']));
    return bd_match_without_old(bd_deploy_apply_ledger_links($endpoints, $links, $agentId), bd_match_decisions_from($answers, $agentId, $companyRef));
}

function bd_match_without_old(array $endpoints, array $answers): array
{
    return array_values(array_filter($endpoints, static fn(array $item): bool => ($answers[$item['endpoint_ref'] ?? ''] ?? null) !== 'old_record'));
}

/** Ask while a match is open or an installation needs a check, and keep a given answer in view so it can be changed. */
function bd_match_question(array $match, ?array $deployment): array
{
    $unsettled = ($deployment['state'] ?? null) === 'pending_verification';
    if ($deployment !== null && bd_deploy_state_in_flight((string)$deployment['state']) && !$unsettled) return [];
    return $unsettled || $match['result'] === 'possible' || array_filter(array_column($match['choices'], 'answer')) !== [] ? $match['choices'] : [];
}

/**
 * What a complete list of records says about this computer: installed, possible (a person must
 * answer), old (only rejected records) or none. An unread list is the caller's "unknown".
 *
 * $unverified is a record an installation that needs a check was linked to without proof. A person says
 * whose it is, also when the computer has another name by now.
 *
 * @return array{result:string,candidates:array,choices:list<array>,evidence:?array} evidence: what this verdict used, for a client's list
 */
function bd_match_result(PDO $pdo, array $agentRow, array $endpoints, ?string $companyRef, ?string $unverified = null): array
{
    $agentId = (int)$agentRow['id'];
    $answers = bd_match_decisions($pdo, $agentId, $companyRef);
    $links = array_filter(bd_deploy_ledger_links($pdo, $companyRef), static fn(array $link): bool => $unverified === null
        || $link['agent_id'] !== $agentId || $link['endpoint_ref'] !== $unverified || ($answers[$unverified] ?? null) === 'same_computer');
    $applied = bd_deploy_apply_ledger_links(array_map(static fn(array $item): array => $unverified !== null && ($item['endpoint_ref'] ?? '') === $unverified
        ? ['name' => (string)$agentRow['hostname']] + $item : $item, $endpoints), $links, $agentId);
    $candidates = bd_deploy_match_candidates($agentRow, bd_match_without_old($applied, $answers));
    // A record two computers claim is nobody's evidence, but it still blocks a new installation on both.
    $listed = array_column($endpoints, null, 'endpoint_ref');
    foreach ($links as $link) {
        if ($link['agent_id'] === $agentId && isset($listed[$link['endpoint_ref']])) $candidates['owned'] ??= $link['endpoint_ref'];
    }
    // Every record a person can answer for, with the answer already given. An answered one stays in view, also under another
    // name, because the answer may be wrong. Another computer's record is offered only if staff called it this one too.
    $others = array_column(array_filter($links, static fn(array $link): bool => $link['agent_id'] !== $agentId), 'agent_id', 'endpoint_ref');
    $answered = array_filter($endpoints, static fn(array $item): bool => match ($answers[$item['endpoint_ref'] ?? ''] ?? null) {
        'same_computer' => true, 'old_record' => !isset($others[$item['endpoint_ref']]), default => false,
    });
    $offered = bd_deploy_match_candidates($agentRow, [...array_map(static fn(array $item): array => ['name' => (string)$agentRow['hostname'],
        'milepost_linked' => false, 'milepost_agent_id' => null] + $item, $answered), ...$applied]);
    $choices = [];
    foreach ([...$offered['name'], ...$offered['fqdn']] as $choice) {
        $record = $listed[$choice['endpoint_ref']];
        $choices[] = ['name' => trim((string)($record['name'] ?? ''))] + $choice + ['answer' => $answers[$choice['endpoint_ref']] ?? null,
            'last_seen_at' => $record['last_seen_at'] ?? null];
    }
    $open = $candidates['name'] !== [] || $candidates['fqdn'] !== [];
    $named = bd_deploy_match_candidates($agentRow, array_map(static fn(array $item): array => ['milepost_linked' => false, 'milepost_agent_id' => null] + $item, $endpoints));
    return ['result' => match (true) {
        $candidates['owned'] !== null => 'installed',
        $open => 'possible',
        in_array('old_record', array_column($choices, 'answer'), true) => 'old',
        default => 'none',
    }, 'candidates' => $candidates, 'choices' => $choices, 'evidence' => $companyRef === null ? null
        : bd_match_evidence($pdo, $agentRow, $companyRef, array_column([...$named['name'], ...$named['fqdn']], 'endpoint_ref'))];
}

/** Write one answer over the one before. The caller holds the tenant lock, so it is the only writer. */
function bd_match_save_answer(PDO $pdo, array $owner, string $company, string $ref, string $decision, int $userId): void
{
    // An answer from the computer's former client is replaced too.
    $known = tenant_prepare($pdo, 'SELECT id FROM bitdefender_match_decisions
        WHERE tenant_id = :tenant AND agent_id = :agent AND company_ref = :company AND endpoint_ref = :endpoint');
    $known->execute(['tenant' => tenant_require(), 'agent' => (int)$owner['id'], 'company' => $company, 'endpoint' => $ref]);
    $write = $known->fetchColumn() !== false
        ? tenant_prepare($pdo, 'UPDATE bitdefender_match_decisions SET client_id = :client, decision = :decision, decided_by = :user, decided_at = :now
            WHERE tenant_id = :tenant AND agent_id = :agent AND company_ref = :company AND endpoint_ref = :endpoint')
        : tenant_prepare($pdo, 'INSERT INTO bitdefender_match_decisions
            (tenant_id, agent_id, client_id, company_ref, endpoint_ref, decision, decided_by, decided_at)
            VALUES (:tenant, :agent, :client, :company, :endpoint, :decision, :user, :now)');
    $write->execute(['now' => bd_utc(), 'tenant' => tenant_require(), 'agent' => (int)$owner['id'], 'client' => (int)$owner['client_id'], 'company' => $company,
        'endpoint' => $ref, 'decision' => $decision, 'user' => $userId]);
}

/**
 * Save one answer. The record is read live again and must still be offered for this computer.
 *
 * @return array{0:string,1:string} [flash level, message]
 */
function bd_match_handle_answer(PDO $pdo, array $agentRow, array $user, array $post, ?array $raw = null, ?callable $transport = null): array
{
    $raw ??= is_array($configured = cfg('security_gateway', [])) ? $configured : [];
    $slug = bd_deploy_allowed_tenant_slug($pdo, $raw);
    if ($slug === null || !bd_deploy_role_allowed($user, $raw)) return ['err', 'Only an admin or technician can answer this.'];
    $ref = $post['endpoint_ref'] ?? null;
    $decision = $post['decision'] ?? null;
    if (!mp_security_gateway_reference_valid($ref, 'endpoint') || !in_array($decision, BD_MATCH_DECISIONS, true)) return ['err', 'Choose an answer.'];
    if (!bd_recovery_storage_ready($pdo)) return ['err', 'Milepost cannot save this answer yet. Nothing was changed.'];
    $agentId = (int)$agentRow['id'];
    $owner = bd_customer_agent_owner($pdo, $agentId);
    $read = $owner === null ? [] : bd_customer_read($slug, $owner['suite_customer_id'], 'endpoints', $raw,
        mp_security_gateway_within(mp_security_gateway_deadline(BD_DEPLOY_CLAIM_SECONDS), $transport));
    if (($read['ok'] ?? false) !== true) return ['err', 'Milepost could not check Bitdefender right now, so nothing was saved. Try again shortly.'];
    if (!bd_request_still_allowed($pdo, $user)) return ['err', bd_deploy_reason_text('customer_authorization_changed')];
    $company = $read['binding']['company_ref'];
    $pdo->beginTransaction();
    try {
        $active = bd_deploy_lock_scope($pdo, $agentId);
        $actor = bd_deploy_current_actor($pdo, (int)$user['id'], true);
        $current = bd_customer_agent_owner($pdo, $agentId, true);
        $computer = bd_deploy_locked_computer($pdo, $agentId);
        $deployment = bd_deploy_latest_for_agent($pdo, $agentId);
        // The same rule as on screen: no answer while an installation is on its way.
        if ($deployment !== null && bd_deploy_state_in_flight((string)$deployment['state']) && $deployment['state'] !== 'pending_verification') {
            $pdo->rollBack();
            return ['err', 'An installation is already running on this computer. Nothing was saved. Answer when it is finished.'];
        }
        $unverified = ($deployment['state'] ?? null) === 'pending_verification' ? $deployment['endpoint_ref'] : null;
        $offered = $computer === null ? [] : array_column(bd_match_result($pdo, $computer, $read['data'], $company, $unverified)['choices'], null, 'endpoint_ref');
        $saved = ['err', 'That record is no longer offered for this computer. Refresh the page and look again.'];
        if ($active && $actor !== null && $current !== null && (int)$current['client_id'] === (int)$owner['client_id']
            && $current['suite_customer_id'] === $owner['suite_customer_id'] && isset($offered[$ref])) {
            // Bitdefender confirmed the installation with this very record. Without it nobody knows whether it worked.
            $undone = $decision === 'old_record' && ($deployment['state'] ?? null) === 'succeeded' && $deployment['endpoint_ref'] === $ref;
            if ($undone) bd_deploy_put_back($pdo, $deployment, 'record_rejected', $actor['id'], 'portal');
            // The latest answer counts: a link it contradicts is gone. The account's own list names its records differently.
            if ($undone || ($unverified !== null && ($decision === 'old_record' ? $unverified === $ref : $unverified !== $ref && bd_customer_deployment($deployment)))) {
                bd_deploy_clear_unverified_match($pdo, (int)$deployment['id']);
            }
            bd_match_save_answer($pdo, $current, $company, $ref, $decision, $actor['id']);
            mp_audit_write($pdo, tenant_require(), $actor['id'], $agentId, 'bitdefender_match_answer', 'endpoint=' . $ref . ' answer=' . $decision, client_ip(), true);
            $saved = ['ok', match (true) {
                $decision === 'same_computer' => 'Saved. Bitdefender is already on this computer, so Milepost will not install it again.',
                $undone => 'Saved as an old record. That record had confirmed the installation, so Milepost needs to check this computer again. Nothing was started.',
                default => 'Saved as an old record. Nothing was started.',
            }];
        }
        $pdo->commit();
        return $saved;
    } catch (BdMatchAnswersUnavailable) { $pdo->rollBack(); return ['err', 'Milepost could not read the earlier answers right now, so nothing was saved. Try again shortly.']; }
    catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        // The database refuses to put an installation back in question while a paid order holds the computer.
        if ($e instanceof PDOException && (int)($e->errorInfo[1] ?? 0) === 1644) {
            return ['err', 'A paid installation for this computer is not finished yet, so nothing was saved. Answer again when it is.'];
        }
        throw $e;
    }
}

/** The question both the install page and the computer page show. */
function bd_match_render_question(array $choices, array $agent, string $csrf, bool $toReview = false): void
{
    if ($choices === []) return;
    $name = (string)(($agent['display_name'] ?? '') ?: $agent['hostname']);
    ?>
    <section class="bd-package" data-bd-match>
      <h3>Is this the same computer?</h3>
      <p>Bitdefender lists <?= count($choices) === 1 ? 'a computer' : count($choices) . ' computers' ?> that may be <?= e($name) ?>. Check before you answer. An answer starts nothing and can be changed.</p>
      <p class="muted small">"It is this computer" means Bitdefender is already on it, and Milepost will not install it again. "It is an old record" means Milepost ignores that record.</p>
      <?php foreach ($choices as $choice): ?>
        <form method="post" action="agent.php?id=<?= (int)$agent['id'] ?>" class="cp-gap-8">
          <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
          <?php if ($toReview): ?><input type="hidden" name="return" value="review"><?php endif; ?>
          <input type="hidden" name="action" value="bitdefender_match_answer">
          <input type="hidden" name="endpoint_ref" value="<?= e($choice['endpoint_ref']) ?>">
          <p><strong><?= e($choice['name']) ?></strong><?= $choice['fqdn'] === '' ? '' : ' (' . e($choice['fqdn']) . ')' ?><br>
            Last seen by Bitdefender: <?= e(mp_bd_workspace_time($choice['last_seen_at'])) ?>.
            <?php if ($choice['answer'] !== null): ?>Your team answered: <strong><?= $choice['answer'] === 'same_computer' ? 'this computer' : 'an old record' ?></strong>.<?php endif; ?></p>
          <div class="row-actions">
            <?php if ($choice['answer'] !== 'same_computer'): ?><button class="btn-ghost" type="submit" name="decision" value="same_computer">It is this computer</button><?php endif; ?>
            <?php if ($choice['answer'] !== 'old_record'): ?><button class="btn-ghost" type="submit" name="decision" value="old_record">It is an old record</button><?php endif; ?>
          </div>
        </form>
      <?php endforeach; ?>
    </section>
    <?php
}
