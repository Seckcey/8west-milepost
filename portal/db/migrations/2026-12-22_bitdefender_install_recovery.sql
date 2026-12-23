/* Additive and repeatable. Three new tables for recovering interrupted Bitdefender installations, two
   guards on bitdefender_deployments and one on its history. No existing row, column, trigger or feature
   switch changes. No private installer link, ticket, provider text or credential is ever stored here.

   bitdefender_install_exchanges: one row per deployment, created on first use. It holds the wait
   between attempts to check a queued installation, the one owner of the installer link request, and
   when the background check last looked at the deployment.

   bitdefender_match_decisions: what a person answered about one Bitdefender record that has this
   computer's name: the same computer, or an old record.

   bitdefender_match_reviews: the computer name, answers and record owners an approval was given with. An
   installation that starts later than its approval (included protection and replacements) is compared
   with them, and so is the name a computer has when Bitdefender's evidence is checked. */
SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE TABLE IF NOT EXISTS bitdefender_install_exchanges (
 tenant_id INT UNSIGNED NOT NULL,
 deployment_id BIGINT UNSIGNED NOT NULL,
 claim_failures SMALLINT UNSIGNED NOT NULL DEFAULT 0,
 claim_retry_at DATETIME NULL,
 claim_reason VARCHAR(80) NOT NULL DEFAULT '',
 claimed_at DATETIME NULL,
 phase VARCHAR(16) NOT NULL DEFAULT 'idle',
 workflow VARCHAR(32) NOT NULL DEFAULT '',
 actor_role VARCHAR(16) NOT NULL DEFAULT '',
 exchange_owner CHAR(32) NULL,
 reserved_at DATETIME NULL,
 contacted_at DATETIME NULL,
 settled_at DATETIME NULL,
 checked_at DATETIME NULL,
 created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
 PRIMARY KEY (tenant_id, deployment_id),
 CONSTRAINT fk_bd_install_exchange_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_bd_install_exchange_deployment FOREIGN KEY (deployment_id) REFERENCES bitdefender_deployments(id) ON DELETE RESTRICT,
 CONSTRAINT ck_bd_install_exchange_phase CHECK (phase IN ('idle','reserved','contacted','delivered','settled'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS bitdefender_match_decisions (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
 tenant_id INT UNSIGNED NOT NULL,
 agent_id INT UNSIGNED NOT NULL,
 client_id INT UNSIGNED NOT NULL,
 company_ref VARCHAR(36) NOT NULL,
 endpoint_ref VARCHAR(35) NOT NULL,
 decision VARCHAR(16) NOT NULL,
 decided_by INT UNSIGNED NULL,
 decided_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY (id),
 UNIQUE KEY uq_bd_match_decision (tenant_id, agent_id, company_ref, endpoint_ref),
 KEY idx_bd_match_decision_endpoint (tenant_id, endpoint_ref),
 CONSTRAINT fk_bd_match_decision_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_bd_match_decision_agent FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE CASCADE,
 CONSTRAINT fk_bd_match_decision_client FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE,
 CONSTRAINT fk_bd_match_decision_user FOREIGN KEY (decided_by) REFERENCES users(id) ON DELETE SET NULL,
 CONSTRAINT ck_bd_match_decision CHECK (decision IN ('same_computer','old_record'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS bitdefender_match_reviews (
 tenant_id INT UNSIGNED NOT NULL,
 review_key VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 evidence MEDIUMTEXT NOT NULL,
 created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY (tenant_id, review_key),
 CONSTRAINT fk_bd_match_review_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

/* Code from before this change knows nothing about these answers. After a rollback it would link a
   rejected record by its name and call the computer protected, so the database refuses that link. A
   client's list and the account's list name the same record differently. On an installation without a
   client connection the rejected record can therefore not be recognised, and only a person's choice
   counts for a computer with a rejected record. A move to another client does not undo a rejection. */
DROP TRIGGER IF EXISTS bd_deployment_rejected_record;
DELIMITER $$
CREATE TRIGGER bd_deployment_rejected_record BEFORE UPDATE ON bitdefender_deployments FOR EACH ROW
BEGIN
  IF NEW.endpoint_ref IS NOT NULL AND NOT (NEW.endpoint_ref <=> OLD.endpoint_ref) AND EXISTS (
    SELECT 1 FROM bitdefender_match_decisions m
     WHERE m.tenant_id = NEW.tenant_id AND m.agent_id = NEW.agent_id AND m.decision = 'old_record'
       AND (m.endpoint_ref = NEW.endpoint_ref OR (NEW.idempotency_key NOT LIKE 'bdc-%' AND NEW.match_confidence <> 'confirmed'))) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Staff said this Bitdefender record is not this computer';
  END IF;
END$$

/* That code also ends an installation, which frees the computer, when the computer only said that the
   installer took too long, the link never came or it does not know, or when its report contradicts what
   it reported before. After a link was delivered an installer may be running, so the end holds only for
   a person's answer or a failure that fits the whole history. Anything else keeps the computer reserved.
   The rule is bd_deploy_failure_proven in portal/lib/bitdefender_deploy.php, so the code of this release
   never writes such a row itself. */
DROP TRIGGER IF EXISTS bd_deployment_unproven_failure$$
CREATE TRIGGER bd_deployment_unproven_failure BEFORE UPDATE ON bitdefender_deployments FOR EACH ROW
BEGIN
  DECLARE checked, finished, disputed INT DEFAULT 0;
  IF NEW.state IN ('failed','unknown','canceled') AND OLD.state NOT IN ('failed','unknown','canceled','succeeded')
    AND OLD.link_delivered_at IS NOT NULL AND NOT (NEW.state = 'failed' AND NEW.state_reason = 'staff_not_installed') THEN
    SELECT COALESCE(SUM(e.to_state IN ('verified','installing') OR e.reason_code = 'installer_timeout'), 0),
           COALESCE(SUM(e.to_state IN ('reboot_required','awaiting_enrollment')), 0),
           COALESCE(SUM(e.reason_code IN ('already_installed','report_conflict')), 0)
      INTO checked, finished, disputed
      FROM bitdefender_deployment_events e WHERE e.tenant_id = OLD.tenant_id AND e.deployment_id = OLD.id;
    SET checked = checked + (OLD.state IN ('verified','installing')),
        finished = finished + (OLD.state NOT IN ('delivered','downloading','verified','installing','pending_verification'));
    IF NOT (NEW.state = 'failed' AND finished = 0 AND disputed = 0
      AND (NEW.state_reason IN ('installer_exit_nonzero','prerequisite_missing','incompatible_security_software',
            'insufficient_disk_space','another_install_in_progress')
        OR (checked = 0 AND NEW.state_reason IN ('download_failed','download_too_large','signature_untrusted_or_invalid','signer_not_allowed')))) THEN
      SET NEW.state = 'pending_verification', NEW.state_reason = CASE
        WHEN NEW.state_reason = '' THEN 'result_missing'
        WHEN NEW.state_reason IN ('installer_exit_nonzero','prerequisite_missing','incompatible_security_software','insufficient_disk_space',
          'another_install_in_progress','download_failed','download_too_large','signature_untrusted_or_invalid','signer_not_allowed') THEN 'report_conflict'
        WHEN NEW.state_reason IN ('link_unavailable','canceled') AND finished + disputed > 0 THEN 'report_conflict'
        WHEN NEW.state_reason = 'link_unavailable' THEN 'delivery_unconfirmed'
        ELSE NEW.state_reason END;
    END IF;
  END IF;
END$$

/* That code writes the state it asked for into the history. The history must say what really happened. */
DROP TRIGGER IF EXISTS bd_deployment_event_matches$$
CREATE TRIGGER bd_deployment_event_matches BEFORE INSERT ON bitdefender_deployment_events FOR EACH ROW
BEGIN
  DECLARE kept VARCHAR(80) DEFAULT NULL;
  IF NEW.to_state IN ('failed','unknown','canceled') THEN
    SET kept = (SELECT d.state_reason FROM bitdefender_deployments d
      WHERE d.tenant_id = NEW.tenant_id AND d.id = NEW.deployment_id AND d.state = 'pending_verification');
    IF kept IS NOT NULL THEN
      SET NEW.to_state = 'pending_verification', NEW.reason_code = kept;
    END IF;
  END IF;
END$$
DELIMITER ;
