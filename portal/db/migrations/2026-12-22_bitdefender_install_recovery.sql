/* Additive and repeatable. Two new tables for recovering interrupted Bitdefender installations and
   two guards on bitdefender_deployments. No existing row, column, trigger or feature switch changes.
   No private installer link, ticket, provider text or credential is ever stored here.

   bitdefender_install_exchanges: one row per deployment, created on first use. It holds the wait
   between attempts to check a queued installation, the one owner of the installer link request, and
   when the background check last looked at the deployment.

   bitdefender_match_decisions: what a person answered about one Bitdefender record that has this
   computer's name: the same computer, or an old record. */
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

/* Code from before this change knows nothing about these answers. After a rollback it would link a
   rejected record by its name and call the computer protected, so the database refuses that link. */
DROP TRIGGER IF EXISTS bd_deployment_rejected_record;
DELIMITER $$
CREATE TRIGGER bd_deployment_rejected_record BEFORE UPDATE ON bitdefender_deployments FOR EACH ROW
BEGIN
  IF NEW.endpoint_ref IS NOT NULL AND NOT (NEW.endpoint_ref <=> OLD.endpoint_ref) AND EXISTS (
    SELECT 1 FROM bitdefender_match_decisions m JOIN agents a ON a.id = m.agent_id AND a.client_id = m.client_id
     WHERE m.tenant_id = NEW.tenant_id AND m.agent_id = NEW.agent_id AND m.endpoint_ref = NEW.endpoint_ref AND m.decision = 'old_record') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Staff said this Bitdefender record is not this computer';
  END IF;
END$$

/* That code also calls an installation failed, which frees the computer, when the computer only said that
   the installer took too long, the link never came or it does not know. After a link was delivered an
   installer may be running, so failed holds only for an outcome that rules that out. Anything else keeps
   the computer reserved. The code of this release never writes such a row itself. */
DROP TRIGGER IF EXISTS bd_deployment_unproven_failure$$
CREATE TRIGGER bd_deployment_unproven_failure BEFORE UPDATE ON bitdefender_deployments FOR EACH ROW
BEGIN
  IF NEW.state IN ('failed','unknown') AND OLD.state NOT IN ('failed','unknown','canceled','succeeded') AND OLD.link_delivered_at IS NOT NULL
    AND NEW.state_reason NOT IN ('download_failed','download_too_large','signature_untrusted_or_invalid','signer_not_allowed',
      'installer_exit_nonzero','prerequisite_missing','incompatible_security_software','insufficient_disk_space',
      'another_install_in_progress','staff_not_installed') THEN
    SET NEW.state = 'pending_verification';
  END IF;
END$$
DELIMITER ;
