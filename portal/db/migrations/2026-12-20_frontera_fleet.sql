-- Global (0,0), client (client,0), PC (0,agent). A PC restriction follows a transfer.
-- Approval and release pins live only in the protected deployment profile.
CREATE TABLE IF NOT EXISTS frontera_switches (
    tenant_id INT UNSIGNED NOT NULL,
    client_id INT UNSIGNED NOT NULL DEFAULT 0,
    agent_id INT UNSIGNED NOT NULL DEFAULT 0,
    disabled TINYINT UNSIGNED NOT NULL,
    revision BIGINT UNSIGNED NOT NULL,
    changed_by INT UNSIGNED NOT NULL,
    changed_at DATETIME NOT NULL,
    PRIMARY KEY (tenant_id,client_id,agent_id),
    CHECK (client_id = 0 OR agent_id = 0),
    CHECK (disabled IN (0,1))
) ENGINE=InnoDB;

-- No browser handle, credential, session cookie, input, image or proof is retained.
CREATE TABLE IF NOT EXISTS frontera_attempts (
    tenant_id INT UNSIGNED NOT NULL,
    client_id INT UNSIGNED NOT NULL,
    agent_id INT UNSIGNED NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    attempt_hash BINARY(32) NOT NULL,
    user_id INT UNSIGNED NOT NULL,
    staff_role VARCHAR(8) NOT NULL,
    subject VARCHAR(191) NOT NULL,
    session_version VARCHAR(41) NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    PRIMARY KEY (tenant_id,agent_id,attempt_hash),
    KEY recent_staff (tenant_id,user_id,created_at),
    KEY expiry (tenant_id,expires_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS frontera_offers (
    tenant_id INT UNSIGNED NOT NULL,
    installer_sha256 BINARY(32) NOT NULL,
    agent_id INT UNSIGNED NOT NULL,
    enrollment_generation BIGINT UNSIGNED NOT NULL,
    offered_at DATETIME NOT NULL,
    last_heartbeat DATETIME NOT NULL,
    installed_at DATETIME NULL,
    reported_at DATETIME NULL,
    PRIMARY KEY (tenant_id,installer_sha256,agent_id),
    KEY outstanding (tenant_id,installer_sha256,reported_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS frontera_offer_stops (
    tenant_id INT UNSIGNED NOT NULL,
    installer_sha256 BINARY(32) NOT NULL,
    agent_id INT UNSIGNED NOT NULL,
    reason VARCHAR(32) NOT NULL,
    stopped_at DATETIME NOT NULL,
    PRIMARY KEY (tenant_id,installer_sha256)
) ENGINE=InnoDB;

-- The opaque reference fits the existing presence checks. No credential value
-- or key is copied by the migration. Only the current envelope is retained.
CREATE TABLE IF NOT EXISTS rustdesk_windows_credentials (
    tenant_id INT UNSIGNED NOT NULL,
    agent_id INT UNSIGNED NOT NULL,
    envelope VARBINARY(600) NOT NULL,
    PRIMARY KEY (tenant_id,agent_id),
    CONSTRAINT fk_rustdesk_windows_agent FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Owned by the migration principal. Grant no DDL or direct DML on this table
-- to the web principal. Archive typed metadata only, independently of log pruning.
CREATE TABLE IF NOT EXISTS frontera_evidence (
    audit_id INT UNSIGNED NOT NULL,
    tenant_id INT UNSIGNED NOT NULL,
    user_id INT UNSIGNED NULL,
    agent_id INT UNSIGNED NULL,
    action VARCHAR(64) NOT NULL,
    detail VARCHAR(512) NOT NULL,
    created_at DATETIME NOT NULL,
    PRIMARY KEY (audit_id),
    KEY actor_events (tenant_id,user_id,created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TRIGGER IF NOT EXISTS frontera_evidence_insert AFTER INSERT ON audit_log FOR EACH ROW
    INSERT INTO frontera_evidence (audit_id,tenant_id,user_id,agent_id,action,detail,created_at)
    SELECT NEW.id,NEW.tenant_id,NEW.user_id,NEW.agent_id,NEW.action,
           IF(LEFT(NEW.action,9)='frontera_',NEW.detail,''),NEW.created_at
     WHERE NEW.tenant_id IS NOT NULL AND (LEFT(NEW.action,9)='frontera_' OR NEW.action='remote_open');
