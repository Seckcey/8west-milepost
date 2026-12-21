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
    last_verified_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    PRIMARY KEY (tenant_id,agent_id,attempt_hash),
    KEY recent_staff (tenant_id,user_id,created_at),
    KEY inactive (tenant_id,last_verified_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS frontera_offers (
    tenant_id INT UNSIGNED NOT NULL,
    installer_sha256 BINARY(32) NOT NULL,
    agent_id INT UNSIGNED NOT NULL,
    enrollment_generation BIGINT UNSIGNED NOT NULL,
    offered_at DATETIME NOT NULL,
    last_heartbeat DATETIME NOT NULL,
    observed_since DATETIME NOT NULL,
    suspect_count TINYINT UNSIGNED NOT NULL DEFAULT 0,
    installed_at DATETIME NULL,
    reported_at DATETIME NULL,
    failed_at DATETIME NULL,
    PRIMARY KEY (tenant_id,installer_sha256,agent_id),
    KEY suspect (tenant_id,installer_sha256,suspect_count,last_heartbeat)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS frontera_offer_stops (
    tenant_id INT UNSIGNED NOT NULL,
    installer_sha256 BINARY(32) NOT NULL,
    agent_id INT UNSIGNED NOT NULL,
    reason VARCHAR(32) NOT NULL,
    stopped_at DATETIME NOT NULL,
    PRIMARY KEY (tenant_id,installer_sha256)
) ENGINE=InnoDB;

-- Only the most recent authenticated console availability. Never used to grant access.
CREATE TABLE IF NOT EXISTS frontera_health (
    tenant_id INT UNSIGNED NOT NULL,
    agent_id INT UNSIGNED NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    available TINYINT UNSIGNED NOT NULL,
    polled_at DATETIME NOT NULL,
    PRIMARY KEY (tenant_id,agent_id)
) ENGINE=InnoDB;
