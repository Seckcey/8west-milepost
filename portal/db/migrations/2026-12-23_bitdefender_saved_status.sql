/* Additive and repeatable. Two new tables so that the Protection pages open without waiting for
   Bitdefender. No existing row, column, trigger or feature switch changes. Everything here can be
   deleted at any time: it is read again from Bitdefender and from the computers' own software lists.

   bitdefender_saved_status: the last answer to one question (kind) about the account (scope 0) or one
   client, when it was asked, and, apart from it, the last failed attempt. Nothing in it may start or
   approve an installation. No installer link, key, provider id or provider error text is stored.

   bitdefender_saved_software: which antivirus products a computer's software list names. */
SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE TABLE IF NOT EXISTS bitdefender_saved_status (
 tenant_id INT UNSIGNED NOT NULL,
 scope_id INT UNSIGNED NOT NULL,
 kind VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 client_id INT UNSIGNED NULL,
 customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 source_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'none',
 company_ref VARCHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 payload MEDIUMTEXT NULL,
 checked_at DATETIME NULL,
 failed_at DATETIME NULL,
 failure_code VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 failures SMALLINT UNSIGNED NOT NULL DEFAULT 0,
 refresh_owner CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
 refresh_started_at DATETIME NULL,
 attempted_at DATETIME NULL,
 due_at DATETIME NULL,
 PRIMARY KEY (tenant_id, scope_id, kind),
 KEY idx_bd_saved_status_client (client_id),
 CONSTRAINT fk_bd_saved_status_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
 CONSTRAINT fk_bd_saved_status_client FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE,
 CONSTRAINT ck_bd_saved_status_state CHECK (state IN ('none','ok','not_connected'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS bitdefender_saved_software (
 tenant_id INT UNSIGNED NOT NULL,
 agent_id INT UNSIGNED NOT NULL,
 inventory_at DATETIME NOT NULL,
 rules CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 list_state VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 products VARCHAR(2000) NOT NULL,
 PRIMARY KEY (tenant_id, agent_id),
 KEY idx_bd_saved_software_agent (agent_id),
 CONSTRAINT fk_bd_saved_software_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
 CONSTRAINT fk_bd_saved_software_agent FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE CASCADE,
 CONSTRAINT ck_bd_saved_software_list CHECK (list_state IN ('missing','empty','listed'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
