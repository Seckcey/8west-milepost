/* Additive and repeatable. One new table: a person asked Westy to investigate one Bitdefender threat
   on one computer. No existing row, column, trigger or feature switch changes.

   threat holds what Bitdefender and Milepost know about the threat. An attacker may have written it,
   and late is an answer of the AI that came after its minute and waits for the next one. No other
   column has such text, and both exist only while the investigation is open: the statement that
   closes the row (open_key becomes NULL) also deletes them, and ck_westy_threat_copy refuses a
   closed row that still has one.

   open_key is "<client>:<incident>" while the investigation is open, so one threat has at most one.

   A deleted client leaves the row (client_id becomes NULL, as in agents). Deleting it would leave its
   session behind without the rule that a threat investigation may only look. */
SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE TABLE IF NOT EXISTS westy_threat_diagnoses (
 id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 tenant_id INT UNSIGNED NOT NULL,
 client_id INT UNSIGNED NULL,
 agent_id INT UNSIGNED NOT NULL,
 user_id INT UNSIGNED NULL,
 incident_ref CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 incident_number BIGINT UNSIGNED NULL,
 severity VARCHAR(12) CHARACTER SET ascii NOT NULL DEFAULT '',
 open_key VARCHAR(48) CHARACTER SET ascii COLLATE ascii_bin NULL,
 state VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'waiting',
 reason VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 session_id INT UNSIGNED NULL,
 threat MEDIUMTEXT NULL,
 late MEDIUMTEXT NULL,
 matched_job_id INT UNSIGNED NULL,
 tries TINYINT UNSIGNED NOT NULL DEFAULT 0,
 next_at DATETIME NULL,
 mail_state VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 mail_tries TINYINT UNSIGNED NOT NULL DEFAULT 0,
 mail_at DATETIME NULL,
 created_at DATETIME NOT NULL,
 started_at DATETIME NULL,
 finished_at DATETIME NULL,
 UNIQUE KEY uq_westy_threat_open (tenant_id, open_key),
 UNIQUE KEY uq_westy_threat_session (session_id),
 KEY idx_westy_threat_incident (tenant_id, client_id, incident_ref, id),
 KEY idx_westy_threat_state (tenant_id, state, mail_state),
 KEY idx_westy_threat_client (client_id),
 KEY idx_westy_threat_agent (agent_id),
 KEY idx_westy_threat_user (user_id),
 CONSTRAINT fk_westy_threat_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
 CONSTRAINT fk_westy_threat_client FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE SET NULL,
 CONSTRAINT fk_westy_threat_agent FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE CASCADE,
 CONSTRAINT fk_westy_threat_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
 CONSTRAINT fk_westy_threat_session FOREIGN KEY (session_id) REFERENCES westy_diag_sessions(id) ON DELETE SET NULL,
 CONSTRAINT ck_westy_threat_state CHECK (state IN ('waiting','working','done','stopped','failed')),
 CONSTRAINT ck_westy_threat_mail CHECK (mail_state IN ('','pending','sending','sent','failed','unknown','no_address')),
 CONSTRAINT ck_westy_threat_copy CHECK ((threat IS NULL AND late IS NULL) OR open_key IS NOT NULL),
 CONSTRAINT ck_westy_threat_open CHECK ((state IN ('waiting','working')) = (open_key IS NOT NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
