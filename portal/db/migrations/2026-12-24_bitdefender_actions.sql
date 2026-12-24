/* Additive and repeatable. One new table: every change someone asked Bitdefender for through Milepost, such as
   cutting a computer off the network. No existing row, column, trigger or feature switch changes.

   The row is written before anything is sent, so an answer that got lost can still be asked for (idempotency_key).
   state: sending, running (Bitdefender has it), done (Bitdefender says it is so), failed (sent, but it did not happen),
   refused (nothing was sent), unknown. settled_at is set when nobody asks any more.
   client_id: whom it is about; the first of several, and none when an exclusion names no client Milepost knows.
   open_key holds the kind of change and its computer or rule while it is sent or running: the same one is not asked for twice.
   held_at, ended_at: for a computer that was cut off, when Bitdefender last said that it still is, and since when it is not.
   No installer link, key or provider error text is stored. */
SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE TABLE IF NOT EXISTS bitdefender_actions (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
 tenant_id INT UNSIGNED NOT NULL,
 client_id INT UNSIGNED NULL,
 agent_id INT UNSIGNED NULL,
 customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 kind VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 subject VARCHAR(255) NOT NULL,
 target_ref VARCHAR(40) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 request_json TEXT NOT NULL,
 idempotency_key CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 action_ref VARCHAR(40) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 open_key VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NULL,
 state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 reason VARCHAR(40) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 result_json TEXT NULL,
 requested_by INT UNSIGNED NULL,
 requested_name VARCHAR(190) NOT NULL,
 created_at DATETIME NOT NULL,
 checked_at DATETIME NULL,
 settled_at DATETIME NULL,
 held_at DATETIME NULL,
 ended_at DATETIME NULL,
 mailed_at DATETIME NULL,
 mail_claimed_at DATETIME NULL,
 mail_tries TINYINT UNSIGNED NOT NULL DEFAULT 0,
 PRIMARY KEY (id),
 UNIQUE KEY uq_bd_actions_key (idempotency_key),
 UNIQUE KEY uq_bd_actions_open (tenant_id, open_key),
 KEY idx_bd_actions_agent (tenant_id, agent_id, id),
 KEY idx_bd_actions_mail (tenant_id, mailed_at, id),
 CONSTRAINT fk_bd_actions_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
 CONSTRAINT fk_bd_actions_client FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE,
 CONSTRAINT fk_bd_actions_agent FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE SET NULL,
 CONSTRAINT fk_bd_actions_user FOREIGN KEY (requested_by) REFERENCES users(id) ON DELETE SET NULL,
 CONSTRAINT ck_bd_actions_state CHECK (state IN ('sending','running','done','failed','refused','unknown'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
