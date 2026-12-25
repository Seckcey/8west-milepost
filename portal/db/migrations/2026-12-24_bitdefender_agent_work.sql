/* Additive and repeatable. One new table: what our own Agent does around a change at Bitdefender. No existing row,
   column, trigger or feature switch changes.

   One row is one collection of Bitdefender's logs (prepare a folder, wait for Bitdefender, find the file, fetch it,
   delete the copy) or one check that Bitdefender is gone after an uninstall. While a row is open its open_key keeps a
   second one of the same kind for the same computer out. step_at is when the step began. action_id is the change at
   Bitdefender this belongs to (bitdefender_actions); on purpose there is no foreign key to it.
   The name and size of a log are stored, never what is in it. */
SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE TABLE IF NOT EXISTS bitdefender_agent_work (
 id INT UNSIGNED NOT NULL AUTO_INCREMENT,
 tenant_id INT UNSIGNED NOT NULL,
 client_id INT UNSIGNED NOT NULL,
 agent_id INT UNSIGNED NOT NULL,
 kind ENUM('logs','removal') NOT NULL,
 step VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 step_at DATETIME NOT NULL,
 reason VARCHAR(40) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 action_id BIGINT UNSIGNED NULL,
 job_id INT UNSIGNED NULL,
 transfer_id INT UNSIGNED NULL,
 file_name VARCHAR(255) NULL,
 file_bytes BIGINT UNSIGNED NULL,
 open_key VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NULL,
 requested_by INT UNSIGNED NULL,
 tries TINYINT UNSIGNED NOT NULL DEFAULT 0,
 created_at DATETIME NOT NULL,
 updated_at DATETIME NOT NULL,
 next_at DATETIME NOT NULL,
 ended_at DATETIME NULL,
 PRIMARY KEY (id),
 UNIQUE KEY uq_bd_agent_work_open (tenant_id, open_key),
 KEY idx_bd_agent_work_due (tenant_id, ended_at, next_at, id),
 KEY idx_bd_agent_work_latest (tenant_id, agent_id, kind, id),
 CONSTRAINT fk_bd_agent_work_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
 CONSTRAINT fk_bd_agent_work_client FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE,
 CONSTRAINT fk_bd_agent_work_agent FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE CASCADE,
 CONSTRAINT fk_bd_agent_work_user FOREIGN KEY (requested_by) REFERENCES users(id) ON DELETE SET NULL,
 CONSTRAINT ck_bd_agent_work_step CHECK ((kind = 'logs' AND step IN ('prepare','collect','find','fetch','clean','ready','too_big','failed'))
   OR (kind = 'removal' AND step IN ('check','removed','not_confirmed'))),
 CONSTRAINT ck_bd_agent_work_open CHECK ((ended_at IS NULL) = (open_key IS NOT NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
