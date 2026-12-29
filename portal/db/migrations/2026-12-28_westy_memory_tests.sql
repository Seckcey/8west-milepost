/* Additive and repeatable. One new table: a Windows memory test that a person approved for Westy, until its result is on
   the case. No existing row, column, trigger or feature switch changes.

   step     sending   the approved script is on its way to the computer
            checking  the computer gave no usable answer; Milepost asks it whether the test is set
            waiting   the test is set for the next restart
            canceling Milepost is taking that setting away; cancel_for says why
            reading   the computer has restarted; Milepost looks for the result
            ended     outcome says how
   open_key is the computer's id until the row ends, so a computer has at most one test at a time.
   set_at, event_at are by the computer's own clock, because Windows' events are compared with it. All other times are ours.
   told_at is when the case got the result. case_id is the alert case (westy_alert_workflows), if the session has one; on purpose
   there is no foreign key to it. */
SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE TABLE IF NOT EXISTS westy_memory_tests (
 id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 tenant_id INT UNSIGNED NOT NULL,
 client_id INT UNSIGNED NULL,
 agent_id INT UNSIGNED NOT NULL,
 session_id INT UNSIGNED NULL,
 case_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
 approved_by INT UNSIGNED NULL,
 step VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'sending',
 cancel_for VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 canceled_by INT UNSIGNED NULL,
 outcome VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 reason VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 job_id INT UNSIGNED NULL,
 set_at DATETIME NULL,
 looked_at DATETIME NULL,
 looks SMALLINT UNSIGNED NOT NULL DEFAULT 0,
 restarted_at DATETIME NULL,
 signed_in_at DATETIME NULL,
 event_id SMALLINT UNSIGNED NULL,
 event_at DATETIME NULL,
 open_key VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NULL,
 cancel_at DATETIME NULL,
 next_at DATETIME NULL,
 told_at DATETIME NULL,
 mail_state VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 mail_tries TINYINT UNSIGNED NOT NULL DEFAULT 0,
 mail_at DATETIME NULL,
 created_at DATETIME NOT NULL,
 ended_at DATETIME NULL,
 UNIQUE KEY uq_westy_memory_open (tenant_id, open_key),
 KEY idx_westy_memory_due (tenant_id, next_at, id),
 KEY idx_westy_memory_session (session_id, id),
 KEY idx_westy_memory_agent (agent_id, id),
 KEY idx_westy_memory_client (client_id),
 KEY idx_westy_memory_approver (approved_by),
 KEY idx_westy_memory_canceler (canceled_by),
 CONSTRAINT fk_westy_memory_tests_tenant_id FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
 CONSTRAINT fk_westy_memory_tests_client_id FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE SET NULL,
 CONSTRAINT fk_westy_memory_tests_agent_id FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE CASCADE,
 CONSTRAINT fk_westy_memory_tests_session_id FOREIGN KEY (session_id) REFERENCES westy_diag_sessions(id) ON DELETE SET NULL,
 CONSTRAINT fk_westy_memory_tests_approved_by FOREIGN KEY (approved_by) REFERENCES users(id) ON DELETE SET NULL,
 CONSTRAINT fk_westy_memory_tests_canceled_by FOREIGN KEY (canceled_by) REFERENCES users(id) ON DELETE SET NULL,
 CONSTRAINT ck_westy_memory_step CHECK (step IN ('sending','checking','waiting','canceling','reading','ended')),
 CONSTRAINT ck_westy_memory_mail CHECK (mail_state IN ('','pending','sending','sent','failed','unknown','no_address')),
 CONSTRAINT ck_westy_memory_open CHECK ((step = 'ended') = (open_key IS NULL)),
 CONSTRAINT ck_westy_memory_outcome CHECK ((step = 'ended') = (outcome <> ''))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
