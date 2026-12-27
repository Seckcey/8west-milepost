-- 8 West IT RMM — MySQL schema (HostGator / cPanel compatible: MySQL 5.7+ / MariaDB)
-- Create the database in cPanel first, then import this file via phpMyAdmin.

SET NAMES utf8mb4;
SET time_zone = '+00:00';

-- --------------------------------------------------------
-- Portal users (you and any techs who log into the dashboard)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
  id            INT UNSIGNED NOT NULL AUTO_INCREMENT,
  username      VARCHAR(64)  NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  full_name     VARCHAR(128) NOT NULL DEFAULT '',
  -- Self-service password reset + suite SSO address sync
  -- (migration 2026-07-22_user_email.sql; previously missing here — drift fix).
  email         VARCHAR(190) NOT NULL DEFAULT '',
  role          ENUM('admin','tech') NOT NULL DEFAULT 'admin',
  is_active     TINYINT(1)   NOT NULL DEFAULT 1,
  created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_login_at DATETIME     NULL,
  -- Immutable 8 West ID subject (migration 2026-08-02_user_suite_subject.sql).
  -- The suite identifies a person by this, never by email: an address
  -- changes, sub does not. NULL until the account first arrives through
  -- 8 West ID.
  suite_subject VARCHAR(64)  NULL DEFAULT NULL,
  -- Westy diagnostics permission level (Phase 6.3, migration
  -- 2026-09-02_westy_diagnostics.sql). 'ask' is the fail-closed default: Westy
  -- asks before every probe until the user deliberately relaxes it.
  westy_permission ENUM('ask','auto','yolo') NOT NULL DEFAULT 'ask',
  PRIMARY KEY (id),
  UNIQUE KEY uq_users_username (username),
  UNIQUE KEY uq_users_suite_subject (suite_subject)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- Clients (the businesses you support)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS clients (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
  name        VARCHAR(128) NOT NULL,
  notes       TEXT NULL,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_clients_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- Enrollment keys — pre-shared secrets baked into an agent MSI.
-- An agent presents this once to enroll and receives its own token.
--
-- Phase 1D (immutable enrollment delivery) requires NO schema change: it reuses this table as-is.
-- The signed deployment-share token and short-lived install ticket carry only this row's id (never
-- the raw key_value); is_active + expires_at remain the authoritative revocation/expiry controls;
-- use_count is still incremented only by api/enroll.php on actual enrollment.
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS enrollment_keys (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
  client_id   INT UNSIGNED NULL,
  label       VARCHAR(128) NOT NULL DEFAULT '',
  site            VARCHAR(128) NOT NULL DEFAULT '',  -- sub-group under the client
  name_prefix     VARCHAR(32)  NOT NULL DEFAULT '',  -- optional prefix for enrolled computer names
  tags            VARCHAR(255) NOT NULL DEFAULT '',  -- comma-separated tags applied at deploy
  bundle_rustdesk TINYINT(1)   NOT NULL DEFAULT 1,   -- 1 = serve the full (bundled) MSI template
  expires_at      DATETIME     NULL,                 -- deployment link auto-expires
  use_count       INT UNSIGNED NOT NULL DEFAULT 0,   -- how many agents enrolled with this key
  key_value   CHAR(64) NOT NULL,           -- random hex, given to the installer
  is_active   TINYINT(1) NOT NULL DEFAULT 1,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_enroll_key (key_value),
  KEY idx_enroll_client (client_id),
  CONSTRAINT fk_enroll_client FOREIGN KEY (client_id)
    REFERENCES clients(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- Ordinary enrollment refusals, before a tenant can be bound (2026-12-02).
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS enroll_refusals (
  agent_uid             CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  reason                VARCHAR(40) CHARACTER SET ascii NOT NULL,
  hostname              VARCHAR(128) NOT NULL,
  os_name               VARCHAR(128) NOT NULL,
  agent_version         VARCHAR(32) NOT NULL,
  last_ip               VARCHAR(45) CHARACTER SET ascii NOT NULL,
  first_seen_at         DATETIME NOT NULL,
  last_seen_at          DATETIME NOT NULL,
  refusal_count         INT UNSIGNED NOT NULL,
  last_audited_at       DATETIME NULL,
  burst_started_at      DATETIME NULL,
  burst_count           INT UNSIGNED NOT NULL DEFAULT 0,
  parked_at             DATETIME NULL,
  park_window_started_at DATETIME NULL,
  park_window_count     INT UNSIGNED NOT NULL DEFAULT 0,
  park_disabled         TINYINT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (agent_uid),
  KEY idx_enroll_refusals_ip_burst (last_ip, burst_started_at),
  KEY idx_enroll_refusals_seen (last_seen_at),
  CONSTRAINT ck_enroll_refusals_uid CHECK (agent_uid = LOWER(agent_uid))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- Agents (one row per enrolled computer)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS agents (
  id              INT UNSIGNED NOT NULL AUTO_INCREMENT,
  client_id       INT UNSIGNED NULL,
  site            VARCHAR(128) NOT NULL DEFAULT '',  -- inherited from the enrollment key
  tags            VARCHAR(255) NOT NULL DEFAULT '',  -- inherited from the enrollment key
  agent_uid       CHAR(36) NOT NULL,        -- GUID generated by the agent at install
  auth_token_hash CHAR(64) NOT NULL,        -- sha256 of the bearer token we issued
  enroll_key_id          INT UNSIGNED NULL,
  enroll_cred_kind       VARCHAR(8)  CHARACTER SET ascii NULL,
  enroll_cred_fp         CHAR(32)    CHARACTER SET ascii NULL,
  enroll_cred_auth_hash  CHAR(64)    CHARACTER SET ascii NULL,
  enroll_cred_at         DATETIME NULL,
  enroll_cred_offered_at DATETIME NULL,
  hostname        VARCHAR(128) NOT NULL DEFAULT '',
  display_name    VARCHAR(128) NOT NULL DEFAULT '',
  os_name         VARCHAR(128) NOT NULL DEFAULT '',
  os_version      VARCHAR(64)  NOT NULL DEFAULT '',
  last_user       VARCHAR(128) NOT NULL DEFAULT '',
  public_ip       VARCHAR(45)  NOT NULL DEFAULT '',
  local_ip        VARCHAR(45)  NOT NULL DEFAULT '',
  agent_version   VARCHAR(32)  NOT NULL DEFAULT '',
  rustdesk_id     VARCHAR(32)  NOT NULL DEFAULT '',  -- reported by agent for remote-in
  rustdesk_pass   VARCHAR(128) NOT NULL DEFAULT '',  -- permanent unattended password
  enrolled_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen_at    DATETIME NULL,
  heartbeat_secs  INT UNSIGNED NOT NULL DEFAULT 60,
  is_archived     TINYINT(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uq_agents_uid (agent_uid),
  KEY idx_agents_client (client_id),
  KEY idx_agents_lastseen (last_seen_at),
  CONSTRAINT fk_agents_client FOREIGN KEY (client_id)
    REFERENCES clients(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- Hardware/software inventory snapshots (latest JSON blob per agent)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS inventory (
  agent_id    INT UNSIGNED NOT NULL,
  data_json   MEDIUMTEXT NOT NULL,
  updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (agent_id),
  CONSTRAINT fk_inv_agent FOREIGN KEY (agent_id)
    REFERENCES agents(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- Jobs (commands queued for an agent to run; agent polls and reports back)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS jobs (
  id           INT UNSIGNED NOT NULL AUTO_INCREMENT,
  agent_id     INT UNSIGNED NOT NULL,
  created_by   INT UNSIGNED NULL,
  job_type     ENUM('powershell','cmd','restart','message','rustdesk_refresh',
                    'patch_scan','patch_install','patch_rollback',
                    'winget_scan','winget_install','rustdesk_update',
                    'lan_scan','wol_send','lan_deploy') NOT NULL DEFAULT 'powershell',
  payload      MEDIUMTEXT NOT NULL DEFAULT (''),
  status       ENUM('queued','running','done','error','expired') NOT NULL DEFAULT 'queued',
  exit_code    INT NULL,
  output       MEDIUMTEXT NULL,
  created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  picked_at    DATETIME NULL,
  finished_at  DATETIME NULL,
  -- Multi-computer scripts: nullable association; no FK on historical jobs.
  script_run_id INT UNSIGNED NULL,
  -- How the Agent started a PowerShell job: {way, file, pid, at, why}. NULL from older Agents.
  launch       JSON NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_jobs_script_run_agent (script_run_id, agent_id),
  KEY idx_jobs_script_run_status (script_run_id, status, picked_at, id),
  KEY idx_jobs_agent_status (agent_id, status),
  CONSTRAINT fk_jobs_agent FOREIGN KEY (agent_id)
    REFERENCES agents(id) ON DELETE CASCADE,
  CONSTRAINT fk_jobs_user FOREIGN KEY (created_by)
    REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- LAN discovery: hosts found by agent subnet scans (2026-07-23 migration
-- 2026-07-23_lan_discovery.sql). Upsert identity is application-side in
-- lib/lan.php: (client_id, mac) when known, else (client_id, ip).
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS lan_nodes (
  id               INT UNSIGNED NOT NULL AUTO_INCREMENT,
  client_id        INT UNSIGNED NULL,
  agent_id         INT UNSIGNED NOT NULL,
  ip               VARCHAR(45)  NOT NULL DEFAULT '',
  mac              VARCHAR(17)  NOT NULL DEFAULT '',
  hostname         VARCHAR(128) NOT NULL DEFAULT '',
  os_guess         VARCHAR(16)  NOT NULL DEFAULT '',
  open_ports       VARCHAR(64)  NOT NULL DEFAULT '',
  is_online        TINYINT(1)   NOT NULL DEFAULT 1,
  is_gateway       TINYINT(1)   NOT NULL DEFAULT 0,
  matched_agent_id INT UNSIGNED NULL,
  first_seen_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_lan_client_mac (client_id, mac),
  KEY idx_lan_client_ip  (client_id, ip),
  KEY idx_lan_agent (agent_id),
  KEY idx_lan_seen  (last_seen_at),
  CONSTRAINT fk_lan_client FOREIGN KEY (client_id)
    REFERENCES clients(id) ON DELETE SET NULL,
  CONSTRAINT fk_lan_agent FOREIGN KEY (agent_id)
    REFERENCES agents(id) ON DELETE CASCADE,
  CONSTRAINT fk_lan_matched FOREIGN KEY (matched_agent_id)
    REFERENCES agents(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- LAN push-deploy (PR 2): optional per-client deploy credentials. secret_enc is
-- AES-256-GCM (iv || tag || ciphertext) under an app_secret-derived key; raw
-- passwords are never stored and decryption happens ONLY into the lan_deploy
-- claim response (api/jobs.php). See migration 2026-07-23_lan_deploy.sql.
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS lan_deploy_creds (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
  client_id   INT UNSIGNED NOT NULL,
  label       VARCHAR(64)  NOT NULL DEFAULT '',
  username    VARCHAR(128) NOT NULL DEFAULT '',
  secret_enc  VARBINARY(512) NOT NULL,
  created_by  INT UNSIGNED NULL,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used_at DATETIME NULL,
  last_used_job_id INT UNSIGNED NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_lan_cred_client_label (client_id, label),
  CONSTRAINT fk_lan_cred_client FOREIGN KEY (client_id)
    REFERENCES clients(id) ON DELETE CASCADE,
  CONSTRAINT fk_lan_cred_user FOREIGN KEY (created_by)
    REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- Install over the network: target results and encrypted one-time accounts (2026-12-04).
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS lan_install_targets (
  id                INT UNSIGNED NOT NULL AUTO_INCREMENT,
  job_id            INT UNSIGNED NOT NULL,
  client_id         INT UNSIGNED NOT NULL,
  node_id           INT UNSIGNED NULL,
  ip                VARCHAR(15) NOT NULL,
  mac               VARCHAR(17) NULL,
  host_name         VARCHAR(255) NULL,
  state             ENUM('queued','checking','copying','starting','installing','installed','failed','skipped')
                    NOT NULL DEFAULT 'queued',
  reason_code       VARCHAR(40) NULL,
  detail            VARCHAR(200) NULL,
  msi_exit          INT NULL,
  cleanup           ENUM('none','done','left') NOT NULL DEFAULT 'none',
  started_at        DATETIME NULL,
  finished_at       DATETIME NULL,
  enrolled_agent_id INT UNSIGNED NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_lan_install_targets_job_ip (job_id, ip),
  KEY idx_lan_install_targets_client_ip_id (client_id, ip, id),
  CONSTRAINT fk_lan_install_targets_job_id FOREIGN KEY (job_id)
    REFERENCES jobs(id) ON DELETE CASCADE,
  CONSTRAINT fk_lan_install_targets_client_id FOREIGN KEY (client_id)
    REFERENCES clients(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS lan_install_job_secrets (
  job_id     INT UNSIGNED NOT NULL,
  username   VARCHAR(128) NOT NULL,
  secret_enc VARBINARY(512) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (job_id),
  CONSTRAINT fk_lan_install_job_secrets_job_id FOREIGN KEY (job_id)
    REFERENCES jobs(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- One-time job credentials belong in fresh installations alongside lan_install_job_secrets.
CREATE TABLE IF NOT EXISTS computer_rename_secrets (
    job_id     INT UNSIGNED NOT NULL,
    tenant_id  INT UNSIGNED NOT NULL,
    secret_enc VARBINARY(4096) NOT NULL,
    created_at DATETIME NOT NULL,
    PRIMARY KEY (job_id),
    KEY idx_computer_rename_secrets_expiry (tenant_id, created_at),
    CONSTRAINT fk_computer_rename_secrets_job_id FOREIGN KEY (job_id)
        REFERENCES jobs(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- Audit log (who did what)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
  id         INT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id    INT UNSIGNED NULL,
  agent_id   INT UNSIGNED NULL,
  action     VARCHAR(64) NOT NULL,
  detail     VARCHAR(512) NOT NULL DEFAULT '',
  ip         VARCHAR(45) NOT NULL DEFAULT '',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_audit_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- Westy remote diagnostics (Phase 6.3; migration 2026-09-02_westy_diagnostics.sql).
-- One session row per diagnostic loop (user × device × problem), and an
-- append-only probe ledger beneath it (hypothesis, exact script, its SHA-256
-- approval fingerprint, classifier verdict, decision, dispatched job).
--
-- This file predates the Phase 7 tenancy schema, so tenant_id here carries the
-- single-tenant DEFAULT 1 WITHOUT the FK to tenants(id) — that constraint is
-- created by the pinned migration, which runs after T-2 has created tenants.
-- sessions.user_id is nullable SET NULL so account deletion (users.php) keeps
-- working while the evidence row survives, mirroring jobs.created_by.
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS westy_diag_sessions (
  id                  INT UNSIGNED NOT NULL AUTO_INCREMENT,
  tenant_id           INT UNSIGNED NOT NULL DEFAULT 1,
  user_id             INT UNSIGNED NULL,
  agent_id            INT UNSIGNED NOT NULL,
  problem             TEXT         NOT NULL,
  status              ENUM('active','awaiting_approval','done','aborted','error') NOT NULL DEFAULT 'active',
  permission_snapshot CHAR(4)      NOT NULL DEFAULT 'ask',
  report              MEDIUMTEXT   NULL,          -- §4 step 3: the final plain-English report; set only on close 'done'
  created_at          DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  closed_at           DATETIME     NULL,
  PRIMARY KEY (id),
  KEY idx_westy_sessions_tenant (tenant_id),
  KEY idx_westy_sessions_user (user_id),
  KEY idx_westy_sessions_agent (agent_id),
  CONSTRAINT fk_westy_sessions_user   FOREIGN KEY (user_id)  REFERENCES users(id)  ON DELETE SET NULL,
  CONSTRAINT fk_westy_sessions_agent  FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS westy_diag_probes (
  id             INT UNSIGNED NOT NULL AUTO_INCREMENT,
  session_id     INT UNSIGNED NOT NULL,
  seq            INT UNSIGNED NOT NULL,
  hypothesis     VARCHAR(500)  NOT NULL DEFAULT '',
  explanation    VARCHAR(2000) NOT NULL DEFAULT '',  -- §4 step 2: the one-sentence rationale shown per probe and on the approval card
  script         MEDIUMTEXT    NOT NULL,
  script_sha256  CHAR(64)      NOT NULL,
  class          ENUM('read_only','mutating','unknown') NOT NULL DEFAULT 'unknown',
  decision       ENUM('auto','approved','denied','pending') NOT NULL DEFAULT 'pending',
  job_id         INT UNSIGNED NULL,
  result_excerpt TEXT          NULL,
  created_at     DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
  decided_at     DATETIME      NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_westy_probes_session_seq (session_id, seq),
  KEY idx_westy_probes_job (job_id),
  CONSTRAINT fk_westy_probes_session FOREIGN KEY (session_id) REFERENCES westy_diag_sessions(id) ON DELETE CASCADE,
  CONSTRAINT fk_westy_probes_job     FOREIGN KEY (job_id)     REFERENCES jobs(id)               ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- --------------------------------------------------------
-- Westy diagnostics follow-up Q&A (Phase 6.3b; migration
-- 2026-09-04_westy_diag_followups.sql). Append-only ledger of the technician's
-- verbatim question and Westy's bounded answer AFTER a session closes 'done'.
-- Answers are evidence-bound to the session's transcript — the follow-up
-- provider schema has no probe_script field, so a closed session never
-- re-opens the probe budget or the permission matrix.
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS westy_diag_followups (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
  session_id  INT UNSIGNED NOT NULL,
  seq         INT UNSIGNED NOT NULL,               -- 1..20 within the session (driver-enforced cap)
  question    TEXT         NOT NULL,
  answer      MEDIUMTEXT   NOT NULL,
  created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_westy_followups_session_seq (session_id, seq),
  CONSTRAINT fk_westy_followups_session FOREIGN KEY (session_id) REFERENCES westy_diag_sessions(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Multi-computer scripts need these existing prerequisite tables on fresh import.
-- Exact base CREATEs from 2026-08-10_phase7_t2_tenancy.sql and
-- 2026-07-03_phase4_scripts.sql. No seeds; historical migrations own extensions.
CREATE TABLE IF NOT EXISTS tenants (
  id         INT UNSIGNED NOT NULL AUTO_INCREMENT,
  slug       VARCHAR(64)  NOT NULL,                 /* = the 8west:tenant claim, verbatim (see header) */
  name       VARCHAR(128) NOT NULL,                 /* display name; same width as clients.name */
  status     ENUM('active','suspended','closed') NOT NULL DEFAULT 'active',  /* R3 lifecycle */
  created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_tenants_slug (slug)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS file_transfers (
  id               INT UNSIGNED NOT NULL AUTO_INCREMENT,
  tenant_id        INT UNSIGNED NOT NULL,
  agent_id         INT UNSIGNED NULL,
  requester_id     INT UNSIGNED NULL,
  direction        ENUM('push','pull') NOT NULL,
  state            ENUM('uploading','queued','delivering','receiving','ready','downloaded','done','failed','expired') NOT NULL,
  job_id           INT UNSIGNED NULL,
  file_name        VARCHAR(120) NOT NULL,
  remote_path      VARCHAR(240) NULL,
  file_bytes       INT UNSIGNED NULL,
  stored_bytes     INT UNSIGNED NOT NULL DEFAULT 0,
  last_chunk_bytes INT UNSIGNED NOT NULL DEFAULT 0,
  sha256           CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  storage_name     CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  reason_code      VARCHAR(40) NULL,
  created_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_progress_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  expires_at       DATETIME NOT NULL,
  finished_at      DATETIME NULL,
  downloaded_at    DATETIME NULL,
  purged_at        DATETIME NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_file_transfers_job (job_id),
  UNIQUE KEY uq_file_transfers_storage (tenant_id, storage_name),
  KEY idx_file_transfers_expiry (tenant_id, purged_at, expires_at, id),
  KEY idx_file_transfers_idle (tenant_id, state, last_progress_at, id),
  KEY idx_file_transfers_agent (tenant_id, agent_id, state),
  KEY idx_file_transfers_state (tenant_id, state),
  CONSTRAINT fk_file_transfers_tenant_id FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE RESTRICT,
  CONSTRAINT fk_file_transfers_agent_id FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE SET NULL,
  CONSTRAINT fk_file_transfers_requester_id FOREIGN KEY (requester_id) REFERENCES users(id) ON DELETE SET NULL,
  CONSTRAINT fk_file_transfers_job_id FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS scripts (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
  name        VARCHAR(160) NOT NULL,
  description VARCHAR(500) NOT NULL DEFAULT '',
  language    ENUM('powershell','cmd') NOT NULL DEFAULT 'powershell',
  body        MEDIUMTEXT   NOT NULL,
  version     INT UNSIGNED NOT NULL DEFAULT 1,     -- bumps on each save (simple change counter)
  run_count   INT UNSIGNED NOT NULL DEFAULT 0,     -- how many times it has been dispatched
  created_by  INT UNSIGNED NULL,
  created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_scripts_name (name),
  CONSTRAINT fk_scripts_user FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Multi-computer script runs (2026-11-15): storage only, no execution activation.
CREATE TABLE IF NOT EXISTS script_runs (
  id                    INT UNSIGNED NOT NULL AUTO_INCREMENT,
  tenant_id             INT UNSIGNED NOT NULL,
  created_by            INT UNSIGNED NULL,
  creator_snapshot_json JSON NOT NULL,
  request_key           CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  request_sha256        CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  retry_of_run_id        INT UNSIGNED NULL,
  script_id             INT UNSIGNED NULL,
  script_name           VARCHAR(160) NOT NULL,
  script_description    VARCHAR(500) NOT NULL,
  script_version        INT UNSIGNED NOT NULL,
  script_language       VARCHAR(16) NOT NULL,
  script_platform       VARCHAR(32) NOT NULL,
  script_risk           VARCHAR(16) NOT NULL,
  script_sha256         CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  approval_fingerprint  CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  approval_snapshot_json JSON NOT NULL,
  script_body           MEDIUMTEXT NOT NULL,
  selection_json        JSON NOT NULL,
  target_count          SMALLINT UNSIGNED NOT NULL,
  offline_policy        VARCHAR(16) NOT NULL,
  concurrency_limit     TINYINT UNSIGNED NOT NULL DEFAULT 10,
  phase                 VARCHAR(24) NOT NULL,
  pilot_agent_id        INT UNSIGNED NULL,
  expires_at            DATETIME NOT NULL,
  released_by           INT UNSIGNED NULL,
  released_at           DATETIME NULL,
  paused_at             DATETIME NULL,
  pause_reason          VARCHAR(32) NOT NULL DEFAULT '',
  review_epoch          INT UNSIGNED NOT NULL DEFAULT 1,
  resume_sample_floor   SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  admission_actor_id    INT UNSIGNED NULL,
  admission_actor_json  JSON NOT NULL,
  admission_revision    INT UNSIGNED NOT NULL DEFAULT 1,
  resumed_by            INT UNSIGNED NULL,
  resumed_at            DATETIME NULL,
  cancel_requested_by   INT UNSIGNED NULL,
  cancel_requested_at   DATETIME NULL,
  closed_at             DATETIME NULL,
  close_reason          VARCHAR(32) NOT NULL DEFAULT '',
  settled_at            DATETIME NULL,
  revision              INT UNSIGNED NOT NULL DEFAULT 1,
  created_at            DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at            DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                        ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_script_runs_id_tenant (id, tenant_id),
  UNIQUE KEY uq_script_runs_request (tenant_id, request_key),
  KEY idx_script_runs_due (tenant_id, closed_at, expires_at, id),
  KEY idx_script_runs_history (tenant_id, created_at, id),
  KEY idx_script_runs_retry (retry_of_run_id),
  KEY idx_script_runs_catalog (script_id, tenant_id, closed_at, id),
  CONSTRAINT fk_script_runs_tenant_id FOREIGN KEY (tenant_id)
    REFERENCES tenants(id) ON DELETE RESTRICT,
  CONSTRAINT fk_script_runs_created_by FOREIGN KEY (created_by)
    REFERENCES users(id) ON DELETE SET NULL,
  CONSTRAINT fk_script_runs_released_by FOREIGN KEY (released_by)
    REFERENCES users(id) ON DELETE SET NULL,
  CONSTRAINT fk_script_runs_resumed_by FOREIGN KEY (resumed_by)
    REFERENCES users(id) ON DELETE SET NULL,
  CONSTRAINT fk_script_runs_admission_actor FOREIGN KEY (admission_actor_id)
    REFERENCES users(id) ON DELETE SET NULL,
  CONSTRAINT fk_script_runs_cancel_requested_by FOREIGN KEY (cancel_requested_by)
    REFERENCES users(id) ON DELETE SET NULL,
  CONSTRAINT fk_script_runs_script_id FOREIGN KEY (script_id)
    REFERENCES scripts(id) ON DELETE SET NULL,
  CONSTRAINT fk_script_runs_retry_of_run_id FOREIGN KEY (retry_of_run_id)
    REFERENCES script_runs(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS script_run_targets (
  run_id                INT UNSIGNED NOT NULL,
  tenant_id             INT UNSIGNED NOT NULL,
  agent_id              INT UNSIGNED NOT NULL,
  client_id_snapshot    INT UNSIGNED NULL,
  site_id_snapshot      INT UNSIGNED NULL,
  group_id_snapshot     INT UNSIGNED NULL,
  agent_uid_snapshot    VARCHAR(128) NOT NULL,
  computer_name         VARCHAR(255) NOT NULL,
  client_name           VARCHAR(255) NOT NULL,
  credential_sha256     CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  state                 VARCHAR(24) NOT NULL DEFAULT 'pending',
  reason_code           VARCHAR(64) NOT NULL DEFAULT '',
  job_id                INT UNSIGNED NULL,
  job_status            VARCHAR(16) NULL,
  exit_code             INT NULL,
  sent_at               DATETIME NULL,
  slot_expires_at       DATETIME NULL,
  result_received_at    DATETIME NULL,
  result_sha256         CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  admission_actor_json  JSON NULL,
  admission_revision    INT UNSIGNED NULL,
  finished_at           DATETIME NULL,
  review_epoch          INT UNSIGNED NOT NULL DEFAULT 1,
  last_considered_at    DATETIME NULL,
  created_at            DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at            DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                        ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (run_id, agent_id),
  UNIQUE KEY uq_script_run_targets_job (job_id),
  KEY idx_script_run_targets_parent_tenant (run_id, tenant_id),
  KEY idx_script_run_targets_agent_state
    (agent_id, state, last_considered_at, run_id),
  KEY idx_script_run_targets_tenant_slot
    (tenant_id, state, slot_expires_at, run_id),
  KEY idx_script_run_targets_tenant_sent (tenant_id, sent_at, run_id),
  KEY idx_script_run_targets_run_state (run_id, state, review_epoch),
  CONSTRAINT fk_script_run_targets_run_id FOREIGN KEY (run_id, tenant_id)
    REFERENCES script_runs(id, tenant_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
