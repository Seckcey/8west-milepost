-- Append only, preserving all historical job ordinals and the default.
SET NAMES utf8mb4;
SET time_zone = '+00:00';
SET SESSION lock_wait_timeout=60;
DROP PROCEDURE IF EXISTS mp_add_computer_rename;
DELIMITER $$
CREATE PROCEDURE mp_add_computer_rename()
BEGIN
    DECLARE existing_type VARCHAR(1024);
    DECLARE previous_type VARCHAR(1024) DEFAULT 'enum(''powershell'',''cmd'',''restart'',''message'',''rustdesk_refresh'',''patch_scan'',''patch_install'',''patch_rollback'',''winget_scan'',''winget_install'',''rustdesk_update'',''lan_scan'',''wol_send'',''lan_deploy'',''host_isolate'',''host_isolate_lift'',''bitdefender_install'',''linux_operation'',''macos_operation'',''lan_install'',''file_push'',''file_pull'')';
    SELECT COLUMN_TYPE INTO existing_type FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='jobs' AND COLUMN_NAME='job_type'
          AND IS_NULLABLE='NO' AND COLUMN_DEFAULT='powershell';
    IF existing_type = previous_type THEN
        ALTER TABLE jobs
          MODIFY COLUMN job_type ENUM('powershell','cmd','restart','message','rustdesk_refresh',
                              'patch_scan','patch_install','patch_rollback',
                              'winget_scan','winget_install','rustdesk_update',
                              'lan_scan','wol_send','lan_deploy','host_isolate','host_isolate_lift',
                              'bitdefender_install','linux_operation','macos_operation','lan_install',
                              'file_push','file_pull','computer_rename')
            NOT NULL DEFAULT 'powershell', ALGORITHM=INSTANT;
    ELSEIF existing_type IS NULL OR existing_type <> CONCAT(LEFT(previous_type, CHAR_LENGTH(previous_type)-1), ',''computer_rename'')') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Unexpected jobs.job_type definition';
    END IF;
END$$
DELIMITER ;
CALL mp_add_computer_rename();
DROP PROCEDURE mp_add_computer_rename;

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
