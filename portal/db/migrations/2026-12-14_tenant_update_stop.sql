-- A partial run can resume without changing existing settings.
SET SESSION lock_wait_timeout=60;
DROP PROCEDURE IF EXISTS mp_add_tenant_update_stop;
DELIMITER $$
CREATE PROCEDURE mp_add_tenant_update_stop()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()
        AND TABLE_NAME='tenant_settings' AND COLUMN_NAME='updates_stopped_at') THEN
        ALTER TABLE tenant_settings ADD COLUMN updates_stopped_at DATETIME NULL, ALGORITHM=INSTANT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()
        AND TABLE_NAME='tenant_settings' AND COLUMN_NAME='updates_stopped_by') THEN
        ALTER TABLE tenant_settings ADD COLUMN updates_stopped_by INT UNSIGNED NULL, ALGORITHM=INSTANT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()
        AND TABLE_NAME='tenant_settings' AND COLUMN_NAME='patch_blocked_kbs') THEN
        ALTER TABLE tenant_settings ADD COLUMN patch_blocked_kbs TEXT NULL, ALGORITHM=INSTANT;
    END IF;
    IF (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()
        AND TABLE_NAME='tenant_settings' AND IS_NULLABLE='YES' AND COLUMN_DEFAULT IS NULL AND EXTRA=''
        AND ((COLUMN_NAME='updates_stopped_at' AND COLUMN_TYPE='datetime')
          OR (COLUMN_NAME='updates_stopped_by' AND COLUMN_TYPE IN ('int unsigned','int(10) unsigned'))
          OR (COLUMN_NAME='patch_blocked_kbs' AND COLUMN_TYPE='text'))) <> 3 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Unexpected tenant_settings column definition';
    END IF;
END$$
DELIMITER ;
CALL mp_add_tenant_update_stop();
DROP PROCEDURE mp_add_tenant_update_stop;
