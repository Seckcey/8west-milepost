/* Additive and repeatable. One nullable column at the end of jobs, metadata only: no row is read or
   rewritten. launch says how the Agent started a PowerShell job, {way, file, pid, at, why}, as
   lib/jobs.php mp_job_launch() checked it. It stays NULL for every earlier job, for every other kind
   of job and for Agents that don't report it. The portal works before and after this file. */
SET NAMES utf8mb4;
SET time_zone = '+00:00';
SET SESSION lock_wait_timeout=60;
DROP PROCEDURE IF EXISTS mp_add_job_launch;
DELIMITER $$
CREATE PROCEDURE mp_add_job_launch()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='jobs' AND COLUMN_NAME='launch') THEN
        ALTER TABLE jobs ADD COLUMN launch JSON NULL, ALGORITHM=INSTANT;
    ELSEIF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='jobs' AND COLUMN_NAME='launch'
          AND DATA_TYPE='json' AND IS_NULLABLE='YES' AND COLUMN_DEFAULT IS NULL AND EXTRA='') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Unexpected jobs.launch definition';
    END IF;
END$$
DELIMITER ;
CALL mp_add_job_launch();
DROP PROCEDURE mp_add_job_launch;
