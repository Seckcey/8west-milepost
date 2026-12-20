-- Append only. Existing edit kinds keep their ordinals and all saved edits stay in place.
SET SESSION lock_wait_timeout=60;
DROP PROCEDURE IF EXISTS mp_network_map_designer;
DELIMITER $$
CREATE PROCEDURE mp_network_map_designer()
BEGIN
    DECLARE kinds VARCHAR(512);
    SELECT COLUMN_TYPE INTO kinds FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='network_map_edits'
          AND COLUMN_NAME='edit_kind' AND IS_NULLABLE='NO';
    IF kinds = 'enum(''node_position'',''node_label'',''node_type'',''node_hidden'',''link_decision'',''manual_link'',''layout_lock'',''reviewed'')' THEN
        ALTER TABLE network_map_edits MODIFY COLUMN edit_kind
            ENUM('node_position','node_label','node_type','node_hidden','link_decision',
                 'manual_link','layout_lock','reviewed','manual_node','link_media') NOT NULL;
    ELSEIF kinds IS NULL OR kinds <> 'enum(''node_position'',''node_label'',''node_type'',''node_hidden'',''link_decision'',''manual_link'',''layout_lock'',''reviewed'',''manual_node'',''link_media'')' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Unexpected network_map_edits.edit_kind definition';
    END IF;
END$$
DELIMITER ;
CALL mp_network_map_designer();
DROP PROCEDURE mp_network_map_designer;
