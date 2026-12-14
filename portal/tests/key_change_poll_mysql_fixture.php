<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || !isset($p, $schema, $root)) exit(2);
// Empty automation joins for unlinked jobs in the normal poll and refusal paths.
$p->exec('ALTER TABLE agents ADD site_id INT NULL, ADD group_id INT NULL, ADD policy_etag VARCHAR(64) NULL');
$p->exec('CREATE TABLE automations(id INT PRIMARY KEY,tenant_id INT,is_enabled INT,match_severity VARCHAR(20),scope_type VARCHAR(20),scope_id INT)');
$p->exec('CREATE TABLE automation_runs(id INT PRIMARY KEY,automation_id INT,agent_id INT,job_id INT,alert_id INT)');
$p->exec('CREATE TABLE automation_v2_policies(automation_id INT PRIMARY KEY)');
$p->exec('CREATE TABLE alerts(id INT PRIMARY KEY,agent_id INT,status VARCHAR(20),rule_key VARCHAR(50),metric_key VARCHAR(50),instance VARCHAR(50),severity VARCHAR(20))');
$p->exec('CREATE TABLE automation_run_outcomes(automation_run_id INT PRIMARY KEY,outcome_state VARCHAR(30),created_at DATETIME,approval_fingerprint CHAR(64),trigger_rule_key VARCHAR(50),trigger_metric_key VARCHAR(50),trigger_instance VARCHAR(50),verification_timeout_min INT)');
