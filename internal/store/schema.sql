PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS service_configs (
 service_name TEXT PRIMARY KEY,
 status TEXT NOT NULL CHECK (status IN ('LEARNING','ACTIVE')),
 yaml_config TEXT,
 version INTEGER NOT NULL DEFAULT 0,
 updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS learning_runs (
 run_id TEXT PRIMARY KEY,
 service_name TEXT NOT NULL,
 callback_secret TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'queued',
 created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS learning_run_service ON learning_runs(service_name,status);
CREATE TABLE IF NOT EXISTS processed_callbacks (
 event_id TEXT PRIMARY KEY,
 received_at INTEGER NOT NULL
);
