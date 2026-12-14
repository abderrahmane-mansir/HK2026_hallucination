-- Also applied idempotently by the gateway for existing Mission 2 volumes.
CREATE TABLE IF NOT EXISTS archive_queue (
 batch_id uuid PRIMARY KEY REFERENCES custody(batch_id),
 body bytea NOT NULL,
 manifest bytea NOT NULL,
 queued_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS evidence_index (
 batch_id uuid PRIMARY KEY REFERENCES custody(batch_id),
 leaves bytea NOT NULL,
 log_ids uuid[] NOT NULL,
 ips text[] NOT NULL
);
CREATE INDEX IF NOT EXISTS evidence_log_ids ON evidence_index USING gin(log_ids);
CREATE INDEX IF NOT EXISTS evidence_ips ON evidence_index USING gin(ips);
CREATE INDEX IF NOT EXISTS custody_payload ON custody(payload_hash);
CREATE INDEX IF NOT EXISTS custody_root ON custody(merkle_root);
CREATE INDEX IF NOT EXISTS audit_limits ON audit_log(at,case_id);
CREATE INDEX IF NOT EXISTS events_leaf ON events(leaf_hash);
CREATE TABLE IF NOT EXISTS access_budget (
 scope text PRIMARY KEY, hits timestamptz[] NOT NULL
);
