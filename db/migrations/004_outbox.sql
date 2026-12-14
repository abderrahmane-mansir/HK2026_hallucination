-- Équipe hallucination : l'archive en attente de copie est écrite dans la MÊME transaction que le lot.
-- Une seule écriture disque par groupe de lots, et aucun fichier orphelin possible.
CREATE TABLE IF NOT EXISTS outbox (
    batch_id  uuid  PRIMARY KEY,
    archive   bytea NOT NULL,
    manifest  bytea NOT NULL
);
ALTER TABLE outbox ALTER COLUMN archive  SET STORAGE EXTERNAL;     -- contenu chiffré : inutile de le compresser
ALTER TABLE outbox ALTER COLUMN manifest SET STORAGE EXTERNAL;
ALTER TABLE outbox SET (autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 500);
ALTER TABLE replication_queue DROP COLUMN IF EXISTS spool_name;
