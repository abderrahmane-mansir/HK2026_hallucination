-- Équipe hallucination : archivage fiable et allègement des écritures.

-- Empreinte attendue de l'objet archivé : c'est la référence du vérificateur (jamais N1).
ALTER TABLE custody ADD COLUMN IF NOT EXISTS object_key    text;
ALTER TABLE custody ADD COLUMN IF NOT EXISTS object_sha256 text;
ALTER TABLE custody ADD COLUMN IF NOT EXISTS object_size   bigint;

-- Copies restant à faire, une ligne par lot et par nœud. Écrite dans la MÊME transaction que
-- le lot : un arrêt brutal ou une panne de N2 ne peut donc pas faire oublier une copie.
CREATE TABLE IF NOT EXISTS replication_queue (
    id          bigserial   PRIMARY KEY,
    node        text        NOT NULL,
    batch_id    uuid        NOT NULL,
    spool_name  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (batch_id, node)
);
CREATE INDEX IF NOT EXISTS replication_queue_node ON replication_queue (node, id);

CREATE TABLE IF NOT EXISTS node_state (
    node         text PRIMARY KEY,
    last_sync_at timestamptz
);

-- Index peu utiles à nos recherches mais coûteux à 15 000 lignes/s.
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
DROP INDEX IF EXISTS events_subject;       -- lu seulement par l'effacement, rare : un parcours suffit
