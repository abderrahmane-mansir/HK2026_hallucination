-- Équipe hallucination : résultat de chaque passage du vérificateur d'intégrité.
CREATE TABLE IF NOT EXISTS integrity_passes (
    id                  bigserial   PRIMARY KEY,
    started_at          timestamptz NOT NULL,
    finished_at         timestamptz NOT NULL,
    trigger             text        NOT NULL,       -- périodique | demande | démarrage
    objects_verified    integer     NOT NULL,
    corrupt             integer     NOT NULL,
    restored            integer     NOT NULL,
    custody_chain_valid boolean     NOT NULL,
    audit_chain_valid   boolean     NOT NULL
);
CREATE INDEX IF NOT EXISTS custody_verified ON custody (last_verified_at NULLS FIRST);
