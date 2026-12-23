-- Kapsamlı dondurma: ajanın tamamı yerine tek araç, tek model ya da yazma erişimi.
-- Eski satırlar ve eski yazarlar 'agent' sayılır.
ALTER TABLE revocation_event ADD COLUMN IF NOT EXISTS scope_type TEXT NOT NULL DEFAULT 'agent';
ALTER TABLE revocation_event ADD COLUMN IF NOT EXISTS scope_value TEXT;
ALTER TABLE revocation_event DROP CONSTRAINT IF EXISTS revocation_event_scope_chk;
ALTER TABLE revocation_event ADD CONSTRAINT revocation_event_scope_chk CHECK (
    scope_type IN ('agent', 'tool', 'model', 'write')
    AND (scope_value IS NOT NULL) = (scope_type IN ('tool', 'model'))
);

-- Bütün ajanın durumu yalnız 'agent' satırlarından okunur.
CREATE OR REPLACE VIEW agent_freeze_state AS
SELECT DISTINCT ON (tenant, name)
       tenant, name, frozen, reason, actor, ts
  FROM revocation_event
 WHERE scope_type = 'agent'
 ORDER BY tenant, name, id DESC;

-- Kapsamlı çözme talepleri ayrı tabloda: bir kapsam talebi ajanın tamamını çözemesin
-- (eski kod `unfreeze_request` içinde kapsama bakmaz).
CREATE TABLE IF NOT EXISTS scoped_unfreeze_request (
    id           BIGSERIAL PRIMARY KEY,
    tenant       TEXT        NOT NULL,
    agent        TEXT        NOT NULL,
    scope_type   TEXT        NOT NULL,
    scope_value  TEXT,
    requested_by TEXT        NOT NULL,
    reason       TEXT,
    status       TEXT        NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'approved', 'expired', 'cancelled')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    approved_by  TEXT,
    approved_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS scoped_unfreeze_request_open
    ON scoped_unfreeze_request (tenant, agent, status);
