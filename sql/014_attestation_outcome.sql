-- Attestation artık "hangi sürüm çalıştı"nın yanında "nasıl bitti"yi de taşır.
-- 'unknown' bilinçli bir değer: eski satırlar ve outcome göndermeyen eski
-- runner'lar başarı varsayılmaz. 'paused': onay bekleyen koşu, hata değil (değer listesi
-- burada durur ki dosya yeniden uygulanınca 'paused' satırları reddedilmesin).
ALTER TABLE runtime_attestation ADD COLUMN IF NOT EXISTS outcome TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE runtime_attestation ADD COLUMN IF NOT EXISTS error_code TEXT;
ALTER TABLE runtime_attestation ADD COLUMN IF NOT EXISTS cost_usd NUMERIC(14, 8);

ALTER TABLE runtime_attestation DROP CONSTRAINT IF EXISTS runtime_attestation_outcome_check;
ALTER TABLE runtime_attestation
    ADD CONSTRAINT runtime_attestation_outcome_check
    CHECK (outcome IN ('ok', 'error', 'aborted', 'paused', 'unknown'));

CREATE INDEX IF NOT EXISTS runtime_attestation_outcome_idx
    ON runtime_attestation (outcome, reported_at DESC);
