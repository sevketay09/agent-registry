-- Duraklayıp devam eden koşu aynı run_id ile birden çok parça bildirir; `attempt` parça
-- numarasıdır. Numara göndermeyen istemci 1 sayılır: tekrar bildirimi eskisi gibi yok sayılır.
ALTER TABLE runtime_attestation ADD COLUMN IF NOT EXISTS attempt INTEGER NOT NULL DEFAULT 1;
ALTER TABLE runtime_attestation DROP CONSTRAINT IF EXISTS runtime_attestation_run_uniq;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'runtime_attestation_run_attempt_uniq'
    ) THEN
        ALTER TABLE runtime_attestation
            ADD CONSTRAINT runtime_attestation_run_attempt_uniq UNIQUE (run_id, attempt);
    END IF;
END $$;
