-- Rollback eski sürümün kanıtını yeni sürüme taşır: kanıtın üretildiği manifest_hash ve taşınan
-- kanıtın özeti. Taşıma yalnız o kanıtın kendisi için geçerlidir.
ALTER TABLE agent_version ADD COLUMN IF NOT EXISTS eval_subject_hash TEXT;
ALTER TABLE agent_version ADD COLUMN IF NOT EXISTS carried_eval_hash TEXT;
