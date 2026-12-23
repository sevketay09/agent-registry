-- Yaprak sürümü: 1 = eski hesap (`detail` yaprakta yok), 2 = `detail`in sha256'sı yaprakta.
-- Varsayılan 1: eski satırların ve göç sırasında yazmaya devam eden eski sürecin kökü değişmez.
-- Yeni kod 2 yazar.
ALTER TABLE audit_event ADD COLUMN IF NOT EXISTS leaf_version SMALLINT NOT NULL DEFAULT 1
    CHECK (leaf_version IN (1, 2));

-- Düğüm hangi sürümle üretildi. Eski süreç bu kolonu bilmez; sürüm 2 bir satırı eski hesapla
-- ağaca eklerse ağaç kalıcı olarak bozulurdu, o yüzden eklemesi reddedilir.
ALTER TABLE transparency_node ADD COLUMN IF NOT EXISTS leaf_version SMALLINT;

CREATE OR REPLACE FUNCTION transparency_node_leaf_version() RETURNS trigger AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM audit_event
         WHERE id = NEW.audit_id AND leaf_version > 1
           AND leaf_version IS DISTINCT FROM NEW.leaf_version
    ) THEN
        RAISE EXCEPTION 'leaf version mismatch for audit event %: upgrade this instance',
            NEW.audit_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS transparency_node_leaf_version ON transparency_node;
CREATE TRIGGER transparency_node_leaf_version
    BEFORE INSERT ON transparency_node
    FOR EACH ROW WHEN (NEW.level = 0) EXECUTE FUNCTION transparency_node_leaf_version();
