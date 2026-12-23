-- Araç üst verisi: çıktısı güvenilmez mi, yaptığı yazma geri alınabilir mi. NULL = bilinmiyor;
-- bilinmeyen geri alınamaz sayılır.
ALTER TABLE tool_catalog ADD COLUMN IF NOT EXISTS untrusted_output BOOLEAN;
ALTER TABLE tool_catalog ADD COLUMN IF NOT EXISTS reversible BOOLEAN;
