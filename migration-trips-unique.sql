-- Eemalda trips-tabelilt UNIQUE(report_id, date).
--
-- Piirang pärineb lihtsast režiimist (üks rida päeva kohta), aga detailses
-- režiimis võib samal päeval olla mitu sõitu. Kahe samapäevase sõidu
-- salvestamine andis UNIQUE-vea ja enne worker.js parandust kustutas see kogu
-- aruande sõidud (DELETE jõustus, INSERT mitte).
--
-- SQLite ei oska piirangut kustutada, seega tabel ehitatakse ümber. trips on
-- ainult laps-tabel (keegi ei viita sellele), nii et DROP ei kaskaadi kuhugi.
-- id-d jäävad samaks.
--
-- ENNE TOODANGUT: npx wrangler d1 export soidupaevik-db --remote --output backup-$(date +%Y%m%d-%H%M%S).sql

CREATE TABLE trips_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_id INTEGER NOT NULL,
  date TEXT NOT NULL,
  type TEXT DEFAULT 'T',
  route TEXT,
  km INTEGER,
  plate TEXT,
  odom_start INTEGER,
  odom_end INTEGER,
  trip_type TEXT NOT NULL DEFAULT 'T',
  notes TEXT,
  FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE
);

INSERT INTO trips_new (id, report_id, date, type, route, km, plate, odom_start, odom_end, trip_type, notes)
SELECT id, report_id, date, type, route, km, plate, odom_start, odom_end, trip_type, notes FROM trips;

DROP TABLE trips;
ALTER TABLE trips_new RENAME TO trips;

CREATE INDEX IF NOT EXISTS idx_trips_report ON trips(report_id);
