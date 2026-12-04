-- Schema v3: indexes for filtered tail polling and event lookup.
--
-- The dashboard tail orders detections by decided_at and filters by decision.
-- The composite index lets SQLite walk only the matching decisions instead
-- of scanning the newest rows and discarding most of them.

CREATE INDEX IF NOT EXISTS idx_detections_decision_decided_at
    ON detections(decision, decided_at DESC);
CREATE INDEX IF NOT EXISTS idx_detections_event
    ON detections(event_id);
CREATE INDEX IF NOT EXISTS idx_events_type_timestamp
    ON events(event_type, timestamp DESC);
