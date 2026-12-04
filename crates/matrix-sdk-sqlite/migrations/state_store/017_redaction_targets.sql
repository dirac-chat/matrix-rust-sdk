-- Dirac: pending redaction targets (matrix_sdk_base::store::redaction_targets).
CREATE TABLE IF NOT EXISTS redaction_targets (
    -- The order targets are applied and acknowledged in.
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    -- The hashed room and event of a target, which is kept once; NULL for
    -- invalidations and intents.
    target_key BLOB UNIQUE,
    -- The hashed room; NULL for an invalidation of everything.
    room_key BLOB,
    -- The room, as a value, readable apart from `data`.
    room BLOB,
    -- 1 for an intent of a fetch, 0 for a target.
    intent INTEGER NOT NULL,
    -- What is kept (`StoredRedactionTarget`).
    data BLOB NOT NULL
);

CREATE INDEX IF NOT EXISTS redaction_targets_room ON redaction_targets (room_key, intent);
