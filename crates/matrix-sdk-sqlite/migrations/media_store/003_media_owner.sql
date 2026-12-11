-- Changed for Dirac: which event, or which room, each piece of media was
-- fetched for, so that its deletion or a leave removes the media also when
-- the event is no longer known. An empty "event" is the room itself.
CREATE TABLE "media_owner" (
    "uri" BLOB NOT NULL,
    "room" BLOB NOT NULL,
    "event" BLOB NOT NULL,

    PRIMARY KEY ("room", "event", "uri")
);

CREATE INDEX "media_owner_uri_idx" ON "media_owner" ("uri");
