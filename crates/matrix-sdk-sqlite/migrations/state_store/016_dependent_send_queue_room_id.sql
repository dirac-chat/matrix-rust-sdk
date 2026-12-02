-- Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
-- The room id of a dependent request, as a value (thus encrypted/decrypted), so that rooms that
-- only have dependent requests left can be listed. Null for requests saved before this migration.
ALTER TABLE "dependent_send_queue_events"
    ADD COLUMN "room_id_val" BLOB NULL;
