Add `Client::send_until_answered()`, which sends an idempotent request again after a few seconds without an answer while it still waits for the first, and send read receipts and markers with it.
