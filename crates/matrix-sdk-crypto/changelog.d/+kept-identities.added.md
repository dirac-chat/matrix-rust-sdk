The `OlmMachine` keeps an archive of the account's own cross-signing
identities in the crypto store, see `identity_archive`: each identity with its
status, `Pending`, `Active` or `Retired`, and the one reset or setup attempt
under way. Holding an identity's private keys and trusting it are kept apart.
A `/keys/query` answer puts archived keys in use only for the open attempt,
or for an identity already active; any other identity it serves needs the
user's own reset or a verification of our own identity, which puts its
archived keys back in use. What depends on the keys in use, the signatures
owed to the homeserver and the secrets shared with our other devices, waits
until then. Archived keys are erased only when retired explicitly, with
`OlmMachine::retire_replaced_identities()`, or when a recoverable copy was
verified, with `OlmMachine::forget_recoverable_identity()`. After 90 days, an
answer alone no longer puts an attempt's or a set-aside identity's keys in
use; the keys stay. `UncommittedCrossSigningReset::keep()` begins the attempt,
the same one again for the same keys, and returns `None` for a later upload
once the attempt was closed; `end()` ends it, and `commit_uploaded()`
installs the identity after a successful upload only while its attempt is
open. `OlmMachine::bootstrap_cross_signing_uploading_first()` sets up a first
identity that is installed only once the homeserver took it. Also add
`OlmMachine::keep_own_identity()`,
`end_identity_attempt()`, `cancel_identity_attempt()`,
`identity_archive_state()`, `archived_identities()`, `awaits_own_identity()`,
`installed_master_key()` and `owed_reset_signatures()`. Identities saved by
earlier versions are archived as retired.
