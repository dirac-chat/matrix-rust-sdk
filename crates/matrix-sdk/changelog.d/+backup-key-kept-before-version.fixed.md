`Backups::create()` keeps the new backup decryption key in the crypto store before
it publishes the backup version. If the server created the version but the
answer was lost, the next start adopts that version with the kept key, instead
of leaving a version that other devices fill with keys nobody can read.
