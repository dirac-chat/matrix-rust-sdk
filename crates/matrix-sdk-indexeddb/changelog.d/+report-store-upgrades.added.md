A store that closes its connection because another connection upgrades its
database now tells the embedder, through `set_upgrade_listener`. A deletion of
the database, as on logout, still only closes the connection.
