The state, event cache and media stores now close their database connections
when the database is deleted or upgraded elsewhere, as the crypto store already
did. Deleting the stores on logout no longer waits until the JavaScript garbage
collector frees the old connections, and neither does opening new stores under
the same names.
