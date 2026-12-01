`Encryption::reset_cross_signing()` no longer fails when the homeserver asks
for user-interactive authentication without giving a session, which the
specification allows. `UiaaCrossSigningResetInfo::session()` now returns an
`Option<&str>`, and `as_password_auth_data()` sends the session only when
there is one.
