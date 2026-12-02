`UiaaCrossSigningResetInfo::as_password_auth_data()` returns an
`Option<AuthData>`: `None` when the homeserver does not ask for the
`m.login.password` stage. A password answer without a session leaves the
`session` field out instead of sending `null`.
