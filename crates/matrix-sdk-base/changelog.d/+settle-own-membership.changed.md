`BaseClient::settle_own_membership()` records the account's own membership of
a room as the homeserver gave it (`ServerMembership`, with its member event or
stripped invitation) through the paths the sync takes, unless the sync or this
client changed it after the `MembershipTicket` was taken. It clears the room's
doubt and any pending acceptance of history keys unless the answer is joined,
records the answer as the room's latest own membership change, and forgets
the room when the homeserver has no membership of it, or again when it was
forgotten while in doubt and the account is not in it. It replaces
`set_own_membership_if_unchanged()`.
