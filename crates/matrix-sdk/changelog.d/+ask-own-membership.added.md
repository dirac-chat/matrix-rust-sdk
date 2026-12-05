`Client::ask_own_membership()` asks the homeserver for the account's own
membership of one room without a classic `/sync`, which on some homeservers
takes the messages queued for the device: the account's own member event, read
on its own; then a sliding sync of the room alone, on a connection of its own and
without extensions; then, for a room whose history a former member may read, the
latest of the account's member events in it. A room none of them shows is left,
without the event. `Room::settle_own_membership()` records the answer with the
`Client::own_membership_ticket()` taken before asking. Joining, leaving and
knocking take such a ticket before their request, and every sliding sync
request position keeps the time it was first sent, so that a response that
may predate this client's own membership change is recognized.
A room's history keys are not accepted while the account's join of the room is
in doubt; they are once the join is settled. A decline of an invitation that
the homeserver refuses with `M_FORBIDDEN` keeps the invitation.
