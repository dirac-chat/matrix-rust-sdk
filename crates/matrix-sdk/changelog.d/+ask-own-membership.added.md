`Client::ask_own_membership()` asks the homeserver for the account's own
membership of one room, with a `/sync` request filtered to that room and its
member events, which Synapse, Tuwunel and Continuwuity answer for every
membership; when the answer leaves out the account's own member event, it
is read on its own. `Room::settle_own_membership()` records the answer with the
`Client::own_membership_ticket()` taken before asking. Joining, leaving and
knocking take such a ticket before their request, and every sliding sync
request position keeps the time it was first sent, so that a response that
may predate this client's own membership change is recognized.
A room's history keys are not accepted while the account's join of the room is
in doubt; they are once the join is settled. A decline of an invitation that
the homeserver refuses with `M_FORBIDDEN` keeps the invitation.
