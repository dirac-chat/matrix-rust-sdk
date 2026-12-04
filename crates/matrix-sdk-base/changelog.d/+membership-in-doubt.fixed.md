A sliding sync response whose request position was sent before the answer to
this client's own join, leave or knock, and whose membership of the room
contradicts it (an invitation over a room just joined, a join over a room just
left or declined), no longer changes the room's membership: it may have been
put together before the request. The rest of the room's entry is processed as
usual. The room keeps the state the answer set, and
`RoomInfo::membership_doubt()` marks it as in doubt, with the notable update
reason `MEMBERSHIP_DOUBT`, until the homeserver says what the membership is. A
response whose position was sent after the answer is applied as it comes, and
ends a doubt. The answer is saved with the room
(`RoomInfo::membership_action()`), so this holds across a restart; a forgotten
room is not brought back by such a response either.
`BaseClient::process_sliding_sync_sent_at()` takes the time the position was
first sent; `process_sliding_sync()` takes it as unknown. The answers
(`BaseClient::room_joined_since()`, `room_left_since()`,
`room_knocked_since()`) read and write under the sync's lock and always show
the state the homeserver accepted; when the sync changed the membership
otherwise after the request was sent, the room is also marked in doubt.
`BaseClient::forget_room_since()` forgets a room only if its membership did
not change after the ticket was taken: a new invitation that came meanwhile
keeps the room, in doubt. A forget is saved before the room is removed, and
one cut short is finished when the store loads.
A response from the sliding sync connection that brought this client's own
change before the answer, with a position sent after it, is applied as it comes
too, so that a kick or new invitation right after a join shows at once. The
timeline of a disputed response for a room that stays invited or knocked is
handed on in `RoomUpdates::held_timelines`. A room brought back by the sync
after it was forgotten keeps its forget from being finished when the store
loads, and forgets cut short are finished whatever their age or doubt.
