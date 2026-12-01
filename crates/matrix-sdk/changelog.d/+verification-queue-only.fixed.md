Sending the replies of a verification in a room from a connection without the
E2EE extension no longer builds a `/keys/query` request. Building one replaced
the identifier of the key query in flight, whose users then stayed pending,
and each encrypted message waited five seconds for their keys.
