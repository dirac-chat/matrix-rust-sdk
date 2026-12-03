A pending identity reset that a `/keys/query` response serves while the
client has another identity is committed only on the answer to a query sent
after that response, which is sent at once: the response may come from before
another device reset the identity. A reset committed by a query no longer
records the identity the client had as replaced, which left the identity the
homeserver serves out of every later response. A response to a request sent
before such a commit that has another identity is asked again.
