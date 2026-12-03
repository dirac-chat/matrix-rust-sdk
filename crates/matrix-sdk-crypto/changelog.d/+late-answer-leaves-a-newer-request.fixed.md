The homeserver's answer to a secret request no longer saves the request as sent
if another request for the same secret replaced it while the answer was
processed: saved, it took the place of the newer one, which was then never sent.
