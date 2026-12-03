A comparison or a QR verification that is canceled while what it verified is
being stored, by either side, stays canceled and no longer turns into done
over the cancellation: no done message and no signatures go out for it. What
the store recorded stays recorded, and requests for secrets queued meanwhile
can still go out. The other side's cancel ends the request and its method in
one step, so a cancel that comes once the result is stored ends neither.
