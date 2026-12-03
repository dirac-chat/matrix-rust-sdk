A verification request and its method now take their locks in one order, the
request's first. Canceling a QR code while another device of ours ended its
request could deadlock; a reciprocation of our code is now taken under the
request's lock, so that it and an answer from another device of ours are
decided in the order they come; a method that conflicts with another one with
the same user is canceled with it and no longer returned to be sent; and the
verification cache cancels what conflicts, or timed out, after releasing its
lock.
