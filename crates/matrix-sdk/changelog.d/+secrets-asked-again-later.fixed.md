Once this device is verified, the secrets it misses are asked for again later,
up to five attempts while it stays verified: when they were asked for anew
within the last five minutes, once that is over; and, 30 seconds later, when
it couldn't be told whether the account uses a key backup, or the requests
couldn't be saved. Before, each of these left the secrets unasked until the
next verification.
