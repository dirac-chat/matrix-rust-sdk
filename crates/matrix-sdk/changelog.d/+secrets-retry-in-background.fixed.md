A device that starts verified while it misses secrets no longer holds up the
end-to-end encryption setup at start for up to two minutes when the homeserver
can't tell whether the account uses a key backup: the first attempt to ask for
them is made during the setup, and the later ones in the background, without
keeping a client that is dropped meanwhile.
