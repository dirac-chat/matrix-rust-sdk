`ArchiveState` tells the master key of the keys the latest attempt uploads,
`attempt_master`, so that an app can tell whether the identity in use is
its reset's own before the homeserver confirmed it. It is no longer `Copy`.
