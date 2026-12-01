A verification request that arrives right after another one with the same user
finished is no longer cancelled together with the finished one: a request that
is done no longer counts as ongoing, even before it is garbage collected.
