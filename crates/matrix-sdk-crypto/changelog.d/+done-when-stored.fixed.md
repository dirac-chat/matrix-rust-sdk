A verification is done only once what it verified is stored. The other side
saying that it is done no longer makes a request done before its comparison
is; a comparison whose result cannot be stored, because the device changed its
keys meanwhile, is cancelled instead of being shown as done; and a finished
comparison not yet garbage collected no longer cancels the next one with the
same user.
