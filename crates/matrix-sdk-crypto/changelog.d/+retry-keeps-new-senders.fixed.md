A retry of the in-room requests that waited for keys no longer forgets to ask
for the keys of a sender whose keys were not asked for yet when it began, or of
a new sender whose request came while it ran. A sender whose keys were asked
for before the retry and who sends another request while it runs still has
them asked for again only with a later request.
