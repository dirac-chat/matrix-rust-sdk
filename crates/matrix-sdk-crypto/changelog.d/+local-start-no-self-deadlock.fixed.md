Starting an emoji comparison or scanning a code while another verification
with the same user goes on no longer hangs: keeping the new verification
cancels both, which waited on the lock the start still held. The request now
ends canceled with them instead of being shown as started.
