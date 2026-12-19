# Processing incoming messages

Everything the group sends you, whether application message, proposal or
commit, in either wire format, goes through one call:

<!-- snippet: process-message -->
```kotlin
when (val result = group.processMessage(bytes)) {
    is ProcessedMessage.Application -> show(result.message.content.decodeToString())

    // A proposal waits in the pending pool for a commit.
    is ProcessedMessage.StagedProposal -> Unit

    is ProcessedMessage.AppliedCommit -> if (result.removedSelf) show("removed") else show("now at epoch ${result.epoch}")
}
```

What happens for each kind:

- **Application messages** are decrypted and their signature checked.
- **Proposals** are authenticated, checked against the current epoch, and
  kept in the pending pool until a commit includes them.
- **Commits** are checked in full (see [validation](validation.md)) and
  applied all-or-nothing: if anything is wrong, `processMessage` throws and
  the group is exactly as it was.

`removedSelf` means the commit removed you. The group object then only
describes the final state; it cannot send or read anything new.

Your own messages may come back from the delivery service. An echo of your
staged commit merges it, an echo of your own proposal is recognized, and an
echo of your own application message gives back what you sent, once, so you
can process everything the server sends without filtering. An application
message's key and nonce are deleted as soon as it is encrypted (RFC 9420
§9.2), so its echo is recognized by its bytes, in the epoch it was sent and
by the group object that sent it: after a restart, or once a commit moves
the group on, your own echo is refused and should be dropped. The group keeps
the plaintexts for that, at most 10,000 of them and 16 MiB in all, forgetting
the oldest first, so the echo of an old or very large message is refused too.

## Errors

A message that fails a check throws, mostly `IllegalArgumentException`.
Typical reasons are a message for another epoch, a bad signature, or a
commit your policy refuses. The group is unchanged, so log it and carry on:
a PrivateMessage that fails to decrypt uses up no key, so a damaged copy
that arrives first does not stop the genuine message from opening.
Repeated failures to decrypt can be a sign of a [fork](fork-recovery.md).

Next: [Proposals and commits](proposals-and-commits.md).
