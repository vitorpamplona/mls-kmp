# ReInit and branches

Some changes cannot be made to a running group, such as moving to a new
group id or protocol version. RFC 9420 §11 replaces the group with a
**successor** instead, linked to it by a resumption PSK so members can tell
it really continues the old one.

## ReInit

<!-- snippet: reinit -->
```kotlin
alice.proposeReInit(newGroupId = "group-v2".encodeToByteArray())
bob.processMessage(alice.commit().framedCommitBytes) // both groups are now frozen

val bobNext = bob.createKeyPackage("bob".encodeToByteArray(), ByteArray(0))
val successor = alice.reinit(keyPackages = listOf(bobNext.keyPackage.toTlsBytes()))
val bobInNewGroup = MlsGroup.joinSuccessor(successor.commit.welcomeBytes!!, bobNext, predecessor = bob)
```

A ReInit keeps the group's ciphersuite unless `newCipherSuite` names
another (`MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`,
say), and `bob.createKeyPackage(...)` makes a KeyPackage in the suite of the
group it is called on; for a ReInit into another suite, use the companion
`MlsGroup.createKeyPackage(identity, newSuite)`. A ReInit to a version or
suite this engine does not implement is refused when proposed, received or
committed, since no one here could create or join its successor.

Once the ReInit is committed, the old group refuses to send. Any member can
then create the successor with everyone else's fresh KeyPackages. Members
join with `joinSuccessor`, which checks that the new group is what the
ReInit asked for.

### When the binding names the new group's creator

Some bindings decide who creates the successor, and with which key, before
the ReInit is committed: Marmot's `0x8010` puts the creator's new signature
key in the ReInit's own extensions, and its members refuse a ReInit commit
that carries an UpdatePath. The engine has what that takes:

- `commit(pathWhenOptional = false)` (and `stageCommit`) sends an UpdatePath
  only when RFC 9420 §12.4.1 requires one, so a ReInit-only commit goes
  without.
- `reinit(keyPackages, includeRatchetTreeInWelcome, creator)` takes a
  `SuccessorCreator`: the signature key pair (of the new suite) the binding
  named, the creator leaf's extensions and capabilities, and whether the
  successor's first commit sends a path when it need not.
- `MlsGroup.stageSuccessorWelcome` does `joinSuccessor`'s checks and stops
  short of joining, so the binding can check the successor's leaves (who
  created it, what each leaf proves) before `StagedWelcome.join`.
- `signWithOwnLeafKey(label, content)` signs with this member's leaf key, in
  the group's suite: a member proves, before the old group closes, that a
  KeyPackage of the new suite is its own.

## Branch

A branch starts a new group with some of the members, and the old group
carries on:

<!-- snippet: branch -->
```kotlin
val daveNext = MlsGroup.createKeyPackage("bob".encodeToByteArray())
val side = carol.branch(keyPackages = listOf(daveNext.keyPackage.toTlsBytes()))
val daveInBranch = MlsGroup.joinSuccessor(side.commit.welcomeBytes!!, daveNext, predecessor = dave)
```

`joinSuccessor` checks that everyone in the branch was a member of the
predecessor.

Next: [Security considerations](security.md).
