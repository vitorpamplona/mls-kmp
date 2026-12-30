# Upgrading

## To 1.7.0

- `proposeReInit` takes an `MlsCipherSuite` and defaults to the group's own
  suite; it used to default to `0x0001`, which on a `0x0020` group proposed a
  move to a classical suite. A ReInit to a version or suite this engine does
  not implement is refused when proposed, received or committed.
- The instance `createKeyPackage(identity, signingKey, ...)` makes a
  KeyPackage in the group's suite (it made a `0x0001` one whatever the
  group's suite), and takes the leaf key as a `SignatureKeyPair`. The
  overloads taking an `Ed25519KeyPair` (instance and companion) are
  deprecated: pass a `SignatureKeyPair`, to the companion with the suite
  (`MlsGroup.createKeyPackage(identity, MlsCipherSuite.DEFAULT, policy, keyPair)`).
  A call that passes `leafSignatureKeyPair = null` picks a deprecated
  overload: leave the argument out instead.
- Every HPKE public key a group admits must be one encapsulation accepts
  (`MlsCipherSuite.isValidHpkePublicKey`): a KeyPackage's `init_key`, every
  leaf's `encryption_key`, UpdatePath node keys, a joined tree's parent
  nodes and `external_pub`, which must also be of the group's suite's size.
  An X25519 key of small order, or an X-Wing key whose ML-KEM half fails the
  FIPS 203 check, used to be admitted, after which every commit that
  encrypted to it failed for every member.
- The low-level functions that take a suite no longer default to `0x0001`:
  `Framing.sign`/`verify`/`membershipTag`/`proposalRef`, `PrivateMessageCodec`,
  `KeySchedule` (constructor, `pskSecret`, `mlsExporter`), `SecretTree`,
  `RatchetTree.treeHash`/`treeHashWithLeafCount`, every `TreeKem` function and
  `MlsGroup.verifyTreeParentHashesForJoin`. Pass the group's suite
  (`group.cipherSuite`). Their forms without a suite still work, as
  `0x0001`'s, and are deprecated. `TreeKem.generate(tree, leaf,
  firstPathSecret, suite)` keeps 1.6.0's order, with `firstPathSecret` null
  for a random one. `PendingProposal.proposalRef` (the `0x0001` reference) is
  deprecated: use `proposalRef(suite)`.
- `MlsCipherSuite` keeps the labeled MLS operations public. Its unlabeled
  primitives are internal (`sign`, `verify`, `randomBytes`, `hkdfExpand`,
  `mac`, `hpkeSeal`, `hpkeOpen`, `hpkeExportSender`, `hpkeExportReceiver`),
  except `hkdfExtract`, `aeadEncrypt` and `aeadDecrypt`, which a binding
  re-deriving a Welcome needs: they take `@OptIn(DelicateMlsApi::class)`.
- New on `MlsCipherSuite`: `signaturePrivateKeyLength` (64 for `0x0001`, 32
  for `0x0020`) and `signatureKeyPairFromSeed(seed)`, the same 32-byte seed
  for every suite. `createKeyPackage` refuses a leaf key pair whose private
  key is not its public key's.

## To the next release

- **New, for ReInits whose successor's creator the binding names:**
  `commit`/`stageCommit` take `pathWhenOptional` (false: an UpdatePath only
  when RFC 9420 requires one), `reinit` takes a `SuccessorCreator` (its
  signature key pair, leaf extensions and capabilities), and
  `MlsGroup.stageSuccessorWelcome` and `signWithOwnLeafKey` are new. The
  overloads of `commit` and `stageCommit` without `pathWhenOptional` stay for
  binary compatibility; source calls resolve to the new ones.
- `MlsGroupPolicy.authorizeCommit` has an overload that also takes
  `hasUpdatePath`, which the engine now calls for every commit, local and
  inbound; by default it calls the three-argument one, so a policy that
  overrides only that one keeps working.
- `GroupView` carries the group's `groupId` and its `epoch` before the commit, so a policy can
  check a ReInit's successor against the group it leaves. The constructor without them stays;
  a view built through it has an empty id and epoch -1.
- **New:** `PublicGroup`, `MlsGroup.stageWelcome` and `StagedWelcome`,
  `MlsGroupPolicy.wireFormatPolicy`, `recoverForkByReadding`, `reboot`,
  and the companion `MlsGroup.createKeyPackage(identity, policy)`.
- `KeyPackageBundleCodec.decode` refuses trailing bytes.
- `commit`, `stageCommit` and `proposalMessage` take their default wire
  format from the policy. The default policy still sends PublicMessages.
- `buildSelfRemoveProposalMessage` always sends a PublicMessage, whatever the
  policy's wire format (draft-ietf-mls-extensions §6.3.1), and a SelfRemove
  that arrives as a PrivateMessage is refused. `proposalMessage` refuses to
  send a SelfRemove as a PrivateMessage.
- An `external_pub` sent as the bare key (ts-mls does this) is accepted.
- `encrypt` deletes each application message's key and nonce once used
  (RFC 9420 §9.2) instead of keeping up to 10,000 of them for the echo. The
  echo is recognized by its bytes and still returns the plaintext, for up to
  10,000 messages and 16 MiB of plaintext per epoch, oldest forgotten first.
- The instance method `createKeyPackage(identity, signingKey, ...)` still
  works; its `signingKey` was always ignored.
- A PrivateMessage uses up its sender's ratchet generation only once its
  AEAD check passes (RFC 9420 §9.2). A copy with a damaged ciphertext,
  delivered first, used to cost the genuine message its key.
- A KeyPackage's lifetime is checked by the member that commits its Add,
  not again by every receiver: a member reading a week-old backlog, or with a
  skewed clock, no longer refuses a commit the rest of the group applied.
- `commit()` leaves out pooled proposals it cannot commit (a PSK it was never
  given, an Add whose KeyPackage expired in the pool) instead of failing.
- A member that a commit removes checks the commit's PSKs like every other
  member (RFC 9420 §12.4.2): a commit naming a PSK it lacks is refused, and
  the member stays in its epoch, instead of reporting `removedSelf`.
- A commit can only reference proposals that were sent; one we staged and
  never sent cannot be named by a guessed reference.
- With a Remove and a SelfRemove of the same leaf both pending, `commit()`
  takes the SelfRemove and leaves out the Remove, which
  draft-ietf-mls-extensions §6.3.1 makes invalid; it used to take whichever
  arrived first.
- A ReInit that keeps the group_id works: the new group's first commit used
  to leave out the reinit PSK, and every member refused its Welcome.
- A new group's interim transcript hash follows from its epoch-0
  confirmation tag, as RFC 9420 §11 says (§8.2 says it is empty; OpenMLS
  follows §11). It used to be empty, so an external join into a group still
  at epoch 0 failed across implementations, and fails between this version
  and older ones. A group an older release saved at epoch 0 keeps the old
  hash, so external joins into it fail until its first commit.
- An external commit can carry a resumption PSK of the group it joins (a
  former member proving it held an earlier epoch); the joiner used to look
  for it among epochs it never had.
- A new group's first epoch secret is random (§11). It was derived from the
  GroupContext alone.
- An external commit may carry pending SelfRemove proposals by reference,
  as draft-ietf-mls-extensions §6.3.1 allows, and `externalJoin` takes them
  as `selfRemoveProposals`. Such commits used to be refused. Any other
  reference in an external commit is still refused.
- `MlsGroupState` is at version 10: a key rotation or leaf advertisement
  staged for the next commit survives a restart. Older blobs still restore;
  version 10 blobs do not restore on older releases.

## From 1.2

Several fixes bring the engine in line with RFC 9420 and with OpenMLS,
mls-rs and ts-mls, and so change what it puts on the wire. Members on 1.2.0
or older and members on this version disagree in these cases; upgrade a
group's members together.

- **Path secrets** are derived along the *filtered* direct path (§7.4). Older
  versions advanced the chain once per level, so the two disagree on any
  commit whose sender has a blank subtree on its copath (a removed member in
  the middle of the tree).
- **PSKs**: `psk_secret` chains `Extract(psk_input, psk_secret)` as §8.4 says
  (the arguments were swapped), a Welcome lists full `PreSharedKeyID`s, and
  resumption PSKs work.
- **External commits** are signed by the joiner with sender
  `new_member_commit` and start from the GroupInfo's transcript; receivers
  verify that signature. The joiner's init secret uses HPKE `Export` as RFC
  9180 defines it (the exporter context was hashed first), and `external_pub`
  is an `opaque<V>` key (it was the bare key), so external joins work across
  implementations.
- **Lifetimes** are compared as the uint64s they are: a `not_after` of 2^64-1
  used to read as expired.
- `commit()` folds our own Update into the UpdatePath instead of committing
  it (§12.2 forbids that), and refuses to commit our own SelfRemove.
- Standalone proposals of every type are accepted, not only SelfRemove; see
  `authorizeProposal` in [Your application's rules](application-rules.md).
- Default extensions are checked for placement, structure and duplicates:
  `application_id` belongs in a LeafNode, not the GroupContext.
- `MlsGroupState` is at version 9; older blobs still restore.
