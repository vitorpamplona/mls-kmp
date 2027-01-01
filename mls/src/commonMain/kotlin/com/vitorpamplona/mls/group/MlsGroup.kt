/*
 * Copyright (c) 2025 Vitor Pamplona
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
 * Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN
 * AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package com.vitorpamplona.mls.group

import com.vitorpamplona.crypto.curve25519.Ed25519KeyPair
import com.vitorpamplona.mls.InternalMlsApi
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.crypto.PreparedSigningKey
import com.vitorpamplona.mls.crypto.SignatureKeyCache
import com.vitorpamplona.mls.crypto.SignatureKeyPair
import com.vitorpamplona.mls.framing.ContentType
import com.vitorpamplona.mls.framing.FramedContent
import com.vitorpamplona.mls.framing.Framing
import com.vitorpamplona.mls.framing.MlsMessage
import com.vitorpamplona.mls.framing.PrivateMessage
import com.vitorpamplona.mls.framing.PrivateMessageCodec
import com.vitorpamplona.mls.framing.PublicMessage
import com.vitorpamplona.mls.framing.Sender
import com.vitorpamplona.mls.framing.SenderType
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.framing.framedContent
import com.vitorpamplona.mls.messages.Commit
import com.vitorpamplona.mls.messages.CommitResult
import com.vitorpamplona.mls.messages.EncryptedGroupSecrets
import com.vitorpamplona.mls.messages.ExternalJoinResult
import com.vitorpamplona.mls.messages.GroupContext
import com.vitorpamplona.mls.messages.GroupInfo
import com.vitorpamplona.mls.messages.GroupSecrets
import com.vitorpamplona.mls.messages.KeyPackageBundle
import com.vitorpamplona.mls.messages.MlsKeyPackage
import com.vitorpamplona.mls.messages.PreSharedKeyId
import com.vitorpamplona.mls.messages.Proposal
import com.vitorpamplona.mls.messages.ProposalOrRef
import com.vitorpamplona.mls.messages.ProposalType
import com.vitorpamplona.mls.messages.UpdatePath
import com.vitorpamplona.mls.messages.Welcome
import com.vitorpamplona.mls.platform.Hex
import com.vitorpamplona.mls.platform.TimeUtils
import com.vitorpamplona.mls.schedule.EpochSecrets
import com.vitorpamplona.mls.schedule.KeySchedule
import com.vitorpamplona.mls.schedule.SecretTree
import com.vitorpamplona.mls.schedule.SenderRatchetState
import com.vitorpamplona.mls.tree.BinaryTree
import com.vitorpamplona.mls.tree.Capabilities
import com.vitorpamplona.mls.tree.Credential
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.mls.tree.Grease
import com.vitorpamplona.mls.tree.LeafNode
import com.vitorpamplona.mls.tree.LeafNodeSource
import com.vitorpamplona.mls.tree.Lifetime
import com.vitorpamplona.mls.tree.RatchetTree
import com.vitorpamplona.mls.tree.TreeKem
import com.vitorpamplona.mls.tree.TreeNode
import kotlin.concurrent.Volatile

/**
 * MLS Group state and operations (RFC 9420 Section 8, 12).
 *
 * This is the main entry point for the MLS engine. It manages:
 * - Group membership (ratchet tree)
 * - Epoch transitions (key schedule)
 * - Message encryption/decryption
 * - Proposal/Commit processing
 * - Welcome message creation and processing
 *
 * Usage:
 * ```kotlin
 * // Create a new group
 * val group = MlsGroup.create(identity, signingKey)
 *
 * // Add a member
 * val result = group.addMember(keyPackageBytes)
 * // Send result.commitBytes to the group
 * // Send result.welcomeBytes to the new member
 *
 * // Join a group via Welcome
 * val group = MlsGroup.processWelcome(welcomeBytes, keyPackageBundle)
 *
 * // Encrypt application message
 * val encrypted = group.encrypt(plaintext)
 *
 * // Decrypt application message
 * val decrypted = group.decrypt(encrypted)
 *
 * // Export key for a binding's own outer encryption
 * val key = group.exporterSecret("myapp", "group-event".encodeToByteArray(), 32)
 * ```
 *
 * **Threads.** An MlsGroup is mutable and not thread-safe: every call,
 * reads included — decrypting advances a ratchet — must come from one thread
 * at a time. Confine each group to one thread or coroutine, or guard every
 * call with one lock (Marmot's `MlsGroupManager` holds a mutex). Different
 * groups share no mutable state, so they may be used from different threads
 * at once. The same holds for [PublicGroup].
 */
internal fun constantTimeEquals(
    a: ByteArray,
    b: ByteArray,
): Boolean {
    if (a.size != b.size) return false
    var result = 0
    for (i in a.indices) {
        result = result or (a[i].toInt() xor b[i].toInt())
    }
    return result == 0
}

public class MlsGroup private constructor(
    private var groupContext: GroupContext,
    private val tree: RatchetTree,
    private var myLeafIndex: Int,
    private var epochSecrets: EpochSecrets,
    private var secretTree: SecretTree,
    private var initSecret: ByteArray,
    private var signingPrivateKey: ByteArray,
    private var encryptionPrivateKey: ByteArray,
    private var interimTranscriptHash: ByteArray,
    /** Provisioned PSKs, keyed by [PreSharedKeyId.identityKey]. */
    private val pskStore: MutableMap<String, ByteArray> = mutableMapOf(),
    private val pendingProposals: MutableList<PendingProposal> = mutableListOf(),
    /** Receiver data of the last [RETAIN_EPOCHS] epochs, oldest first. See [decryptFormerEpoch]. */
    private val retainedEpochs: ArrayDeque<RetainedEpochReceiverData> = ArrayDeque(),
    /** Staged keys from proposeSigningKeyRotation — only promoted on successful commit */
    private var pendingSigningKey: ByteArray? = null,
    private var pendingEncryptionKey: ByteArray? = null,
    /**
     * HPKE private keys for the PARENT nodes on our own direct path, keyed by
     * node index.
     *
     * RFC 9420 §7.6 does not say "the committer encrypts to your leaf" — it
     * says the committer encrypts one path secret per node in the copath
     * resolution, and you decrypt at whichever of those nodes you hold a key
     * for. A merged subtree resolves to its PARENT, so as soon as a group has
     * three members the commits addressed to us stop naming our leaf at all.
     *
     * Only keys that are the private half of the key the tree currently holds
     * at that node are kept (see [prunePathKeys]).
     */
    private val pathPrivateKeys: MutableMap<Int, ByteArray> = mutableMapOf(),
    /**
     * The application's authorization rules. See [MlsGroupPolicy]: RFC 9420
     * itself places no limit on who may commit what, so the default allows
     * everything the protocol allows and a binding supplies its own.
     */
    private val policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
    /** `resumption_psk` of this group's former epochs, by epoch (RFC 9420 §8.6). */
    private val resumptionPsks: MutableMap<Long, ByteArray> = mutableMapOf(),
    /**
     * Keys behind Update proposals we sent by reference, by the new leaf's
     * encryption key in hex: another member's commit may apply one, and then
     * our leaf holds keys only we can supply.
     */
    private val pendingUpdateKeys: MutableMap<String, PendingUpdateKeys> = mutableMapOf(),
    /**
     * A [PublicGroup]'s engine: no leaf of its own and no epoch secrets, so it
     * checks and applies everything a PublicMessage proves and skips what
     * only a member can verify — membership tags, path secrets, the key
     * schedule and confirmation tag, PSKs.
     */
    internal val observer: Boolean = false,
) {
    /**
     * Unix seconds the RFC 9420 lifetime checks on incoming LeafNodes compare against.
     *
     * [InternalMlsApi] so only tests move it: they replay fixed interop vectors
     * (ts-mls KeyPackages carrying a two-week lifetime), and must check them inside the window
     * they were minted for rather than against whatever day the suite happens to run.
     */
    @InternalMlsApi
    public var clock: () -> Long = TimeUtils::now

    public val groupId: ByteArray get() = groupContext.groupId
    public val epoch: Long get() = groupContext.epoch
    public val leafIndex: Int get() = myLeafIndex
    public val extensions: List<com.vitorpamplona.mls.tree.Extension> get() = groupContext.extensions

    /** The group's ciphersuite (RFC 9420 §5.1): its `GroupContext.cipher_suite`. */
    public val cipherSuite: MlsCipherSuite get() = MlsCipherSuite.forId(groupContext.cipherSuite)

    private val suite: MlsCipherSuite get() = cipherSuite

    /**
     * True while our own leaf is still live in the tree.
     *
     * After `processCommit` applies a Remove proposal that targets us, the
     * group is intentionally kept in the manager so callers can inspect the
     * final tree state — but our leaf is null and `leafCount` may have
     * shrunk past `myLeafIndex`. Either condition means we can't propose,
     * commit, encrypt, or decrypt any further; surface that here so callers
     * get a clean answer instead of poking at private tree internals.
     *
     * Once a commit removes us this stays false even when the same commit
     * adds someone else into the leaf we held.
     */
    public fun isLocalMember(): Boolean = !removedFromGroup && myLeafIndex in 0 until tree.leafCount && tree.getLeaf(myLeafIndex) != null

    /** Set when a commit removed our leaf; the slot may since hold another member. */
    private var removedFromGroup: Boolean = false

    /**
     * Our signing key expanded once and the members' verification keys parsed once (ML-DSA-44
     * re-does both on every signature otherwise). In memory only, never persisted: the signer
     * follows [signingPrivateKey] by identity, so a rotation or a restore replaces it.
     */
    private val signatureKeys = SignatureKeyCache()

    /**
     * The read-only projection this group hands to its [MlsGroupPolicy].
     *
     * Public because a binding's own checks want the same view the engine
     * gives the policy — Marmot's "only admins may change group extensions"
     * gate runs in `MlsGroupManager`, before any commit is staged.
     */
    public fun view(): GroupView =
        GroupView(
            extensions = groupContext.extensions,
            leafCount = tree.leafCount,
            myLeafIndex = myLeafIndex,
            identityAt = { memberIdentityHex(it) },
            capabilitiesAt = { tree.getLeaf(it)?.capabilities },
            leafAt = { tree.getLeaf(it) },
            cipherSuite = groupContext.cipherSuite,
            groupId = groupContext.groupId,
            epoch = groupContext.epoch,
        )

    /**
     * Read-only snapshot of the staged-proposal pool. Exposed at module
     * scope so tests can inspect what `proposeAdd` / `proposeRemove` /
     * `buildSelfRemoveProposalMessage` etc. actually stage (notably the
     * `authenticatedContentBytes` we capture for ProposalRef matching).
     */
    @InternalMlsApi
    public fun pendingProposalsSnapshot(): List<PendingProposal> = pendingProposals.toList()

    /**
     * Whether any proposal is staged and waiting for a Commit.
     *
     * Public where [pendingProposalsSnapshot] is internal: a caller outside
     * this module has no business reading the proposals, but it does need to
     * know there is work to commit. A standalone `SelfRemove` from a departing
     * member sits here until an authorized member commits it — and until then
     * the leaver is still in the tree and still reading the group.
     */
    public fun hasPendingProposals(): Boolean = pendingProposals.isNotEmpty()

    /**
     * The GroupContext extension list as it stands. Test-only: callers
     * that want the dictionary should use [appDataDictionary], which
     * cannot distinguish an absent extension from an empty one — a
     * distinction the wire format does make.
     */
    @InternalMlsApi
    public fun groupContextExtensionsSnapshot(): List<Extension> = groupContext.extensions.toList()

    private fun allMembersSupportExtension(extensionType: Int): Boolean = (0 until tree.leafCount).all { i -> tree.getLeaf(i)?.let { extensionType in it.capabilities.extensions } ?: true }

    /**
     * Encode the current ratchet tree the same way it's serialized into
     * the GroupInfo's `ratchet_tree` extension on a Welcome — a freshly-
     * decoded copy is what a joiner sees, so this is the right input for
     * exercising [verifyTreeParentHashesForJoin] in tests.
     */
    @InternalMlsApi
    public fun exportTreeBytes(): ByteArray {
        val w = TlsWriter()
        tree.encodeTls(w)
        return w.toByteArray()
    }

    // --- Member identity ---

    /** Raw BasicCredential identity bytes of the member at the given leaf, or null. */
    public fun memberIdentity(leafIndex: Int): ByteArray? = (tree.getLeaf(leafIndex)?.credential as? Credential.Basic)?.identity

    /**
     * Lowercase hex OF THE CREDENTIAL BYTES at [leafIndex], or null.
     *
     * This hex-encodes whatever the credential holds, which is the account key
     * only for a binding that stores it as raw bytes — Marmot does. A binding
     * that stores an already-encoded identity gets the hex of that encoding:
     * cordn writes 64 ASCII characters of hex, so this returns 128 characters
     * of nothing useful. Such a binding should read the credential itself
     * (`CordnCredential.identityOrNull`) rather than call this.
     *
     * Kept as-is because it is what Marmot means everywhere it is used, and
     * because a function that guessed which encoding a credential used would
     * be worse than one that says plainly what it does.
     */
    public fun memberIdentityHex(leafIndex: Int): String? = memberIdentity(leafIndex)?.let { Hex.encode(it) }

    /** Lowercase hex of the local member's BasicCredential identity, or null. */
    public fun myIdentityHex(): String? = memberIdentityHex(myLeafIndex)

    /**
     * Account identities holding at least one current member leaf, as hex.
     *
     * A set of ACCOUNTS, not leaves: one account may hold several leaves (one
     * per device), and every binding that asks this question means the account.
     */
    public fun currentMemberIdentities(): Set<String> = (0 until tree.leafCount).mapNotNullTo(mutableSetOf()) { memberIdentityHex(it) }

    // --- State Persistence ---

    /**
     * Capture the current group state as a serializable snapshot.
     *
     * The returned [MlsGroupState] contains all secret key material and
     * MUST be stored in encrypted local storage. Call this after every
     * epoch transition (commit, processCommit, processWelcome) to ensure
     * the group can be restored after an app restart.
     */
    public fun saveState(): MlsGroupState {
        val treeWriter = TlsWriter()
        tree.encodeTls(treeWriter)

        return MlsGroupState(
            groupContext = groupContext,
            treeBytes = treeWriter.toByteArray(),
            myLeafIndex = myLeafIndex,
            epochSecrets = epochSecrets,
            initSecret = initSecret,
            signingPrivateKey = signingPrivateKey,
            encryptionPrivateKey = encryptionPrivateKey,
            interimTranscriptHash = interimTranscriptHash,
            encryptionSecret = epochSecrets.encryptionSecret,
            // Preserve the SecretTree ratchet positions so a restore doesn't
            // rewind our own generation counter to 0 and reuse an AEAD
            // key+nonce within this epoch (RFC 9420 §9).
            senderRatchetStates = secretTree.exportSenderStates(),
            pathPrivateKeys = pathPrivateKeys.toMap(),
            // A staged proposal is an obligation, not a message: a departing
            // member's SelfRemove sits here until someone commits it, and a
            // restart that forgot it would leave the leaver in the tree with
            // the group's keys and nobody holding the proposal to evict them.
            pendingProposals = pendingProposals.toList(),
            skippedApplicationSecrets = secretTree.exportSkippedApplicationSecrets(),
            skippedHandshakeSecrets = secretTree.exportSkippedHandshakeSecrets(),
            retainedEpochs = retainedEpochs.toList(),
            nodeSecrets = secretTree.exportNodeSecrets(),
            resumptionPsks = resumptionPsks.toMap(),
            pendingUpdateKeys = pendingUpdateKeys.values.toList(),
            reInitPending = reInitPending,
            removedFromGroup = removedFromGroup,
            // A staged commit is saved as the state it leads to, so a restart
            // can still merge it once the delivery service confirms it.
            pendingCommit =
                pendingCommit?.let { staged ->
                    val current = captureState()
                    pendingCommit = null
                    restoreState(staged.after)
                    val after = saveState()
                    restoreState(current)
                    pendingCommit = staged
                    StagedCommitState(staged.fromEpoch, staged.result, after)
                },
            pendingSigningKey = pendingSigningKey,
            pendingEncryptionKey = pendingEncryptionKey,
            pendingLeafAdvertisement = pendingLeafAdvertisement,
        )
    }

    /**
     * Where our own sender ratchet has got to, for the small per-send record.
     *
     * Null before this leaf has sent anything at the current epoch: there is no
     * position yet, and the full state already says so.
     */
    public fun exportOwnSenderRatchet(): OwnSenderRatchet? {
        val state = secretTree.exportSenderStates()[myLeafIndex] ?: return null
        return OwnSenderRatchet(
            epoch = epoch,
            leafIndex = myLeafIndex,
            treeBinder = OwnSenderRatchet.binderFor(epochSecrets.encryptionSecret),
            handshakeSecret = state.handshakeSecret,
            handshakeGeneration = state.handshakeGeneration,
            applicationSecret = state.applicationSecret,
            applicationGeneration = state.applicationGeneration,
        )
    }

    /**
     * Apply a per-send ratchet record saved after the full state it accompanies.
     *
     * Refuses anything that is not demonstrably about this exact position. A
     * different leaf, a different epoch, or a different SecretTree at the same
     * epoch — which convergence produces when it swaps one epoch-N state for a
     * rival one after a fork — all mean the record describes a ratchet that no
     * longer exists. A chain already at or past the recorded generation means
     * the state was the fresher of the two.
     *
     * When it does apply, each chain independently takes whichever side is
     * further along. That is what makes this safe to do at all — the operation
     * can only skip generations FORWARD. Skipping forward wastes key material;
     * going backwards would re-emit a generation already used, which reuses an
     * AEAD key+nonce pair and is the failure this record exists to prevent.
     *
     * @return true when the position moved.
     */
    public fun restoreOwnSenderRatchet(record: OwnSenderRatchet): Boolean {
        if (record.epoch != epoch || record.leafIndex != myLeafIndex) return false
        if (!constantTimeEquals(record.treeBinder, OwnSenderRatchet.binderFor(epochSecrets.encryptionSecret))) return false

        val current = secretTree.exportSenderStates()[myLeafIndex]
        if (current == null) {
            secretTree.importSenderStates(
                mapOf(
                    myLeafIndex to
                        SenderRatchetState(
                            handshakeSecret = record.handshakeSecret,
                            handshakeGeneration = record.handshakeGeneration,
                            applicationSecret = record.applicationSecret,
                            applicationGeneration = record.applicationGeneration,
                        ),
                ),
            )
            return true
        }

        val handshakeAhead = record.handshakeGeneration > current.handshakeGeneration
        val applicationAhead = record.applicationGeneration > current.applicationGeneration
        if (!handshakeAhead && !applicationAhead) return false

        secretTree.importSenderStates(
            mapOf(
                myLeafIndex to
                    SenderRatchetState(
                        handshakeSecret = if (handshakeAhead) record.handshakeSecret else current.handshakeSecret,
                        handshakeGeneration = if (handshakeAhead) record.handshakeGeneration else current.handshakeGeneration,
                        applicationSecret = if (applicationAhead) record.applicationSecret else current.applicationSecret,
                        applicationGeneration = if (applicationAhead) record.applicationGeneration else current.applicationGeneration,
                    ),
            ),
        )
        return true
    }

    /**
     * Drop every direct-path private key that is no longer the private half of
     * the key the tree holds at that node: the node was blanked (an Update or
     * Remove), replaced (someone else's UpdatePath), or is gone (truncation).
     *
     * A stale key can never decrypt anything addressed to the node, and RFC
     * 9420 §7.5 requires deleting replaced key material, so after every change
     * to the tree this is the only rule that decides what we keep.
     */
    private fun prunePathKeys() {
        val iterator = pathPrivateKeys.entries.iterator()
        while (iterator.hasNext()) {
            val (node, key) = iterator.next()
            if (node >= BinaryTree.nodeCount(maxOf(tree.leafCount, 1)) || !holdsPathKey(node, key)) iterator.remove()
        }
        pathPublicKeys.keys.retainAll(pathPrivateKeys.keys)
    }

    /**
     * The public half of each [pathPrivateKeys] entry, so [prunePathKeys] compares bytes instead
     * of deriving a public key (a whole X-Wing key generation on `0x0020`) for every held key on
     * every commit. In memory only, never persisted: an entry is good while its node still holds
     * the very same private key array, and one is derived on first use after a restore.
     */
    private val pathPublicKeys: MutableMap<Int, PathPublicKey> = mutableMapOf()

    private class PathPublicKey(
        val privateKey: ByteArray,
        val publicKey: ByteArray,
    )

    /** Records [publicKey] as the public half of [privateKey], held for [node]. */
    private fun rememberPathPublicKey(
        node: Int,
        privateKey: ByteArray,
        publicKey: ByteArray,
    ) {
        pathPublicKeys[node] = PathPublicKey(privateKey, publicKey)
    }

    /**
     * Records the public halves of [keys], keys whose public half TreeKEM has just checked
     * against the one the tree holds at each node (a decrypted UpdatePath, a Welcome's path
     * secret).
     */
    private fun rememberPathPublicKeysFromTree(keys: Map<Int, ByteArray>) {
        for ((node, privateKey) in keys) {
            tree.parentEncryptionKeyOf(node)?.let { rememberPathPublicKey(node, privateKey, it) }
        }
    }

    /** [TreeKem.holdsKeyFor], with the public half from [pathPublicKeys] when it is known. */
    private fun holdsPathKey(
        node: Int,
        privateKey: ByteArray,
    ): Boolean {
        val treeKey = tree.parentEncryptionKeyOf(node) ?: return false
        if (privateKey.size != suite.kemPrivateKeyLength) return false
        val publicKey =
            pathPublicKeys[node]?.takeIf { it.privateKey === privateKey }?.publicKey
                ?: suite.hpkePublicKey(privateKey).also { rememberPathPublicKey(node, privateKey, it) }
        return publicKey.contentEquals(treeKey)
    }

    /** The private key we hold for [nodeIndex] in the current tree, or null. */
    private fun privateKeyFor(nodeIndex: Int): ByteArray? = if (nodeIndex == BinaryTree.leafToNode(myLeafIndex)) encryptionPrivateKey else pathPrivateKeys[nodeIndex]

    // --- Atomic state changes ---

    /** Everything a commit (ours or a peer's) may change, captured so it can be restored. */
    private class StateSnapshot(
        val tree: RatchetTree.Snapshot,
        val groupContext: GroupContext,
        val myLeafIndex: Int,
        val epochSecrets: EpochSecrets,
        val secretTree: SecretTree,
        val initSecret: ByteArray,
        val signingPrivateKey: ByteArray,
        val encryptionPrivateKey: ByteArray,
        val interimTranscriptHash: ByteArray,
        val pendingProposals: List<PendingProposal>,
        val retainedEpochs: List<RetainedEpochReceiverData>,
        val sentApplicationMessages: Map<String, SentApplicationMessage>,
        val pendingSigningKey: ByteArray?,
        val pendingEncryptionKey: ByteArray?,
        val pathPrivateKeys: Map<Int, ByteArray>,
        val pendingLeafAdvertisement: Pair<Capabilities, List<Extension>>?,
        val reInitPending: Proposal.ReInit?,
        val resumptionPsks: Map<Long, ByteArray>,
        val pendingUpdateKeys: Map<String, PendingUpdateKeys>,
        val removedFromGroup: Boolean,
    )

    private fun captureState(): StateSnapshot =
        StateSnapshot(
            tree = tree.snapshot(),
            groupContext = groupContext,
            myLeafIndex = myLeafIndex,
            epochSecrets = epochSecrets,
            secretTree = secretTree,
            initSecret = initSecret,
            signingPrivateKey = signingPrivateKey,
            encryptionPrivateKey = encryptionPrivateKey,
            interimTranscriptHash = interimTranscriptHash,
            pendingProposals = pendingProposals.toList(),
            retainedEpochs = retainedEpochs.toList(),
            sentApplicationMessages = sentApplicationMessages.toMap(),
            pendingSigningKey = pendingSigningKey,
            pendingEncryptionKey = pendingEncryptionKey,
            pathPrivateKeys = pathPrivateKeys.toMap(),
            pendingLeafAdvertisement = pendingLeafAdvertisement,
            reInitPending = reInitPending,
            resumptionPsks = resumptionPsks.toMap(),
            pendingUpdateKeys = pendingUpdateKeys.toMap(),
            removedFromGroup = removedFromGroup,
        )

    private fun restoreState(s: StateSnapshot) {
        tree.restoreFrom(s.tree)
        groupContext = s.groupContext
        myLeafIndex = s.myLeafIndex
        epochSecrets = s.epochSecrets
        secretTree = s.secretTree
        initSecret = s.initSecret
        signingPrivateKey = s.signingPrivateKey
        encryptionPrivateKey = s.encryptionPrivateKey
        interimTranscriptHash = s.interimTranscriptHash
        pendingProposals.clear()
        pendingProposals.addAll(s.pendingProposals)
        retainedEpochs.clear()
        retainedEpochs.addAll(s.retainedEpochs)
        sentApplicationMessages.clear()
        sentApplicationMessages.putAll(s.sentApplicationMessages)
        sentApplicationBytes = s.sentApplicationMessages.values.sumOf { it.size }
        pendingSigningKey = s.pendingSigningKey
        pendingEncryptionKey = s.pendingEncryptionKey
        pathPrivateKeys.clear()
        pathPrivateKeys.putAll(s.pathPrivateKeys)
        pendingLeafAdvertisement = s.pendingLeafAdvertisement
        reInitPending = s.reInitPending
        resumptionPsks.clear()
        resumptionPsks.putAll(s.resumptionPsks)
        pendingUpdateKeys.clear()
        pendingUpdateKeys.putAll(s.pendingUpdateKeys)
        removedFromGroup = s.removedFromGroup
    }

    /**
     * Runs [block] and, if it throws, puts every piece of group state back the
     * way it was: a commit that fails half-way must not leave the tree one
     * epoch ahead of the key schedule.
     */
    private inline fun <T> atomically(block: () -> T): T {
        val before = captureState()
        try {
            return block()
        } catch (t: Throwable) {
            restoreState(before)
            throw t
        }
    }

    /** The current epoch's receiver data. Taken before a commit changes anything, kept once it has applied. */
    private fun captureRetainedEpoch(): RetainedEpochReceiverData {
        val w = TlsWriter()
        tree.encodeTls(w)
        return RetainedEpochReceiverData(
            epoch = epoch,
            senderDataSecret = epochSecrets.senderDataSecret,
            encryptionSecret = epochSecrets.encryptionSecret,
            exporterSecret = epochSecrets.exporterSecret,
            resumptionPsk = epochSecrets.resumptionPsk,
            groupContext = groupContext,
            treeBytes = w.toByteArray(),
            senderRatchetStates = secretTree.exportSenderStates(),
            skippedApplicationSecrets = secretTree.exportSkippedApplicationSecrets(),
            nodeSecrets = secretTree.exportNodeSecrets(),
        )
    }

    private fun pushRetainedEpoch(retained: RetainedEpochReceiverData) {
        retainedEpochs.removeAll { it.epoch == retained.epoch }
        retainedEpochs.addLast(retained)
        while (retainedEpochs.size > RETAIN_EPOCHS) retainedEpochs.removeFirst()
    }

    /** Receiver data of the retained former epochs, oldest first. */
    public fun retainedEpochs(): List<RetainedEpochReceiverData> = retainedEpochs.toList()

    /**
     * Extract retained epoch secrets for late-message decryption.
     *
     * Call this BEFORE an epoch transition to capture the outgoing epoch's
     * decryption secrets. These are kept in a bounded window by [MlsGroupManager].
     */
    public fun retainedSecrets(): RetainedEpochSecrets =
        RetainedEpochSecrets(
            epoch = epoch,
            senderDataSecret = epochSecrets.senderDataSecret,
            encryptionSecret = epochSecrets.encryptionSecret,
            leafCount = tree.leafCount,
            exporterSecret = epochSecrets.exporterSecret,
        )

    public val memberCount: Int
        get() {
            var count = 0
            for (i in 0 until tree.leafCount) {
                if (tree.getLeaf(i) != null) count++
            }
            return count
        }

    /**
     * The ReInit proposal of the last commit, once one has been committed.
     *
     * RFC 9420 §11.2: from then on this group MUST NOT be used to send
     * messages; [encrypt] and [commit] refuse, and the members move to the new
     * group the committer creates (joined with a resumption PSK of usage
     * `reinit`, see [proposeResumptionPsk]).
     */
    public var reInitPending: Proposal.ReInit? = null
        private set

    /** The epoch authenticator (RFC 9420 §8.7), for out-of-band comparison between members. */
    public val epochAuthenticator: ByteArray get() = epochSecrets.epochAuthenticator.copyOf()

    /**
     * Register an external pre-shared key (RFC 9420 §8.4) under [pskId], for
     * PreSharedKey proposals and Welcomes that name it.
     */
    public fun registerPsk(
        pskId: ByteArray,
        psk: ByteArray,
    ) {
        pskStore[PreSharedKeyId.External(pskId, ByteArray(0)).identityKey()] = psk
    }

    /**
     * Register the `resumption_psk` of epoch [epoch] of ANOTHER group
     * [groupId] (a ReInit or branch predecessor). This group's own former
     * epochs are remembered automatically.
     */
    public fun registerResumptionPsk(
        groupId: ByteArray,
        epoch: Long,
        psk: ByteArray,
    ) {
        pskStore[PreSharedKeyId.Resumption(PreSharedKeyId.USAGE_APPLICATION, groupId, epoch, ByteArray(0)).identityKey()] = psk
    }

    /** The `resumption_psk` of the current epoch, which a ReInit or branch successor group names. */
    public val resumptionPsk: ByteArray get() = epochSecrets.resumptionPsk.copyOf()

    /** Whether [wipeResumptionPsks] erased this epoch's `resumption_psk` (empty from then on). */
    public val resumptionPskWiped: Boolean get() = epochSecrets.resumptionPsk.isEmpty()

    /**
     * Erase every `resumption_psk` this group holds of its own epochs (RFC 9420 §8.6): the
     * current epoch's, those of the former epochs kept for resumption proposals, and those the
     * retained epochs carry, including the copies inside a staged commit. Each secret is
     * zeroed in place and replaced by an empty value, so [saveState] writes the same layout
     * with nothing in it, and a restored group stays wiped.
     *
     * For a group a ReInit retired once its successor is running (or abandoned): from then on
     * no successor or branch can be created from this group ([reinit], [branch]), joined with
     * it as the predecessor, or name one of its epochs in a PreSharedKey proposal. Everything
     * else (reading retained epochs, exporting secrets) is unchanged. A later commit in this
     * group derives a fresh `resumption_psk` for its new epoch.
     */
    public fun wipeResumptionPsks() {
        pendingCommit?.let { staged ->
            val current = captureState()
            restoreState(staged.after)
            wipeLiveResumptionPsks()
            val wipedAfter = captureState()
            restoreState(current)
            pendingCommit = StagedCommit(staged.fromEpoch, staged.result, wipedAfter)
        }
        wipeLiveResumptionPsks()
    }

    private fun wipeLiveResumptionPsks() {
        epochSecrets.resumptionPsk.fill(0)
        epochSecrets = epochSecrets.copy(resumptionPsk = ByteArray(0))
        resumptionPsks.values.forEach { it.fill(0) }
        resumptionPsks.clear()
        val retained =
            retainedEpochs.map {
                it.resumptionPsk.fill(0)
                it.copy(resumptionPsk = ByteArray(0))
            }
        retainedEpochs.clear()
        retainedEpochs.addAll(retained)
    }

    /** The secret value of [id], or null when this group cannot supply it. */
    private fun resolvePsk(id: PreSharedKeyId): ByteArray? =
        when (id) {
            is PreSharedKeyId.External -> {
                pskStore[id.identityKey()]
            }

            is PreSharedKeyId.Resumption -> {
                // A member's own epochs, otherwise what it was given: a reinit or branch PSK names
                // the predecessor, which a ReInit may leave our group_id, and an external joiner
                // (no leaf yet) holds no epochs of the group it joins.
                if (id.usage == PreSharedKeyId.USAGE_APPLICATION && myLeafIndex >= 0 && id.pskGroupId.contentEquals(groupId)) {
                    ownResumptionPsk(id)
                } else {
                    pskStore[PreSharedKeyId.Resumption(PreSharedKeyId.USAGE_APPLICATION, id.pskGroupId, id.pskEpoch, ByteArray(0)).identityKey()]
                }
            }
        }

    private fun requirePsk(id: PreSharedKeyId): ByteArray = resolvePsk(id) ?: throw IllegalStateException("PSK not available: ${id.identityKey()}")

    /** Remember the outgoing epoch's resumption PSK before the key schedule moves on. */
    private fun rememberResumptionPsk() {
        resumptionPsks[epoch] = epochSecrets.resumptionPsk
        while (resumptionPsks.size > RESUMPTION_PSK_EPOCHS) resumptionPsks.remove(resumptionPsks.keys.min())
    }

    /**
     * Get the list of members (leaf index -> LeafNode).
     */
    public fun members(): List<Pair<Int, LeafNode>> {
        val result = mutableListOf<Pair<Int, LeafNode>>()
        for (i in 0 until tree.leafCount) {
            val leaf = tree.getLeaf(i)
            if (leaf != null) {
                result.add(i to leaf)
            }
        }
        return result
    }

    // --- Key Package Generation ---

    /**
     * Create a new KeyPackage in this group's ciphersuite, under its policy,
     * with a fresh leaf signature key. [signingKey] is ignored, kept for
     * source compatibility; prefer the companion
     * [MlsGroup.Companion.createKeyPackage], which needs no group.
     */
    public fun createKeyPackage(
        identity: ByteArray,
        signingKey: ByteArray,
        leafExtensions: List<Extension> = emptyList(),
        capabilities: Capabilities = policy.defaultLeafCapabilities,
        keyPackageExtensions: List<Extension> = emptyList(),
        /** The leaf's lifetime. Null uses the Marmot window (84 days, backdated an hour for clock skew). */
        lifetime: Lifetime? = null,
    ): KeyPackageBundle = Companion.createKeyPackage(identity, cipherSuite, policy, null, leafExtensions, capabilities, keyPackageExtensions, lifetime)

    /**
     * Create a new KeyPackage in this group's ciphersuite, under its policy,
     * whose leaf signs with [leafSignatureKeyPair], a key pair of this
     * group's suite. [signingKey] is ignored.
     *
     * A current-profile leaf must carry an account identity proof over its
     * OWN signature key, and that proof is produced by an account signer
     * that may be remote. So the caller generates the keypair, signs the
     * proof against its public half, and hands both back here — the proof
     * cannot be computed after the fact by code that only sees the leaf.
     */
    public fun createKeyPackage(
        identity: ByteArray,
        signingKey: ByteArray,
        leafSignatureKeyPair: SignatureKeyPair,
        leafExtensions: List<Extension> = emptyList(),
        capabilities: Capabilities = policy.defaultLeafCapabilities,
        keyPackageExtensions: List<Extension> = emptyList(),
        lifetime: Lifetime? = null,
    ): KeyPackageBundle = Companion.createKeyPackage(identity, cipherSuite, policy, leafSignatureKeyPair, leafExtensions, capabilities, keyPackageExtensions, lifetime)

    /**
     * [createKeyPackage] with an Ed25519 leaf key, which only a `0x0001`
     * group can use; the KeyPackage is in this group's suite.
     */
    @Deprecated(
        "Pass a SignatureKeyPair, which every suite has.",
        ReplaceWith("createKeyPackage(identity, signingKey, SignatureKeyPair(leafSignatureKeyPair.privateKey, leafSignatureKeyPair.publicKey), leafExtensions, capabilities, keyPackageExtensions, lifetime)", "com.vitorpamplona.mls.crypto.SignatureKeyPair"),
    )
    public fun createKeyPackage(
        identity: ByteArray,
        signingKey: ByteArray,
        leafSignatureKeyPair: Ed25519KeyPair? = null,
        leafExtensions: List<Extension> = emptyList(),
        capabilities: Capabilities = policy.defaultLeafCapabilities,
        keyPackageExtensions: List<Extension> = emptyList(),
        lifetime: Lifetime? = null,
    ): KeyPackageBundle = Companion.createKeyPackage(identity, cipherSuite, policy, leafSignatureKeyPair?.let { SignatureKeyPair(it.privateKey, it.publicKey) }, leafExtensions, capabilities, keyPackageExtensions, lifetime)

    // --- Proposal Creation ---

    /**
     * Create an Add proposal for a new member.
     */
    public fun proposeAdd(keyPackageBytes: ByteArray): Proposal.Add {
        val reader = TlsReader(keyPackageBytes)
        val kp = MlsKeyPackage.decodeTls(reader)
        reader.requireFullyConsumed("KeyPackage")
        // RFC 9420 §10.1 + §7.3: refuse a KeyPackage every receiver would refuse.
        GroupValidation.validateKeyPackage(kp, groupContext, tree, policy, clock())
        val proposal = Proposal.Add(kp)
        pendingProposals.add(PendingProposal(proposal, myLeafIndex))
        return proposal
    }

    /**
     * Create a Remove proposal.
     */
    public fun proposeRemove(targetLeafIndex: Int): Proposal.Remove {
        require(targetLeafIndex != myLeafIndex) { "Use SelfRemove to remove yourself, not Remove" }
        require(targetLeafIndex in 0 until tree.leafCount && tree.getLeaf(targetLeafIndex) != null) {
            "Cannot remove blank leaf at index $targetLeafIndex"
        }
        val proposal = Proposal.Remove(targetLeafIndex)
        pendingProposals.add(PendingProposal(proposal, myLeafIndex))
        return proposal
    }

    /**
     * Create a SelfRemove proposal.
     *
     * Gated by [MlsGroupPolicy.authorizeSelfRemove], because a binding may
     * restrict who can leave unilaterally — Marmot makes an admin self-demote
     * through a GroupContextExtensions proposal first. Catching it here rather
     * than on arrival turns a commit every peer would refuse into a local
     * error.
     */
    public fun proposeSelfRemove(): Proposal.SelfRemove {
        policy.authorizeSelfRemove(view())
        val proposal = Proposal.SelfRemove()
        pendingProposals.add(PendingProposal(proposal, myLeafIndex))
        return proposal
    }

    /**
     * Create an Update proposal to rotate the signing key within the group.
     *
     * Per MIP-00, members SHOULD perform a self-update within 24 hours
     * of joining a group. This replaces the leaf node with fresh key material,
     * improving forward secrecy.
     *
     * The new signing key pair is generated internally and takes effect
     * after the next Commit.
     *
     * @return the Update proposal (already queued for the next commit)
     */
    public fun proposeSigningKeyRotation(): Proposal.Update {
        val newSigKp = suite.generateSignatureKeyPair()
        val newEncKp = suite.generateHpkeKeyPair()

        val currentLeaf = tree.getLeaf(myLeafIndex)
        val identity =
            (currentLeaf?.credential as? Credential.Basic)?.identity
                ?: ByteArray(0)

        // An Update replaces our leaf with fresh key material and nothing
        // else. Capabilities and leaf extensions (the account identity proof
        // among them) describe the member, not the keys, so they carry over.
        val newLeafNode =
            buildLeafNode(
                encryptionKey = newEncKp.publicKey,
                signatureKey = newSigKp.publicKey,
                identity = identity,
                source = LeafNodeSource.UPDATE,
                signingKey = newSigKp.privateKey,
                groupId = groupId,
                leafIndex = myLeafIndex,
                capabilities = currentLeaf?.capabilities ?: policy.defaultLeafCapabilities,
                leafExtensions = currentLeaf?.extensions ?: emptyList(),
                suite = suite,
            )

        val proposal = Proposal.Update(newLeafNode)
        pendingProposals.add(PendingProposal(proposal, myLeafIndex))

        // Stage the new keys. Our own commit folds the rotation into its
        // UpdatePath (RFC 9420 §12.2 forbids committing our own Update), and a
        // peer's commit that applies this Update by reference needs the keys
        // looked up by the new leaf's encryption key.
        pendingSigningKey = newSigKp.privateKey
        pendingEncryptionKey = newEncKp.privateKey
        pendingUpdateKeys[Hex.encode(newEncKp.publicKey)] = PendingUpdateKeys(newEncKp.publicKey, newEncKp.privateKey, newSigKp.privateKey)

        return proposal
    }

    /**
     * What our own leaf should advertise from the next commit on, replacing the
     * capabilities and leaf extensions that a commit's UpdatePath otherwise
     * carries over from our current leaf. Cleared by that commit.
     */
    private var pendingLeafAdvertisement: Pair<Capabilities, List<Extension>>? = null

    /**
     * Make the next [commit] replace our leaf with one advertising [capabilities]
     * and [leafExtensions] (keys are still rotated as usual). This is how a
     * member refreshes a stale leaf, for example to start advertising an app
     * component it gained support for after it joined: a LeafNode's
     * advertisement changes only through an Update or the UpdatePath of its own
     * Commit. Pass the extensions to keep, not only the changed one: whatever is
     * not passed is no longer on the leaf.
     */
    public fun advertiseInNextCommit(
        capabilities: Capabilities,
        leafExtensions: List<Extension>,
    ) {
        // Refused here, before anything changes: [commit] would only find out after it has
        // rotated our keys and rewritten the tree, which it cannot undo.
        val required = requiredAppComponents()
        val previous = tree.getLeaf(myLeafIndex)
        val mustKeep = previous?.let { leaf -> advertisedComponents(leaf).filter { it in required } } ?: required.toList()
        val offered = AppDataDictionary.fromExtensions(leafExtensions)?.let { ComponentsList.supportedOrRequired(it) }.orEmpty()
        val dropped = mustKeep.filterNot { it in offered }
        require(dropped.isEmpty()) {
            "The advertisement drops required app components " + dropped.joinToString { "0x" + it.toString(16).padStart(4, '0') }
        }
        pendingLeafAdvertisement = capabilities to leafExtensions
    }

    /**
     * Create a GroupContextExtensions proposal to update the group's extensions.
     * Used for changing group metadata (name, description, etc.) via MIP-01.
     */
    public fun proposeGroupContextExtensions(extensions: List<Extension>): Proposal.GroupContextExtensions {
        val proposal = Proposal.GroupContextExtensions(extensions)
        pendingProposals.add(PendingProposal(proposal, myLeafIndex))
        return proposal
    }

    /** The GroupContext `app_data_dictionary`, empty when the group carries none. */
    public fun appDataDictionary(): AppDataDictionary = AppDataDictionary.fromExtensionsOrEmpty(groupContext.extensions)

    /**
     * Propose setting one GroupContext app component to [data].
     *
     * [data] is the update payload. For most components (and by default) it
     * is the component's new value; a component whose update is a diff is
     * resolved against the current value by the group's
     * [MlsGroupPolicy.resolveAppDataUpdate], here and on every receiver.
     *
     * This is the MLS mechanism only. Marmot's own authorization — most
     * component changes are admin-gated, and the resulting state still has to
     * satisfy every component's validation rules — is layered on top and is
     * not enforced here.
     */
    public fun proposeAppDataUpdate(
        componentId: Int,
        data: ByteArray,
    ): Proposal.AppDataUpdate {
        val proposal = Proposal.AppDataUpdate.update(componentId, data)
        pendingProposals.add(PendingProposal(proposal, myLeafIndex))
        return proposal
    }

    /** Propose dropping one GroupContext app component entirely. */
    public fun proposeAppDataRemoval(componentId: Int): Proposal.AppDataUpdate {
        val proposal = Proposal.AppDataUpdate.remove(componentId)
        pendingProposals.add(PendingProposal(proposal, myLeafIndex))
        return proposal
    }

    /**
     * Create a PSK proposal to include a pre-shared key in the next epoch.
     * The PSK must be registered via registerPsk() before committing.
     */
    public fun proposePsk(
        pskId: ByteArray,
        pskNonce: ByteArray = suite.randomBytes(suite.hashLength),
    ): Proposal.Psk {
        val proposal = Proposal.Psk(PreSharedKeyId.External(pskId, pskNonce))
        pendingProposals.add(PendingProposal(proposal, myLeafIndex))
        return proposal
    }

    /**
     * Propose folding the `resumption_psk` of epoch [pskEpoch] of group
     * [pskGroupId] into the next epoch (RFC 9420 §8.6). A regular commit
     * only takes usage `application`; `reinit` and `branch` belong to the
     * first commit of a successor group.
     */
    public fun proposeResumptionPsk(
        pskEpoch: Long,
        pskGroupId: ByteArray = groupId,
        usage: Int = PreSharedKeyId.USAGE_APPLICATION,
        pskNonce: ByteArray = suite.randomBytes(suite.hashLength),
    ): Proposal.Psk {
        val proposal = Proposal.Psk(PreSharedKeyId.Resumption(usage, pskGroupId, pskEpoch, pskNonce))
        pendingProposals.add(PendingProposal(proposal, myLeafIndex))
        return proposal
    }

    /**
     * Propose a proposal type this engine has no struct for (see
     * [Proposal.Custom]). Every member must list [proposalType] in its leaf
     * capabilities, or the commit carrying it is invalid.
     */
    public fun proposeCustom(
        proposalType: Int,
        data: ByteArray,
    ): Proposal.Custom {
        val proposal = Proposal.Custom(proposalType, data)
        pendingProposals.add(PendingProposal(proposal, myLeafIndex))
        return proposal
    }

    /**
     * Create a ReInit proposal to reinitialize the group with new parameters.
     * After the commit containing this proposal is processed, the group enters
     * a reinitialization state and a new group must be created.
     *
     * [newCipherSuite] defaults to this group's own suite: a move to another
     * suite, a post-quantum group's to a classical one above all, is always
     * asked for by name.
     */
    public fun proposeReInit(
        newGroupId: ByteArray = suite.randomBytes(32),
        newVersion: Int = 1,
        newCipherSuite: MlsCipherSuite = cipherSuite,
        newExtensions: List<Extension> = emptyList(),
    ): Proposal.ReInit {
        val proposal = Proposal.ReInit(newGroupId, newVersion, newCipherSuite.id, newExtensions)
        requireSupportedReInit(proposal)
        pendingProposals.add(PendingProposal(proposal, myLeafIndex))
        return proposal
    }

    /** Binary compatibility with 1.6.0, whose suite was an `Int` that defaulted to `0x0001`; it now defaults to this group's suite. */
    @Deprecated("Pass the MlsCipherSuite.", level = DeprecationLevel.HIDDEN)
    public fun proposeReInit(
        newGroupId: ByteArray = suite.randomBytes(32),
        newVersion: Int = 1,
        newCipherSuite: Int = cipherSuite.id,
        newExtensions: List<Extension> = emptyList(),
    ): Proposal.ReInit = proposeReInit(newGroupId, newVersion, MlsCipherSuite.forId(newCipherSuite), newExtensions)

    /**
     * A ReInit to a version or suite this engine cannot run would leave the
     * group closed with no successor anyone here can create or join
     * ([reinit] could only fail), so it is refused when proposed, received or
     * committed rather than once the group is already closed.
     */
    private fun requireSupportedReInit(proposal: Proposal.ReInit) {
        require(proposal.version >= groupContext.version) { "ReInit to an older protocol version" }
        require(proposal.version == GroupValidation.MLS_VERSION) { "ReInit to protocol version ${proposal.version}, which this engine does not implement" }
        require(MlsCipherSuite.forIdOrNull(proposal.cipherSuite) != null) {
            "ReInit to ciphersuite 0x${proposal.cipherSuite.toString(16).padStart(4, '0')}, which this engine does not implement"
        }
    }

    // --- Successor groups (RFC 9420 §11) ---

    /** What creating a successor group produced: the new group, and the commit that took it to epoch 1. */
    public class SuccessorGroup(
        public val group: MlsGroup,
        public val commit: CommitResult,
    )

    /**
     * Create the group a committed ReInit asks for (RFC 9420 §11.2), adding
     * the members whose [keyPackages] are given — every other member of this
     * group, in the new group's version and ciphersuite. Members join it with
     * [joinSuccessor] on [CommitResult.welcomeBytes].
     *
     * The new group's first commit carries this group's final resumption PSK
     * with usage `reinit`, which ties the two groups' key schedules together.
     */
    public fun reinit(
        keyPackages: List<ByteArray>,
        includeRatchetTreeInWelcome: Boolean = true,
    ): SuccessorGroup = reinit(keyPackages, includeRatchetTreeInWelcome, creator = null)

    /**
     * [reinit] with the creator's leaf in the new group chosen by the caller: a binding that
     * names the new group's creator before the ReInit is committed (in the ReInit's extensions,
     * say) passes the [SuccessorCreator] whose key it named. Null keeps [reinit]'s leaf: this
     * member's credential, capabilities and leaf extensions, and its signature key when the suite
     * stays, a fresh one otherwise.
     */
    public fun reinit(
        keyPackages: List<ByteArray>,
        includeRatchetTreeInWelcome: Boolean,
        creator: SuccessorCreator?,
    ): SuccessorGroup {
        val reinit = checkNotNull(reInitPending) { "No ReInit has been committed in this group" }
        require(reinit.version == GroupValidation.MLS_VERSION && MlsCipherSuite.forIdOrNull(reinit.cipherSuite) != null) {
            "This engine implements only MLS 1.0 with ciphersuites ${MlsCipherSuite.SUPPORTED_IDS.joinToString { "0x" + it.toString(16).padStart(4, '0') }}"
        }
        return createSuccessor(reinit.groupId, reinit.extensions, PreSharedKeyId.USAGE_REINIT, keyPackages, includeRatchetTreeInWelcome, MlsCipherSuite.forId(reinit.cipherSuite), creator)
    }

    /**
     * The creator's own leaf in a successor group, for [reinit]: its signature key pair, of the new
     * group's suite, its leaf extensions and capabilities, and whether its first commit sends an
     * UpdatePath when one is optional (see [commit]'s `pathWhenOptional`).
     */
    public class SuccessorCreator(
        public val signatureKeyPair: SignatureKeyPair,
        public val leafExtensions: List<Extension>,
        public val capabilities: Capabilities,
        public val pathWhenOptional: Boolean = true,
    )

    /**
     * Sign [content] with this member's own leaf signature key, under [label] (RFC 9420 §5.1.2
     * `SignWithLabel`, in this group's suite). For a binding's own statements bound to a leaf, such
     * as a proof that the holder of this leaf also holds a key in another group; anyone verifies
     * it with [MlsCipherSuite.verifyWithLabel] and the leaf's `signature_key`.
     */
    public fun signWithOwnLeafKey(
        label: String,
        content: ByteArray,
    ): ByteArray {
        check(isLocalMember()) { "Not a member of this group" }
        return suite.signWithLabel(signingPrivateKey, label, content)
    }

    /**
     * Branch a new group off this one (RFC 9420 §11.3) with a subset of its
     * members, whose [keyPackages] are given. This group carries on unchanged.
     */
    public fun branch(
        keyPackages: List<ByteArray>,
        newGroupId: ByteArray = suite.randomBytes(32),
        extensions: List<Extension> = groupContext.extensions,
        includeRatchetTreeInWelcome: Boolean = true,
    ): SuccessorGroup = createSuccessor(newGroupId, extensions, PreSharedKeyId.USAGE_BRANCH, keyPackages, includeRatchetTreeInWelcome)

    // --- Fork recovery ---
    //
    // A group forks when members merge different commits for the same epoch:
    // from then on each side holds keys the other cannot use. Neither helper
    // detects a fork or decides which side is right; that is the
    // application's (see docs/guide/fork-recovery.md).

    /**
     * The members outside [ownPartition]: the ones a fork left on the other
     * side, whom [recoverForkByReadding] removes and re-adds.
     */
    public fun forkComplement(ownPartition: Collection<Int>): List<Pair<Int, LeafNode>> {
        val members = members()
        val occupied = members.map { it.first }.toSet()
        require(ownPartition.all { it in occupied }) { "Every leaf in the partition must be a member" }
        require(myLeafIndex in ownPartition) { "Our own leaf belongs to our partition" }
        return members.filter { it.first !in ownPartition }
    }

    /**
     * Repair a fork by removing every member outside [ownPartition] — the
     * leaves that merged a different commit than we did, ours included in
     * the partition — and adding them back from fresh [keyPackages], in one
     * commit (in the policy's outgoing wire format).
     *
     * The commit carries whatever proposals were already pending too. The
     * re-added members join from its Welcome with [processWelcome]; the rest
     * of our partition processes the commit. Cheap, but only as good as the
     * application's knowledge of who is on which side. Nothing changes if
     * building the commit fails.
     */
    public fun recoverForkByReadding(
        ownPartition: Collection<Int>,
        keyPackages: List<ByteArray>,
        includeRatchetTreeInWelcome: Boolean = true,
    ): CommitResult {
        val complement = forkComplement(ownPartition)
        val before = captureState()
        try {
            complement.forEach { proposeRemove(it.first) }
            keyPackages.forEach { proposeAdd(it) }
            return commit(includeRatchetTreeInWelcome = includeRatchetTreeInWelcome)
        } catch (t: Throwable) {
            restoreState(before)
            throw t
        }
    }

    /**
     * Repair a fork by starting over: a new group with this one's
     * [extensions] (adjust them when they name the old group) and this
     * member's leaf, adding everyone else from fresh [keyPackages]. Members
     * join with a plain [processWelcome] — unlike [branch], no resumption PSK
     * ties the groups together, since the forked members cannot supply it.
     *
     * Costlier than [recoverForkByReadding], but needs no knowledge of the
     * partitions. This group carries on unchanged; leave it once the new one
     * is running.
     */
    public fun reboot(
        keyPackages: List<ByteArray>,
        newGroupId: ByteArray = suite.randomBytes(32),
        extensions: List<Extension> = groupContext.extensions,
        includeRatchetTreeInWelcome: Boolean = true,
    ): SuccessorGroup = createSuccessor(newGroupId, extensions, usage = null, keyPackages, includeRatchetTreeInWelcome)

    /** The members [reboot] has to re-invite: everyone but us. */
    public fun rebootMembers(): List<Pair<Int, LeafNode>> = members().filter { it.first != myLeafIndex }

    /** A new group seeded from this one; [usage] names the resumption PSK linking them, null for none. */
    private fun createSuccessor(
        newGroupId: ByteArray,
        extensions: List<Extension>,
        usage: Int?,
        keyPackages: List<ByteArray>,
        includeRatchetTreeInWelcome: Boolean,
        newSuite: MlsCipherSuite = suite,
        creator: SuccessorCreator? = null,
    ): SuccessorGroup {
        check(usage == null || epochSecrets.resumptionPsk.isNotEmpty()) { "This group's resumption PSK was wiped: it founds no successor" }
        val myLeaf = checkNotNull(tree.getLeaf(myLeafIndex)) { "Not a member of this group" }
        val identity = (myLeaf.credential as? Credential.Basic)?.identity ?: throw IllegalStateException("Successor groups need a BasicCredential leaf")
        if (creator != null) {
            val keys = creator.signatureKeyPair
            require(keys.publicKey.size == newSuite.signaturePublicKeyLength && keys.privateKey.size == newSuite.signaturePrivateKeyLength) {
                "The creator's signature key pair is not of ciphersuite ${newSuite.name}"
            }
            require(newSuite.signaturePublicKey(keys.privateKey).contentEquals(keys.publicKey)) { "The creator's signature private key does not match its public key" }
        }
        val successor =
            create(
                identity = identity,
                // A ReInit into another suite needs a key of that suite's signature scheme.
                signingKey = creator?.signatureKeyPair?.privateKey ?: if (newSuite.id == suite.id) signingPrivateKey else null,
                initialExtensions = extensions,
                leafExtensions = creator?.leafExtensions ?: myLeaf.extensions,
                policy = policy,
                capabilities = creator?.capabilities ?: myLeaf.capabilities,
                requiredCapabilities = null,
                groupId = newGroupId,
                cipherSuite = newSuite,
            )
        if (usage != null) {
            successor.pskStore[PreSharedKeyId.Resumption(PreSharedKeyId.USAGE_APPLICATION, groupId, epoch, ByteArray(0)).identityKey()] = epochSecrets.resumptionPsk
            successor.pendingProposals.add(
                PendingProposal(
                    Proposal.Psk(PreSharedKeyId.Resumption(usage, groupId, epoch, newSuite.randomBytes(newSuite.hashLength))),
                    successor.myLeafIndex,
                ),
            )
        }
        keyPackages.forEach { successor.proposeAdd(it) }
        val commit = successor.commit(includeRatchetTreeInWelcome = includeRatchetTreeInWelcome, pathWhenOptional = creator?.pathWhenOptional ?: true)
        return SuccessorGroup(successor, commit)
    }

    /** The resumption PSK [id] names in THIS group, if we still hold that epoch. */
    private fun ownResumptionPsk(id: PreSharedKeyId.Resumption): ByteArray? {
        if (!id.pskGroupId.contentEquals(groupId)) return null
        // Empty once [wipeResumptionPsks] erased it: no PSK, not an all-zero one.
        return if (id.pskEpoch == epoch) epochSecrets.resumptionPsk.takeIf { it.isNotEmpty() } else resumptionPsks[id.pskEpoch]
    }

    /** RFC 9420 §12.4.3.1: the joined group is the successor its reinit/branch PSK says it is. */
    private fun verifySuccessor(
        newContext: GroupContext,
        newTree: RatchetTree,
        psks: List<PreSharedKeyId>,
    ) {
        val links = psks.filterIsInstance<PreSharedKeyId.Resumption>().filter { it.usage != PreSharedKeyId.USAGE_APPLICATION }
        val link = links.singleOrNull() ?: throw IllegalArgumentException("The Welcome names no single reinit or branch PSK")
        require(link.pskGroupId.contentEquals(groupId)) { "The Welcome resumes a different group" }

        val oldMembers = members().map { it.second.credential }.toSet()
        val newMembers = (0 until newTree.leafCount).mapNotNull { newTree.getLeaf(it)?.credential }.toSet()
        when (link.usage) {
            PreSharedKeyId.USAGE_REINIT -> {
                val reinit = requireNotNull(reInitPending) { "The predecessor's last commit carried no ReInit" }
                require(link.pskEpoch == epoch) { "A reinit PSK names the predecessor's final epoch" }
                require(newContext.groupId.contentEquals(reinit.groupId)) { "The new group_id isn't the one ReInit asked for" }
                require(newContext.version == reinit.version && newContext.cipherSuite == reinit.cipherSuite) { "The new version or ciphersuite isn't the one ReInit asked for" }
                require(newContext.extensions == reinit.extensions) { "The new GroupContext extensions aren't the ones ReInit asked for" }
                require(newMembers.containsAll(oldMembers)) { "A reinit group must keep every member of its predecessor" }
            }

            PreSharedKeyId.USAGE_BRANCH -> {
                require(newContext.version == groupContext.version && newContext.cipherSuite == groupContext.cipherSuite) {
                    "A branch keeps its predecessor's version and ciphersuite"
                }
                require(oldMembers.containsAll(newMembers)) { "A branch may only hold members of its predecessor" }
            }
        }
    }

    // --- Commit ---

    /** A commit built by [stageCommit] that has not been merged or cleared yet. */
    private class StagedCommit(
        val fromEpoch: Long,
        val result: CommitResult,
        val after: StateSnapshot,
    )

    private var pendingCommit: StagedCommit? = null

    /** Whether [stageCommit] built a commit that is waiting for [mergePendingCommit] or [clearPendingCommit]. */
    public val hasPendingCommit: Boolean get() = pendingCommit != null

    /**
     * Create a Commit of every pending proposal and apply it at once.
     *
     * Equivalent to [stageCommit] followed by [mergePendingCommit]: use those
     * two when the delivery service may refuse the commit (another member's
     * commit won the epoch), so the group can stay where it was.
     *
     * @param authenticatedData the commit's `authenticated_data`.
     * @param wireFormat [WireFormat.PUBLIC_MESSAGE] or [WireFormat.PRIVATE_MESSAGE]
     *   for [CommitResult.framedCommitBytes]; defaults to the policy's
     *   [WireFormatPolicy.outgoing].
     * @param includeRatchetTreeInWelcome whether the Welcome's GroupInfo
     *   carries the `ratchet_tree` extension; without it joiners need the
     *   tree delivered out of band (see [processWelcome]).
     * @param paddingLength zero bytes to pad a PrivateMessage commit with.
     */
    public fun commit(
        authenticatedData: ByteArray = ByteArray(0),
        wireFormat: WireFormat = policy.wireFormatPolicy.outgoing,
        includeRatchetTreeInWelcome: Boolean = true,
        paddingLength: Int = 0,
        /**
         * Whether to send an UpdatePath when RFC 9420 §12.4.1 makes it optional (a commit of
         * only Add, PreSharedKey and ReInit proposals). True by default, for forward secrecy;
         * false sends one only when the commit needs it, as a binding may require of a ReInit
         * commit or of a successor group's first commit.
         */
        pathWhenOptional: Boolean = true,
    ): CommitResult {
        val result = stageCommit(authenticatedData, wireFormat, includeRatchetTreeInWelcome, paddingLength, pathWhenOptional)
        mergePendingCommit()
        return result
    }

    /** Binary compatibility with the overload before [pathWhenOptional]. */
    @Deprecated("Binary compatibility: the overload without pathWhenOptional.", level = DeprecationLevel.HIDDEN)
    public fun commit(
        authenticatedData: ByteArray = ByteArray(0),
        wireFormat: WireFormat = policy.wireFormatPolicy.outgoing,
        includeRatchetTreeInWelcome: Boolean = true,
        paddingLength: Int = 0,
    ): CommitResult = commit(authenticatedData, wireFormat, includeRatchetTreeInWelcome, paddingLength, pathWhenOptional = true)

    /**
     * Build a Commit of every pending proposal WITHOUT applying it (RFC 9420
     * §12.4.1, §14).
     *
     * The group stays at its current epoch, still reading and sending there.
     * Once the delivery service confirms the commit, [mergePendingCommit]
     * moves the group to the new epoch; if another commit wins instead,
     * process that one (which discards this) or call [clearPendingCommit].
     * Receiving our own staged commit back (an echo of
     * [CommitResult.framedCommitBytes]) merges it.
     *
     * Nothing changes if building the commit fails.
     */
    public fun stageCommit(
        authenticatedData: ByteArray = ByteArray(0),
        wireFormat: WireFormat = policy.wireFormatPolicy.outgoing,
        includeRatchetTreeInWelcome: Boolean = true,
        paddingLength: Int = 0,
        /** See [commit]: false sends an UpdatePath only when the commit needs one. */
        pathWhenOptional: Boolean = true,
    ): CommitResult {
        check(pendingCommit == null) { "A staged commit is pending: merge or clear it first" }
        val before = captureState()
        try {
            val result = buildCommit(authenticatedData, wireFormat, includeRatchetTreeInWelcome, paddingLength, pathWhenOptional)
            val after = captureState()
            restoreState(before)
            pendingCommit = StagedCommit(before.groupContext.epoch, result, after)
            return result
        } catch (t: Throwable) {
            restoreState(before)
            throw t
        }
    }

    /** Binary compatibility with the overload before `pathWhenOptional`. */
    @Deprecated("Binary compatibility: the overload without pathWhenOptional.", level = DeprecationLevel.HIDDEN)
    public fun stageCommit(
        authenticatedData: ByteArray = ByteArray(0),
        wireFormat: WireFormat = policy.wireFormatPolicy.outgoing,
        includeRatchetTreeInWelcome: Boolean = true,
        paddingLength: Int = 0,
    ): CommitResult = stageCommit(authenticatedData, wireFormat, includeRatchetTreeInWelcome, paddingLength, pathWhenOptional = true)

    /** Move to the epoch the staged commit creates. */
    public fun mergePendingCommit() {
        val staged = checkNotNull(pendingCommit) { "No staged commit to merge" }
        check(epoch == staged.fromEpoch) { "The staged commit was built at epoch ${staged.fromEpoch}, the group is at $epoch" }
        // The epoch we leave is retained as it stands NOW, not as it stood when
        // the commit was staged: messages read since then advanced its ratchets.
        val leaving = captureRetainedEpoch()
        val retainedSoFar = retainedEpochs.toList()
        restoreState(staged.after)
        retainedEpochs.clear()
        retainedEpochs.addAll(retainedSoFar)
        pushRetainedEpoch(leaving)
        pendingCommit = null
    }

    /** Forget the staged commit; the group stays at its current epoch. */
    public fun clearPendingCommit() {
        pendingCommit = null
    }

    private fun buildCommit(
        authenticatedData: ByteArray,
        wireFormat: WireFormat,
        includeRatchetTreeInWelcome: Boolean,
        paddingLength: Int,
        pathWhenOptional: Boolean = true,
    ): CommitResult {
        require(wireFormat == WireFormat.PUBLIC_MESSAGE || wireFormat == WireFormat.PRIVATE_MESSAGE) {
            "A commit is sent as a PublicMessage or a PrivateMessage, not $wireFormat"
        }
        require(policy.wireFormatPolicy.accepts(wireFormat)) { "The group's wire format policy refuses a commit as $wireFormat" }
        check(isLocalMember()) { "Not a member of this group" }
        check(reInitPending == null) { "The group was reinitialized and must not be used to send (RFC 9420 §11.2)" }

        val retainedForThisEpoch = captureRetainedEpoch()

        // Publishers that outer-encrypt a commit do it under the epoch the
        // commit is sent in, so existing members can open it. See
        // CommitResult.preCommitExporterSecret.
        val preCommitExporterSecret =
            policy.commitExporter?.let { exporterSecret(it.label, it.context, it.length) } ?: ByteArray(0)

        // The commit is signed, MACed and (as a PrivateMessage) encrypted under
        // the epoch it is sent in. GroupContextExtensions mutate the context as
        // they apply, so capture it first.
        val preContext = groupContext
        val preContextBytes = preContext.toTlsBytes()
        val preSecrets = epochSecrets
        val preSecretTree = secretTree
        val preSigningKey = signingPrivateKey

        val proposals = selectProposalsForCommit()

        // RFC 9420 §12.4.1 requires a path for an empty commit and for Update,
        // Remove and GroupContextExtensions proposals; one is always allowed.
        // We send one for anything but a SelfRemove-only commit (forward
        // secrecy is the point of committing), and whenever our own leaf has
        // something to say: a signing-key rotation or a new advertisement.
        // With pathWhenOptional off, only when the commit needs one.
        val needsPath =
            pathRequiredFor(proposals) ||
                pendingLeafAdvertisement != null ||
                pendingSigningKey != null ||
                (pathWhenOptional && proposals.any { it.proposal !is Proposal.SelfRemove })

        // The application's gate on who may commit what. RFC 9420 has none of
        // its own, so a group with the default policy accepts any valid set.
        policy.authorizeCommit(view(), proposals, myLeafIndex, hasUpdatePath = needsPath)

        // Inline only what WE authored. A proposal from anyone else goes in by
        // REFERENCE: an inline proposal is attributed to the committer, so
        // inlining someone's SelfRemove would remove the committer instead.
        val proposalOrRefs =
            proposals.map { pending ->
                if (pending.isFrom(myLeafIndex)) {
                    ProposalOrRef.Inline(pending.proposal)
                } else {
                    ProposalOrRef.Reference(checkNotNull(pending.proposalRef(suite)))
                }
            }

        val applied = applyProposalList(proposals, committer = myLeafIndex)
        val pskSecret = KeySchedule.pskSecret(applied.psks.map { it to requirePsk(it) }, suite)

        var commitSecret = ByteArray(suite.hashLength)
        var generated: TreeKem.GeneratedPath? = null
        // Computed once, after the path merge: the provisional and the new
        // GroupContext share it.
        val newTreeHash by lazy { tree.treeHash(suite) }
        val updatePath: UpdatePath? =
            if (needsPath) {
                val previousLeaf = checkNotNull(tree.getLeaf(myLeafIndex)) { "Our leaf is blank" }
                val gen = TreeKem.generate(tree, myLeafIndex, suite = suite)
                val leafParentHash = TreeKem.mergePathKeys(tree, myLeafIndex, gen.nodeKeys.map { it.second }, suite)

                // RFC 9420 §7.5: the UpdatePath leaf REPLACES ours. It is the
                // same member, so everything that is not key material carries
                // over — credential, capabilities, leaf extensions — unless an
                // advertisement was queued. A signing-key rotation takes effect
                // here, since our own Update proposal cannot be committed.
                val effectiveSigningKey = pendingSigningKey ?: signingPrivateKey
                val newEncKp = suite.generateHpkeKeyPair()
                val newLeaf =
                    buildLeafNode(
                        encryptionKey = newEncKp.publicKey,
                        signatureKey = signatureKeys.signer(suite, effectiveSigningKey).publicKey,
                        identity = ByteArray(0),
                        credential = previousLeaf.credential,
                        source = LeafNodeSource.COMMIT,
                        signingKey = effectiveSigningKey,
                        signer = signatureKeys.signer(suite, effectiveSigningKey),
                        groupId = groupId,
                        leafIndex = myLeafIndex,
                        parentHash = leafParentHash,
                        capabilities = pendingLeafAdvertisement?.first ?: previousLeaf.capabilities,
                        leafExtensions = pendingLeafAdvertisement?.second ?: previousLeaf.extensions,
                        suite = suite,
                    )
                GroupValidation.validateLeafNode(newLeaf, LeafNodeSource.COMMIT, groupId, myLeafIndex, tree, myLeafIndex, groupContext.extensions, policy, now = null, suite = suite, signatureKeys = signatureKeys)
                tree.setLeaf(myLeafIndex, newLeaf)
                // Receivers hold our replacement leaf to the app-component rule;
                // refusing here keeps us from merging a commit every peer rejects.
                enforceRequiredAppComponents(requiredAppComponents(), emptySet(), mapOf(myLeafIndex to previousLeaf))

                encryptionPrivateKey = newEncKp.privateKey
                pathPrivateKeys.clear()
                pathPrivateKeys.putAll(gen.privateKeysByNode())
                gen.filteredPath.forEachIndexed { i, node -> rememberPathPublicKey(node, gen.nodeKeys[i].first, gen.nodeKeys[i].second) }

                // RFC 9420 §12.4.2: path secrets are encrypted under the
                // provisional GroupContext — new epoch, new tree hash, new
                // extensions, the OLD confirmed transcript hash.
                val provisional = groupContext.copy(epoch = preContext.epoch + 1, treeHash = newTreeHash).toTlsBytes()
                val nodes = TreeKem.encryptPathSecrets(tree, myLeafIndex, gen, applied.addedLeaves.map { it.first }.toSet(), provisional, suite)
                commitSecret = gen.commitSecret
                generated = gen
                UpdatePath(newLeaf, nodes)
            } else {
                null
            }
        prunePathKeys()

        // The application's rules on the state this commit produces. Receivers
        // run the same check, so refusing here keeps us from merging a commit
        // every peer rejects.
        policy.validateResultingState(preContext.extensions, proposals, myLeafIndex, view())

        val commitBytes = Commit(proposalOrRefs, updatePath).toTlsBytes()
        val content =
            FramedContent(
                groupId = preContext.groupId,
                epoch = preContext.epoch,
                sender = Sender(SenderType.MEMBER, myLeafIndex),
                authenticatedData = authenticatedData,
                contentType = ContentType.COMMIT,
                body = commitBytes,
            )
        // The signature is part of the transcript hash, so sign first.
        val signature = Framing.sign(signatureKeys.signer(suite, preSigningKey), wireFormat, content, preContextBytes)
        val confirmedTranscriptHash =
            suite.hash(interimTranscriptHash + Framing.confirmedTranscriptHashInput(wireFormat, content, signature))

        rememberResumptionPsk()
        groupContext =
            groupContext.copy(
                epoch = preContext.epoch + 1,
                treeHash = newTreeHash,
                confirmedTranscriptHash = confirmedTranscriptHash,
            )
        epochSecrets = KeySchedule(groupContext.toTlsBytes(), suite).deriveEpochSecrets(commitSecret, initSecret, pskSecret)
        initSecret = epochSecrets.initSecret
        secretTree = secretTreeFor(policy, epochSecrets.encryptionSecret, tree.leafCount, suite)
        pushRetainedEpoch(retainedForThisEpoch)

        val confirmationTag = computeConfirmationTag(epochSecrets.confirmationKey, confirmedTranscriptHash, suite)
        interimTranscriptHash = interimTranscriptHashOf(confirmedTranscriptHash, confirmationTag, suite)

        val framedCommitBytes =
            when (wireFormat) {
                WireFormat.PRIVATE_MESSAGE -> {
                    val keyNonce = preSecretTree.nextHandshakeKeyNonce(myLeafIndex)
                    MlsMessage
                        .fromPrivateMessage(
                            PrivateMessageCodec.seal(content, signature, confirmationTag, keyNonce, preSecrets.senderDataSecret, paddingLength, suite = suite),
                        ).toTlsBytes()
                }

                else -> {
                    val membershipTag = Framing.membershipTag(preSecrets.membershipKey, content, preContextBytes, signature, confirmationTag, suite)
                    MlsMessage.fromPublicMessage(Framing.publicMessage(content, signature, confirmationTag, membershipTag)).toTlsBytes()
                }
            }

        // The new epoch's leaf carries the rotated signature key, so from here
        // on — the Welcome's GroupInfo first — we sign with it. The commit
        // itself was signed above with the key of the epoch it leaves.
        pendingSigningKey?.let { signingPrivateKey = it }
        val welcomeBytes =
            if (applied.addedLeaves.isNotEmpty()) {
                buildWelcome(applied.addedLeaves, generated, applied.psks, includeRatchetTreeInWelcome)
            } else {
                null
            }

        // Path secrets and the commit secret are spent once the Welcome is built.
        generated?.pathSecrets?.forEach { it.fill(0) }
        commitSecret.fill(0)
        pendingSigningKey = null
        pendingEncryptionKey = null
        pendingLeafAdvertisement = null
        pendingUpdateKeys.clear()
        pendingProposals.clear()
        forgetSentApplicationMessages()
        applied.reInit?.let { reInitPending = it }

        return CommitResult(
            commitBytes = commitBytes,
            welcomeBytes = welcomeBytes,
            groupInfoBytes = null,
            framedCommitBytes = framedCommitBytes,
            preCommitExporterSecret = preCommitExporterSecret,
        )
    }

    /**
     * The pending proposals a commit of ours can carry, chosen the way RFC 9420
     * §12.2 asks a committer to when the pool holds conflicting ones: a Remove
     * beats an Update of the same leaf, a SelfRemove beats a Remove of its
     * sender's leaf (draft-ietf-mls-extensions §6.3.1), the newest Update of a
     * leaf wins, other proposals beat a ReInit, the last GroupContextExtensions
     * wins, and the first of several identical PSKs or Adds of one client is
     * kept.
     *
     * Our own Updates are left out — the UpdatePath carries the rotation — as
     * are proposals that would remove us: a committer cannot commit its own
     * removal.
     */
    private fun selectProposalsForCommit(): List<PendingProposal> {
        check(pendingProposals.none { it.isFrom(myLeafIndex) && it.proposal is Proposal.SelfRemove }) {
            "A member cannot commit its own SelfRemove: send it with buildSelfRemoveProposalMessage for another member to commit"
        }
        val now = clock()
        val candidates =
            pendingProposals.filterNot { p ->
                (p.isFrom(myLeafIndex) && (p.proposal is Proposal.Update || p.proposal is Proposal.SelfRemove)) ||
                    (p.proposal is Proposal.Remove && p.proposal.removedLeafIndex == myLeafIndex) ||
                    // RFC 9420 §12.2: the committer leaves out what it cannot
                    // validly commit, rather than failing every commit of the
                    // epoch over one proposal: a PSK we were never given, or an
                    // Add whose KeyPackage expired while it waited in the pool.
                    (p.proposal is Proposal.Psk && resolvePsk(p.proposal.psk) == null) ||
                    (p.proposal is Proposal.Add && !GroupValidation.lifetimeCovers(p.proposal.keyPackage.leafNode, now)) ||
                    // Someone else's proposal goes in by reference, which needs
                    // the AuthenticatedContent it arrived in.
                    (!p.isFrom(myLeafIndex) && p.authenticatedContentBytes == null)
            }

        val removed = mutableSetOf<Int>()
        candidates.forEach { p -> removedLeafOf(p)?.let { removed.add(it) } }
        // draft-ietf-mls-extensions §6.3.1: a Remove of a leaf with a pending
        // SelfRemove is invalid, whichever arrived first.
        val selfRemoved = candidates.filter { it.proposal is Proposal.SelfRemove }.mapTo(mutableSetOf()) { it.senderLeafIndex }

        val lastUpdateFor = mutableMapOf<Int, PendingProposal>()
        candidates.forEach { p -> if (p.proposal is Proposal.Update) lastUpdateFor[p.senderLeafIndex] = p }
        val lastGce = candidates.lastOrNull { it.proposal is Proposal.GroupContextExtensions }

        val removedSeen = mutableSetOf<Int>()
        val pskSeen = mutableSetOf<String>()
        val addKeysSeen = mutableSetOf<String>()
        val memberKeys =
            (0 until tree.leafCount)
                .filter { it !in removed }
                .mapNotNull { tree.getLeaf(it)?.signatureKey?.let(Hex::encode) }
                .toSet()

        val selected =
            candidates.filter { p ->
                when (val q = p.proposal) {
                    is Proposal.Update -> p.senderLeafIndex !in removed && lastUpdateFor[p.senderLeafIndex] === p
                    is Proposal.Remove -> q.removedLeafIndex !in selfRemoved && removedSeen.add(q.removedLeafIndex)
                    is Proposal.SelfRemove -> removedSeen.add(p.senderLeafIndex)
                    is Proposal.GroupContextExtensions -> p === lastGce
                    is Proposal.Psk -> pskSeen.add(q.psk.identityKey())
                    is Proposal.Add -> Hex.encode(q.keyPackage.leafNode.signatureKey).let { it !in memberKeys && addKeysSeen.add(it) }
                    else -> true
                }
            }

        val reInits = selected.filter { it.proposal is Proposal.ReInit }
        return when {
            reInits.isEmpty() -> selected
            selected.size > reInits.size -> selected - reInits.toSet()
            else -> listOf(reInits.last())
        }
    }

    /** The leaf a Remove or SelfRemove takes out, or null for any other proposal. */
    private fun removedLeafOf(p: PendingProposal): Int? =
        when (val q = p.proposal) {
            is Proposal.Remove -> q.removedLeafIndex
            is Proposal.SelfRemove -> p.senderLeafIndex
            else -> null
        }

    /** What applying a commit's proposal list produced. */
    private class AppliedProposals(
        /** New leaves and the KeyPackages that filled them, in proposal order. */
        val addedLeaves: List<Pair<Int, MlsKeyPackage>>,
        /** PreSharedKey IDs in proposal order — the order `psk_secret` uses. */
        val psks: List<PreSharedKeyId>,
        val externalInit: Proposal.ExternalInit?,
        val reInit: Proposal.ReInit?,
        /** The leaf an external commit's Remove took out (a resync), before it was blanked. */
        val resyncedLeaf: LeafNode?,
        /** Every leaf a Remove or SelfRemove took out. */
        val removedLeaves: Set<Int>,
        /** RFC 9420 §12.4.2: whether the commit MUST carry an UpdatePath. */
        val pathRequired: Boolean,
    )

    /**
     * RFC 9420 §12.2 + §12.3: validate a commit's proposal list and apply it to
     * the tree and GroupContext. Shared by the committer and every receiver,
     * so both run exactly the same rules.
     *
     * @param committer the committer's leaf, or null for an external commit.
     */
    private fun applyProposalList(
        proposals: List<PendingProposal>,
        committer: Int?,
    ): AppliedProposals {
        validateProposalList(proposals, committer)

        val requiredComponentsBefore = requiredAppComponents()
        val parentExtensions = groupContext.extensions
        val replacedLeaves = mutableMapOf<Int, LeafNode?>()

        // §12.3 order: GroupContextExtensions, Update, Remove, Add. App-data
        // updates edit the dictionary a GroupContextExtensions just installed.
        val gce = proposals.firstNotNullOfOrNull { it.proposal as? Proposal.GroupContextExtensions }
        gce?.let {
            GroupValidation.validateExtensions(it.extensions, GroupValidation.ExtensionContext.GROUP_CONTEXT)
            groupContext = groupContext.copy(extensions = it.extensions)
        }
        applyAppDataUpdateProposals(proposals.mapNotNull { it.proposal as? Proposal.AppDataUpdate }, parentExtensions)

        for (p in proposals) {
            val update = p.proposal as? Proposal.Update ?: continue
            val leafIndex = p.senderLeafIndex
            val previous = checkNotNull(tree.getLeaf(leafIndex))
            GroupValidation.validateLeafNode(update.leafNode, LeafNodeSource.UPDATE, groupId, leafIndex, tree, leafIndex, groupContext.extensions, policy, now = null, suite = suite, signatureKeys = signatureKeys)
            require(!update.leafNode.encryptionKey.contentEquals(previous.encryptionKey)) {
                "Update proposal reuses leaf $leafIndex's encryption key"
            }
            policy.validateCredentialSuccession(previous.credential, update.leafNode.credential)
            replacedLeaves[leafIndex] = previous
            tree.updateLeaf(leafIndex, update.leafNode)
            if (leafIndex == myLeafIndex) adoptUpdateKeys(update.leafNode)
        }

        var resyncedLeaf: LeafNode? = null
        for (p in proposals) {
            val removed = removedLeafOf(p) ?: continue
            // An external commit's one Remove is a resync; its SelfRemoves are not.
            if (committer == null && p.proposal is Proposal.Remove) resyncedLeaf = tree.getLeaf(removed)
            tree.removeLeaf(removed)
        }

        val added =
            proposals.mapNotNull { it.proposal as? Proposal.Add }.map { add ->
                // Validated against the tree as it stands after the Removes, so
                // re-adding a client this commit removes is allowed (§12.2).
                // Only the committer judges the lifetime: a receiver checking it
                // against its own clock would refuse, alone, a commit everyone
                // else applied — a member back from a week offline, or one with
                // a skewed clock, would fork itself off the group.
                val now = if (!observer && committer == myLeafIndex) clock() else null
                GroupValidation.validateKeyPackage(add.keyPackage, groupContext, tree, policy, now)
                tree.addLeaf(add.keyPackage.leafNode) to add.keyPackage
            }

        enforceRequiredCapabilities()
        // RFC 9420 §13.4: an extension in use by the group MUST be supported by
        // all members — judged over the membership after this commit. The RFC's
        // default types cannot be listed in capabilities and are exempt, as are
        // the types the binding declares.
        if (gce != null) {
            for (ext in groupContext.extensions) {
                require(
                    ext.extensionType in DEFAULT_EXTENSION_TYPES ||
                        ext.extensionType in policy.knownExtensionTypes ||
                        allMembersSupportExtension(ext.extensionType),
                ) { "Unsupported extension type: ${ext.extensionType}" }
            }
        }
        enforceRequiredAppComponents(requiredComponentsBefore, added.map { it.first }.toSet(), replacedLeaves)

        return AppliedProposals(
            addedLeaves = added,
            psks = proposals.mapNotNull { (it.proposal as? Proposal.Psk)?.psk },
            externalInit = proposals.firstNotNullOfOrNull { it.proposal as? Proposal.ExternalInit },
            reInit = proposals.firstNotNullOfOrNull { it.proposal as? Proposal.ReInit },
            resyncedLeaf = resyncedLeaf,
            removedLeaves = proposals.mapNotNull { removedLeafOf(it) }.toSet(),
            pathRequired = pathRequiredFor(proposals),
        )
    }

    /** RFC 9420 §12.4.1: whether a commit of [proposals] must carry an UpdatePath. */
    private fun pathRequiredFor(proposals: List<PendingProposal>): Boolean =
        proposals.isEmpty() ||
            proposals.any {
                it.proposal is Proposal.Update ||
                    it.proposal is Proposal.Remove ||
                    it.proposal is Proposal.ExternalInit ||
                    it.proposal is Proposal.GroupContextExtensions
            }

    /**
     * RFC 9420 §12.2 Proposal List Validation (the parts that do not need the
     * tree mutated first; leaf and KeyPackage validity are checked as each
     * proposal applies, in [applyProposalList]).
     */
    private fun validateProposalList(
        proposals: List<PendingProposal>,
        committer: Int?,
    ) {
        if (committer == null) {
            require(proposals.count { it.proposal is Proposal.ExternalInit } == 1) { "An external commit carries exactly one ExternalInit" }
            require(proposals.count { it.proposal is Proposal.Remove } <= 1) { "An external commit removes at most one leaf" }
            // draft-ietf-mls-extensions §6.3.1 adds members' pending SelfRemoves,
            // which come by reference (an inline one has no member sender).
            require(
                proposals.all {
                    it.proposal is Proposal.ExternalInit || it.proposal is Proposal.Remove || it.proposal is Proposal.Psk || it.proposal is Proposal.SelfRemove
                },
            ) {
                "An external commit may carry only ExternalInit, Remove and PreSharedKey proposals, and SelfRemove by reference"
            }
        }

        val touchedLeaves = mutableSetOf<Int>()
        val pskIds = mutableSetOf<String>()
        var gceCount = 0
        for (p in proposals) {
            when (val q = p.proposal) {
                is Proposal.Add -> {}

                is Proposal.Update -> {
                    require(p.senderType == SenderType.MEMBER && isLiveLeaf(p.senderLeafIndex)) { "Update proposal from a non-member" }
                    require(p.senderLeafIndex != committer) { "A commit must not carry the committer's own Update proposal" }
                    require(touchedLeaves.add(p.senderLeafIndex)) { "Multiple Update/Remove proposals for leaf ${p.senderLeafIndex}" }
                }

                is Proposal.Remove -> {
                    require(isLiveLeaf(q.removedLeafIndex)) {
                        if (q.removedLeafIndex >= tree.leafCount) {
                            "Remove target leaf index ${q.removedLeafIndex} out of range"
                        } else {
                            "Cannot remove blank leaf at index ${q.removedLeafIndex}"
                        }
                    }
                    require(q.removedLeafIndex != committer) { "A commit must not remove its committer; use SelfRemove to leave" }
                    require(touchedLeaves.add(q.removedLeafIndex)) { "Multiple Update/Remove proposals for leaf ${q.removedLeafIndex}" }
                }

                is Proposal.SelfRemove -> {
                    require(p.senderType == SenderType.MEMBER && isLiveLeaf(p.senderLeafIndex)) { "SelfRemove from a non-member" }
                    require(p.senderLeafIndex != committer) { "A committer cannot commit its own SelfRemove" }
                    require(touchedLeaves.add(p.senderLeafIndex)) { "Multiple Update/Remove proposals for leaf ${p.senderLeafIndex}" }
                }

                is Proposal.Psk -> {
                    require(pskIds.add(q.psk.identityKey())) { "Multiple PreSharedKey proposals for ${q.psk.identityKey()}" }
                    require(q.psk.pskNonce.size == suite.hashLength) { "psk_nonce must be KDF.Nh bytes" }
                    val psk = q.psk
                    if (psk is PreSharedKeyId.Resumption && psk.usage != PreSharedKeyId.USAGE_APPLICATION) {
                        // RFC 9420 §11: reinit and branch PSKs start a successor group.
                        require(committer != null && groupContext.epoch == 0L) {
                            "A resumption PSK of usage reinit or branch only appears in a new group's first commit"
                        }
                        require(proposals.count { (it.proposal as? Proposal.Psk)?.psk.let { r -> r is PreSharedKeyId.Resumption && r.usage != PreSharedKeyId.USAGE_APPLICATION } } == 1) {
                            "A commit carries at most one reinit or branch PSK"
                        }
                    }
                    // RFC 9420 §12.4.2: every member processing a commit checks
                    // its PSKs are available, a member it removes included, so
                    // that member refuses what the others refuse. An observer
                    // holds no PSKs and cannot tell.
                    if (!observer) requireNotNull(resolvePsk(q.psk)) { "PSK not available: ${q.psk.identityKey()}" }
                }

                is Proposal.ReInit -> {
                    require(proposals.size == 1) { "A ReInit proposal must be committed alone" }
                    requireSupportedReInit(q)
                }

                is Proposal.GroupContextExtensions -> {
                    gceCount++
                }

                is Proposal.ExternalInit -> {
                    require(committer == null) { "Only an external commit may carry ExternalInit" }
                }

                is Proposal.AppDataUpdate -> {}

                is Proposal.Custom -> {
                    require(!Grease.isGrease(q.proposalTypeValue)) { "A GREASE proposal type is never sent (RFC 9420 §13.5)" }
                }
            }
        }
        require(gceCount <= 1) { "Multiple GroupContextExtensions proposals" }

        // A non-default proposal type must be supported by every member that
        // processes the commit — the ones it neither adds nor removes.
        val removed = proposals.mapNotNull { removedLeafOf(it) }.toSet()
        for (type in proposals.map { it.proposal.proposalTypeValue }.toSet()) {
            if (type in GroupValidation.DEFAULT_PROPOSAL_TYPES) continue
            for (i in 0 until tree.leafCount) {
                if (i in removed) continue
                val leaf = tree.getLeaf(i) ?: continue
                require(type in leaf.capabilities.proposals) {
                    "Member leaf $i does not support proposal type 0x${type.toString(16).padStart(4, '0')}"
                }
            }
        }
    }

    private fun isLiveLeaf(leafIndex: Int): Boolean = leafIndex in 0 until tree.leafCount && tree.getLeaf(leafIndex) != null

    /** Someone else's commit applied our Update by reference: switch to the keys behind it. */
    private fun adoptUpdateKeys(leaf: LeafNode) {
        val keys =
            checkNotNull(pendingUpdateKeys[Hex.encode(leaf.encryptionKey)]) {
                "A commit applies an Update to our leaf whose keys we do not hold"
            }
        encryptionPrivateKey = keys.encryptionPrivateKey
        signingPrivateKey = keys.signaturePrivateKey
        if (pendingSigningKey.contentEqualsOrNull(keys.signaturePrivateKey)) {
            pendingSigningKey = null
            pendingEncryptionKey = null
        }
    }

    private fun ByteArray?.contentEqualsOrNull(other: ByteArray): Boolean = this != null && contentEquals(other)

    // --- Message Encryption ---

    /**
     * Encrypt an application message as a PrivateMessage (RFC 9420 §6.3).
     *
     * [authenticatedData] is sent in the clear as the message's
     * `authenticated_data` (RFC 9420 §6.3.2). It is bound to the message by the
     * AEAD and the signature, and returned by [decrypt].
     */
    public fun encrypt(
        plaintext: ByteArray,
        /**
         * MLS `authenticated_data`: authenticated but NOT encrypted.
         *
         * The AEAD covers it, so a recipient knows the sender wrote it and the
         * delivery service cannot alter it — but the delivery service can read
         * it, which is the whole trade. RFC 9420 §6 leaves the contents to the
         * application.
         *
         * cordn puts the sender's account pubkey here and rejects any
         * application message that arrives with this field empty, because that
         * is what binds an unsigned envelope to an MLS sender. Marmot leaves it
         * empty and carries the same binding elsewhere. Empty is the default
         * because a binding that does not use the field should not be paying a
         * metadata cost for it.
         */
        authenticatedData: ByteArray = ByteArray(0),
        /** Zero bytes appended inside the ciphertext to hide the message length (RFC 9420 §16.3). */
        paddingLength: Int = 0,
    ): ByteArray {
        check(reInitPending == null) { "The group was reinitialized and must not be used to send (RFC 9420 §11.2)" }
        val keyNonce = secretTree.nextApplicationKeyNonce(myLeafIndex)
        val content = ownContent(ContentType.APPLICATION, plaintext, authenticatedData)
        val signature = Framing.sign(signatureKeys.signer(suite, signingPrivateKey), WireFormat.PRIVATE_MESSAGE, content, groupContext.toTlsBytes())
        val message = PrivateMessageCodec.seal(content, signature, null, keyNonce, epochSecrets.senderDataSecret, paddingLength, suite = suite)
        // RFC 9420 §9.2: a key and nonce used to encrypt are consumed and
        // deleted at once; the echo is recognised by its bytes instead.
        keyNonce.key.fill(0)
        keyNonce.nonce.fill(0)
        val messageBytes = MlsMessage.fromPrivateMessage(message).toTlsBytes()
        rememberSentApplicationMessage(messageBytes, SentApplicationMessage(plaintext.copyOf(), authenticatedData.copyOf()))
        return messageBytes
    }

    /** An application message we sent, remembered by its message bytes so the delivery service's echo is recognised. */
    private class SentApplicationMessage(
        val plaintext: ByteArray,
        val authenticatedData: ByteArray,
    ) {
        /** What keeping it costs, counted against [MAX_SENT_APPLICATION_BYTES]. */
        val size: Long get() = plaintext.size.toLong() + authenticatedData.size
    }

    /**
     * Our own application messages of this epoch, by hash, oldest first. We
     * cannot decrypt them again: their key and nonce were deleted once used
     * (RFC 9420 §9.2). An echo is recognised by its bytes, as our proposals'
     * are, and gives back the plaintext we sent.
     *
     * Bounded by count ([MAX_SENT_APPLICATION_MESSAGES]) and by the bytes it
     * holds ([MAX_SENT_APPLICATION_BYTES]): the oldest are forgotten first,
     * and their echo is then refused like any other stale generation.
     */
    private val sentApplicationMessages = mutableMapOf<String, SentApplicationMessage>()

    /** The plaintext and authenticated-data bytes [sentApplicationMessages] holds. */
    private var sentApplicationBytes = 0L

    private fun rememberSentApplicationMessage(
        messageBytes: ByteArray,
        sent: SentApplicationMessage,
    ) {
        // One message larger than the whole budget is not kept: its echo is refused.
        if (sent.size > MAX_SENT_APPLICATION_BYTES) return
        while (sentApplicationMessages.isNotEmpty() &&
            (sentApplicationMessages.size >= MAX_SENT_APPLICATION_MESSAGES || sentApplicationBytes + sent.size > MAX_SENT_APPLICATION_BYTES)
        ) {
            val oldest = sentApplicationMessages.keys.first()
            sentApplicationBytes -= sentApplicationMessages.remove(oldest)!!.size
        }
        sentApplicationMessages[Hex.encode(suite.hash(messageBytes))] = sent
        sentApplicationBytes += sent.size
    }

    private fun forgetSentApplicationMessages() {
        sentApplicationMessages.clear()
        sentApplicationBytes = 0L
    }

    /** What we sent in [messageBytes], forgotten once returned, if it is one of our application messages of this epoch. */
    private fun ownApplicationEcho(messageBytes: ByteArray): SentApplicationMessage? {
        if (sentApplicationMessages.isEmpty()) return null
        val sent = sentApplicationMessages.remove(Hex.encode(suite.hash(messageBytes))) ?: return null
        sentApplicationBytes -= sent.size
        return sent
    }

    private fun ownContent(
        contentType: ContentType,
        body: ByteArray,
        authenticatedData: ByteArray,
    ) = FramedContent(groupId, epoch, Sender(SenderType.MEMBER, myLeafIndex), authenticatedData, contentType, body)

    /**
     * Send [proposal] on its own, by reference (RFC 9420 §12.1), framed as a
     * PublicMessage or a PrivateMessage.
     *
     * The proposal joins our pending pool carrying the AuthenticatedContent it
     * was sent in — what a ProposalRef hashes — so a commit by any member that
     * references it resolves here too. A proposal already staged by one of the
     * `propose*` functions is the one sent, not a second copy.
     *
     * A SelfRemove is only ever a PublicMessage (draft-ietf-mls-extensions
     * §6.3.1), whatever the policy: pass [WireFormat.PUBLIC_MESSAGE], or use
     * [buildSelfRemoveProposalMessage].
     *
     * @return the MLSMessage bytes to deliver to the group.
     */
    public fun proposalMessage(
        proposal: Proposal,
        wireFormat: WireFormat = policy.wireFormatPolicy.outgoing,
        authenticatedData: ByteArray = ByteArray(0),
        paddingLength: Int = 0,
    ): ByteArray {
        require(wireFormat == WireFormat.PUBLIC_MESSAGE || wireFormat == WireFormat.PRIVATE_MESSAGE) {
            "A proposal is sent as a PublicMessage or a PrivateMessage, not $wireFormat"
        }
        if (proposal is Proposal.SelfRemove) {
            require(wireFormat == WireFormat.PUBLIC_MESSAGE) { SELF_REMOVE_WIRE_FORMAT }
        } else {
            require(policy.wireFormatPolicy.accepts(wireFormat)) { "The group's wire format policy refuses a proposal as $wireFormat" }
        }
        require(proposal !is Proposal.ExternalInit) { "ExternalInit only travels inside an external commit" }
        check(isLocalMember()) { "Not a member of this group" }
        check(reInitPending == null) { "The group was reinitialized and must not be used to send (RFC 9420 §11.2)" }

        val contextBytes = groupContext.toTlsBytes()
        val content = ownContent(ContentType.PROPOSAL, proposal.toTlsBytes(), authenticatedData)
        val signature = Framing.sign(signatureKeys.signer(suite, signingPrivateKey), wireFormat, content, contextBytes)
        val messageBytes =
            when (wireFormat) {
                WireFormat.PRIVATE_MESSAGE -> {
                    val keyNonce = secretTree.nextHandshakeKeyNonce(myLeafIndex)
                    MlsMessage
                        .fromPrivateMessage(PrivateMessageCodec.seal(content, signature, null, keyNonce, epochSecrets.senderDataSecret, paddingLength, suite = suite))
                        .toTlsBytes()
                }

                else -> {
                    val membershipTag = Framing.membershipTag(epochSecrets.membershipKey, content, contextBytes, signature, null, suite)
                    MlsMessage.fromPublicMessage(Framing.publicMessage(content, signature, null, membershipTag)).toTlsBytes()
                }
            }

        val pending =
            PendingProposal(
                proposal = proposal,
                senderLeafIndex = myLeafIndex,
                authenticatedContentBytes = Framing.authenticatedContent(wireFormat, content, signature),
            )
        val staged = pendingProposals.indexOfFirst { it.proposal === proposal && it.isFrom(myLeafIndex) }
        if (staged >= 0) pendingProposals[staged] = pending else pendingProposals.add(pending)
        if (sentProposalMessages.size >= MAX_SENT_PROPOSAL_MESSAGES) sentProposalMessages.clear()
        sentProposalMessages[Hex.encode(suite.hash(messageBytes))] = SentProposal(pending, authenticatedData)
        return messageBytes
    }

    /** A proposal we sent, remembered by its message bytes so the delivery service's echo is recognised. */
    private class SentProposal(
        val pending: PendingProposal,
        val authenticatedData: ByteArray,
    )

    /**
     * Our own proposal messages of this epoch, by hash. We cannot decrypt our
     * own handshake PrivateMessage again (its ratchet key is spent), so an
     * echo is recognised by its bytes, the way a staged commit's is.
     */
    private val sentProposalMessages = mutableMapOf<String, SentProposal>()

    /** The pool entry [messageBytes] staged when we sent it, if it is our own proposal still pending. */
    private fun ownProposalEcho(messageBytes: ByteArray): SentProposal? {
        if (sentProposalMessages.isEmpty()) return null
        val sent = sentProposalMessages[Hex.encode(suite.hash(messageBytes))] ?: return null
        return sent.takeIf { s -> pendingProposals.any { it === s.pending } }
    }

    /**
     * Encrypt a standalone Proposal as a PrivateMessage. Same as
     * [proposalMessage] with [WireFormat.PRIVATE_MESSAGE].
     */
    @InternalMlsApi
    public fun encryptProposalAsPrivateMessage(proposal: Proposal): ByteArray = proposalMessage(proposal, WireFormat.PRIVATE_MESSAGE)

    /**
     * Decrypt an application message from a PrivateMessage.
     * Returns null if decryption fails (e.g., corrupted message, wrong epoch).
     */
    public fun decryptOrNull(messageBytes: ByteArray): DecryptedMessage? =
        try {
            decrypt(messageBytes)
        } catch (_: Exception) {
            null
        }

    /**
     * Sender-data decryption, ratchet key lookup and content AEAD for a
     * PrivateMessage against the given epoch material (RFC 9420 §6.3).
     * Shared by [decrypt] (current epoch) and [decryptFormerEpoch].
     */
    private fun openPrivateMessage(
        privMsg: PrivateMessage,
        senderDataSecret: ByteArray,
        tree: RatchetTree,
        secretTree: SecretTree,
    ): PrivateMessageCodec.Opened {
        val senderData = PrivateMessageCodec.openSenderData(privMsg, senderDataSecret, suite)
        val senderLeafIndex = senderData.leafIndex

        // RFC 9420 §6.3.2: the sender must be a member of the group.
        require(senderLeafIndex in 0 until tree.leafCount) {
            "Sender leaf index $senderLeafIndex out of range [0, ${tree.leafCount})"
        }
        require(tree.getLeaf(senderLeafIndex) != null) {
            "Sender leaf is blank at index $senderLeafIndex (not a group member)"
        }

        // Application content uses the application ratchet; proposals and
        // commits the handshake ratchet (RFC 9420 §9). The generation is used
        // up only once the AEAD accepts the message (§9.2: "(successfully)
        // decrypt"): a copy with a damaged ciphertext names the genuine
        // message's sender and generation, and must not cost it its key.
        val reserved =
            when (privMsg.contentType) {
                ContentType.APPLICATION -> secretTree.reserveApplicationKeyNonce(senderLeafIndex, senderData.generation)
                ContentType.COMMIT, ContentType.PROPOSAL -> secretTree.reserveHandshakeKeyNonce(senderLeafIndex, senderData.generation)
            }
        val opened =
            try {
                PrivateMessageCodec.openContent(privMsg, senderData, reserved.keyNonce, suite)
            } catch (t: Throwable) {
                reserved.discard()
                throw t
            }
        reserved.consume().let {
            it.key.fill(0)
            it.nonce.fill(0)
        }
        return opened
    }

    /** Signature-checks an opened APPLICATION PrivateMessage against the given tree/context. */
    private fun applicationFromOpened(
        opened: PrivateMessageCodec.Opened,
        tree: RatchetTree,
        groupContext: GroupContext,
    ): DecryptedMessage {
        val content = opened.content
        val senderLeaf =
            requireNotNull(tree.getLeaf(content.sender.leafIndex)) {
                "Sender leaf is blank at index ${content.sender.leafIndex}"
            }
        require(Framing.verify(signatureKeys, senderLeaf.signatureKey, WireFormat.PRIVATE_MESSAGE, content, groupContext.toTlsBytes(), opened.signature, suite)) {
            "FramedContentTBS signature verification failed"
        }
        return DecryptedMessage(
            senderLeafIndex = content.sender.leafIndex,
            contentType = content.contentType,
            content = content.body,
            epoch = content.epoch,
            authenticatedData = content.authenticatedData,
        )
    }

    /**
     * Opens an APPLICATION message sealed in a retained former epoch: one from
     * a member that had not yet seen the latest commit (RFC 9420 §15.2 asks
     * receivers to keep recent epochs' keys for exactly this).
     *
     * Same checks as [decrypt] against that epoch's tree and GroupContext,
     * signature included, and the epoch's ratchet is written back so a
     * generation opens only once. Handshake messages from a former epoch are
     * refused, as is an epoch no longer retained.
     */
    public fun decryptFormerEpoch(messageBytes: ByteArray): DecryptedMessage {
        requireMessageSize(policy, messageBytes)
        val mlsMsg = MlsMessage.decodeTls(TlsReader(messageBytes))
        require(mlsMsg.wireFormat == WireFormat.PRIVATE_MESSAGE) { "Expected PrivateMessage" }
        val privMsg = decodePrivateMessage(mlsMsg)
        require(privMsg.epoch < epoch) { "Message epoch ${privMsg.epoch} is not a former epoch (current $epoch)" }
        require(privMsg.contentType == ContentType.APPLICATION) { "Only application messages can be read from a former epoch" }
        require(privMsg.groupId.contentEquals(groupId)) { "Message group ID doesn't match current group" }

        val index = retainedEpochs.indexOfFirst { it.epoch == privMsg.epoch }
        require(index >= 0) {
            "Message epoch ${privMsg.epoch} is no longer retained (oldest kept: ${retainedEpochs.firstOrNull()?.epoch ?: "none"})"
        }
        val retained = retainedEpochs[index]
        val formerTree = formerTree(retained)
        val formerSecrets = secretTreeFor(policy, retained.encryptionSecret, formerTree.leafCount, suite)
        formerSecrets.importSenderStates(retained.senderRatchetStates)
        formerSecrets.importSkippedSecrets(retained.skippedApplicationSecrets, emptyMap())
        if (retained.nodeSecrets.isNotEmpty()) formerSecrets.importNodeSecrets(retained.nodeSecrets)

        val opened = openPrivateMessage(privMsg, retained.senderDataSecret, formerTree, formerSecrets)
        val decrypted = applicationFromOpened(opened, formerTree, retained.groupContext)
        retainedEpochs[index] =
            retained.copy(
                senderRatchetStates = formerSecrets.exportSenderStates(),
                skippedApplicationSecrets = formerSecrets.exportSkippedApplicationSecrets(),
                nodeSecrets = formerSecrets.exportNodeSecrets(),
            )
        return decrypted
    }

    /**
     * Decoded trees of the retained epochs, so a burst of late messages does
     * not parse the same tree once per message. Keyed by epoch and checked
     * against the very [RetainedEpochReceiverData.treeBytes] array, which
     * every update of the record carries over; read-only once decoded.
     */
    private val formerTrees = mutableMapOf<Long, Pair<ByteArray, RatchetTree>>()

    private fun formerTree(retained: RetainedEpochReceiverData): RatchetTree {
        formerTrees[retained.epoch]?.let { (bytes, tree) -> if (bytes === retained.treeBytes) return tree }
        val tree = RatchetTree.decodeTls(TlsReader(retained.treeBytes))
        val live = retainedEpochs.mapTo(mutableSetOf()) { it.epoch }
        formerTrees.keys.retainAll(live)
        formerTrees[retained.epoch] = retained.treeBytes to tree
        return tree
    }

    /** Exporter secrets of the retained former epochs, by epoch, for keys an application derives per epoch. */
    public fun formerExporterSecrets(): Map<Long, ByteArray> = retainedEpochs.associate { it.epoch to it.exporterSecret }

    private fun decodePrivateMessage(mlsMsg: MlsMessage): PrivateMessage {
        val reader = TlsReader(mlsMsg.payload)
        return PrivateMessage.decodeTls(reader).also { reader.requireFullyConsumed("PrivateMessage") }
    }

    private fun decodePublicMessage(mlsMsg: MlsMessage): PublicMessage {
        val reader = TlsReader(mlsMsg.payload)
        return PublicMessage.decodeTls(reader).also { reader.requireFullyConsumed("PublicMessage") }
    }

    /**
     * Decrypt a PrivateMessage (RFC 9420 §6.3) of any content type.
     *
     * An application message is returned; a proposal is validated and staged
     * for a later commit; a commit is applied, advancing the epoch. In all
     * three cases [DecryptedMessage.content] holds the plaintext body.
     *
     * @throws IllegalArgumentException if the message format is invalid or decryption fails
     */
    public fun decrypt(messageBytes: ByteArray): DecryptedMessage = decryptAndStage(messageBytes).first

    /** [decrypt], plus the pool entry a proposal was staged as. */
    private fun decryptAndStage(messageBytes: ByteArray): Pair<DecryptedMessage, PendingProposal?> {
        requireMessageSize(policy, messageBytes)
        val mlsMsg = MlsMessage.decodeTls(TlsReader(messageBytes))
        require(mlsMsg.wireFormat == WireFormat.PRIVATE_MESSAGE) { "Expected PrivateMessage" }
        val privMsg = decodePrivateMessage(mlsMsg)

        mergeIfOwnStagedCommit(messageBytes)?.let { staged ->
            return DecryptedMessage(myLeafIndex, ContentType.COMMIT, staged.result.commitBytes, staged.fromEpoch) to null
        }
        ownProposalEcho(messageBytes)?.let { sent ->
            return DecryptedMessage(myLeafIndex, ContentType.PROPOSAL, sent.pending.proposal.toTlsBytes(), epoch, sent.authenticatedData) to sent.pending
        }
        ownApplicationEcho(messageBytes)?.let { sent ->
            return DecryptedMessage(myLeafIndex, ContentType.APPLICATION, sent.plaintext, epoch, sent.authenticatedData) to null
        }

        // Verify epoch and group ID match current state (RFC 9420 Section 6.1)
        require(privMsg.epoch == epoch) {
            "Message epoch ${privMsg.epoch} doesn't match current epoch $epoch"
        }
        require(privMsg.groupId.contentEquals(groupId)) {
            "Message group ID doesn't match current group"
        }

        val opened = openPrivateMessage(privMsg, epochSecrets.senderDataSecret, tree, secretTree)
        val content = opened.content
        return when (content.contentType) {
            ContentType.APPLICATION -> {
                applicationFromOpened(opened, tree, groupContext) to null
            }

            ContentType.PROPOSAL -> {
                val senderLeaf = checkNotNull(tree.getLeaf(content.sender.leafIndex))
                require(Framing.verify(signatureKeys, senderLeaf.signatureKey, WireFormat.PRIVATE_MESSAGE, content, groupContext.toTlsBytes(), opened.signature, suite)) {
                    "FramedContentTBS signature verification failed on PrivateMessage proposal"
                }
                val pending = receiveProposal(content, WireFormat.PRIVATE_MESSAGE, opened.signature)
                DecryptedMessage(content.sender.leafIndex, content.contentType, content.body, content.epoch, content.authenticatedData) to pending
            }

            ContentType.COMMIT -> {
                atomically { applyCommit(content, WireFormat.PRIVATE_MESSAGE, opened.signature, requireNotNull(opened.confirmationTag)) }
                DecryptedMessage(content.sender.leafIndex, content.contentType, content.body, content.epoch, content.authenticatedData) to null
            }
        }
    }

    /**
     * Process any MLSMessage addressed to this group (RFC 9420 §6): a
     * PublicMessage or PrivateMessage carrying an application message, a
     * proposal or a commit.
     *
     * Proposals are authenticated, validated and staged in the pending pool;
     * commits are applied atomically — on any failure the group is left
     * exactly as it was. An echo of our own staged commit merges it.
     */
    public fun processMessage(messageBytes: ByteArray): ProcessedMessage {
        requireMessageSize(policy, messageBytes)
        val mlsMsg = MlsMessage.decodeTls(TlsReader(messageBytes))
        if (mergeIfOwnStagedCommit(messageBytes) != null) {
            return ProcessedMessage.AppliedCommit(Sender(SenderType.MEMBER, myLeafIndex), epoch, removedSelf = false)
        }
        ownProposalEcho(messageBytes)?.let { sent ->
            return ProcessedMessage.StagedProposal(sent.pending.proposal, Sender(SenderType.MEMBER, myLeafIndex), checkNotNull(sent.pending.proposalRef(suite)))
        }
        return when (mlsMsg.wireFormat) {
            WireFormat.PRIVATE_MESSAGE -> {
                val (decrypted, pending) = decryptAndStage(messageBytes)
                when (decrypted.contentType) {
                    ContentType.APPLICATION -> {
                        ProcessedMessage.Application(decrypted)
                    }

                    ContentType.PROPOSAL -> {
                        val staged = checkNotNull(pending)
                        ProcessedMessage.StagedProposal(staged.proposal, Sender(SenderType.MEMBER, decrypted.senderLeafIndex), checkNotNull(staged.proposalRef(suite)))
                    }

                    ContentType.COMMIT -> {
                        ProcessedMessage.AppliedCommit(Sender(SenderType.MEMBER, decrypted.senderLeafIndex), epoch, removedSelf = !isLocalMember(), proposals = lastAppliedProposals)
                    }
                }
            }

            WireFormat.PUBLIC_MESSAGE -> {
                val pubMsg = decodePublicMessage(mlsMsg)
                when (pubMsg.contentType) {
                    ContentType.APPLICATION -> {
                        throw IllegalArgumentException("Application messages MUST be sent as PrivateMessage (RFC 9420 §6.2)")
                    }

                    ContentType.PROPOSAL -> {
                        val pending = receivePublicProposal(pubMsg)
                        ProcessedMessage.StagedProposal(pending.proposal, pubMsg.sender, checkNotNull(pending.proposalRef(suite)))
                    }

                    ContentType.COMMIT -> {
                        processPublicCommit(pubMsg)
                        ProcessedMessage.AppliedCommit(pubMsg.sender, epoch, removedSelf = !isLocalMember(), proposals = lastAppliedProposals)
                    }
                }
            }

            else -> {
                throw IllegalArgumentException("${mlsMsg.wireFormat} is not a message for an existing group")
            }
        }
    }

    /** When [messageBytes] is our own staged commit coming back, merge it and return what was merged. */
    private fun mergeIfOwnStagedCommit(messageBytes: ByteArray): StagedCommit? {
        val staged = pendingCommit ?: return null
        if (!staged.result.framedCommitBytes.contentEquals(messageBytes)) return null
        mergePendingCommit()
        return staged
    }

    // --- Commit Processing ---

    /**
     * Process a fully-framed `MlsMessage(PublicMessage(Commit))`, such as
     * [CommitResult.framedCommitBytes] or [ExternalJoinResult.framedCommitBytes].
     * Verifies the RFC 9420 §6.2 membership_tag of a member's commit, then
     * applies it atomically. An echo of our own staged commit merges it.
     */
    public fun processFramedCommit(framedCommitBytes: ByteArray) {
        requireMessageSize(policy, framedCommitBytes)
        val mlsMessage = MlsMessage.decodeTls(TlsReader(framedCommitBytes))
        require(mlsMessage.wireFormat == WireFormat.PUBLIC_MESSAGE) {
            "processFramedCommit expects a PublicMessage envelope, got ${mlsMessage.wireFormat}"
        }
        if (mergeIfOwnStagedCommit(framedCommitBytes) != null) return
        val pubMsg = decodePublicMessage(mlsMessage)
        require(pubMsg.contentType == ContentType.COMMIT) {
            "Framed commit must contain ContentType.COMMIT, got ${pubMsg.contentType}"
        }
        processPublicCommit(pubMsg)
    }

    private fun processPublicCommit(pubMsg: PublicMessage) {
        val tag = requireNotNull(pubMsg.confirmationTag) { "PublicMessage commit missing confirmation_tag" }
        require(pubMsg.groupId.contentEquals(groupId)) { "Commit group ID doesn't match current group" }
        require(pubMsg.epoch == epoch) { "Commit epoch ${pubMsg.epoch} doesn't match current epoch $epoch" }
        // RFC 9420 §6.2: a member's PublicMessage carries a membership_tag; an
        // external commit's sender is not a member yet and carries none.
        if (pubMsg.sender.senderType == SenderType.MEMBER) {
            // An observer holds no membership key: it can only see the tag is there.
            require(if (observer) pubMsg.membershipTag != null else verifyPublicMessageCommitMembershipTag(pubMsg)) {
                "Invalid membership_tag on PublicMessage commit"
            }
        }
        atomically { applyCommit(pubMsg.framedContent(), WireFormat.PUBLIC_MESSAGE, pubMsg.signature, tag) }
    }

    /**
     * Process a received Commit given its parts, advancing the epoch.
     *
     * Prefer [processFramedCommit] or [processMessage], which take the framed
     * message and check everything its envelope carries.
     *
     * @param commitBytes TLS-serialized Commit
     * @param senderLeafIndex the committer's leaf index (ignored for an
     *   external commit, which carries an ExternalInit and has no leaf yet)
     * @param confirmationTag the FramedContentAuthData confirmation_tag
     * @param signature FramedContentAuthData.signature
     * @param wireFormat the wire format the commit arrived in
     * @param authenticatedData the commit's `authenticated_data`
     */
    public fun processCommit(
        commitBytes: ByteArray,
        senderLeafIndex: Int,
        confirmationTag: ByteArray,
        signature: ByteArray = ByteArray(0),
        wireFormat: WireFormat = WireFormat.PUBLIC_MESSAGE,
        authenticatedData: ByteArray = ByteArray(0),
    ) {
        requireMessageSize(policy, commitBytes)
        val commit = Commit.decodeTls(TlsReader(commitBytes))
        val isExternal = commit.proposals.any { it is ProposalOrRef.Inline && it.proposal is Proposal.ExternalInit }
        val sender = if (isExternal) Sender(SenderType.NEW_MEMBER_COMMIT) else Sender(SenderType.MEMBER, senderLeafIndex)
        val content = FramedContent(groupId, epoch, sender, authenticatedData, ContentType.COMMIT, commitBytes)
        atomically { applyCommit(content, wireFormat, signature, confirmationTag) }
    }

    /**
     * RFC 9420 §12.4.2 "Processing a Commit", for a commit already unwrapped
     * from its envelope. Not atomic on its own: every caller wraps it in
     * [atomically].
     */
    private fun applyCommit(
        content: FramedContent,
        wireFormat: WireFormat,
        signature: ByteArray,
        confirmationTag: ByteArray,
    ) {
        require(content.contentType == ContentType.COMMIT) { "Expected a commit, got ${content.contentType}" }
        require(content.groupId.contentEquals(groupId)) { "Commit group ID doesn't match current group" }
        require(content.epoch == epoch) { "Commit epoch ${content.epoch} doesn't match current epoch $epoch" }
        require(confirmationTag.isNotEmpty()) { "Confirmation tag missing on commit" }
        val commit = content.commit()
        val preContextBytes = groupContext.toTlsBytes()

        // Authenticate the committer (RFC 9420 §6.1). A member signs with its
        // leaf key; an external joiner with the key of the leaf in its path
        // (§12.4.3.2) — it has no other.
        val committer: Int? =
            when (content.sender.senderType) {
                SenderType.MEMBER -> {
                    val index = content.sender.leafIndex
                    require(policy.wireFormatPolicy.accepts(wireFormat)) { "The group's wire format policy refuses a member's commit as $wireFormat" }
                    require(index in 0 until tree.leafCount) { "Invalid sender leaf index: $index" }
                    val leaf = requireNotNull(tree.getLeaf(index)) { "Sender leaf is blank at index $index" }
                    require(signature.isNotEmpty()) { "FramedContentTBS signature missing on commit from leaf $index" }
                    require(Framing.verify(signatureKeys, leaf.signatureKey, wireFormat, content, preContextBytes, signature, suite)) {
                        "Invalid FramedContentTBS signature on commit from leaf $index"
                    }
                    index
                }

                SenderType.NEW_MEMBER_COMMIT -> {
                    require(wireFormat == WireFormat.PUBLIC_MESSAGE) { "An external commit is a PublicMessage" }
                    val path = requireNotNull(commit.updatePath) { "An external commit MUST carry an UpdatePath" }
                    require(Framing.verify(signatureKeys, path.leafNode.signatureKey, wireFormat, content, preContextBytes, signature, suite)) {
                        "Invalid FramedContentTBS signature on external commit"
                    }
                    null
                }

                else -> {
                    throw IllegalArgumentException("A ${content.sender.senderType} sender cannot commit")
                }
            }

        // The epoch we are leaving, kept for late messages. Captured once the
        // committer is authenticated, so a forged commit costs no tree copy,
        // and before anything below changes the tree.
        val retainedForThisEpoch = if (observer) null else captureRetainedEpoch()

        // Resolve references against the pending pool BEFORE applying
        // anything, so the policy sees the proposals with their real senders.
        val resolved =
            commit.proposals.map { proposalOrRef ->
                when (proposalOrRef) {
                    is ProposalOrRef.Inline -> {
                        if (committer != null) {
                            PendingProposal(proposalOrRef.proposal, committer)
                        } else {
                            PendingProposal(proposalOrRef.proposal, 0, senderType = SenderType.NEW_MEMBER_COMMIT)
                        }
                    }

                    is ProposalOrRef.Reference -> {
                        val pending = findPendingProposal(proposalOrRef.proposalRef)
                        // RFC 9420 §12.4.3.2 gives an external commit no references;
                        // draft-ietf-mls-extensions §6.3.1 allows pending SelfRemoves.
                        require(committer != null || pending?.proposal is Proposal.SelfRemove) {
                            "An external commit cannot reference proposals other than SelfRemove (RFC 9420 §12.4.3.2, draft-ietf-mls-extensions §6.3.1)"
                        }
                        requireNotNull(pending) {
                            "Commit references unknown proposal (ref not found in pending proposals)"
                        }
                    }
                }
            }

        // The application's gate on inbound commits, mirroring what commit()
        // enforces locally: authorization has to run on both ends.
        if (committer != null) policy.authorizeCommit(view(), resolved, committer, hasUpdatePath = commit.updatePath != null)
        lastAppliedProposals = resolved
        val parentExtensions = groupContext.extensions

        val applied = applyProposalList(resolved, committer)

        // A commit that removes us still has to be a valid commit: everything
        // public about it is checked below as for anyone else, so a member
        // cannot talk us out of the group with one the others would refuse.
        // Only the key schedule is out of reach — the path was not encrypted
        // to us — and with it the confirmation tag; its PSKs were still
        // checked to be available (validateProposalList). Judge by the
        // proposals, not the tree: the same commit may add someone into our
        // old leaf.
        val removesUs = !observer && (myLeafIndex in applied.removedLeaves || !isLocalMember())
        val followsKeySchedule = !observer && !removesUs
        val pskSecret = if (followsKeySchedule) KeySchedule.pskSecret(applied.psks.map { it to requirePsk(it) }, suite) else ByteArray(0)
        // The external init secret comes from THIS epoch's external key pair.
        val externalInitSecret = if (followsKeySchedule) applied.externalInit?.let { deriveExternalInitSecret(it.kemOutput) } else null

        val updatePath = commit.updatePath
        require(updatePath != null || !applied.pathRequired) { "Commit is missing its required UpdatePath (RFC 9420 §12.4.2)" }
        // The new tree's hash, computed once the tree stops changing (after the
        // path merge) and used for the provisional and the new GroupContext.
        val newTreeHash by lazy { tree.treeHash(suite) }

        var commitSecret = ByteArray(suite.hashLength)
        // An external commit's committer is the leaf its path adds.
        var joinerLeafIndex = -1
        if (updatePath != null) {
            val senderLeafIndex: Int
            if (committer == null) {
                // The joiner takes the leftmost blank leaf, or extends the tree.
                senderLeafIndex = (0 until tree.leafCount).firstOrNull { tree.getLeaf(it) == null } ?: tree.leafCount
                joinerLeafIndex = senderLeafIndex
                GroupValidation.validateLeafNode(updatePath.leafNode, LeafNodeSource.COMMIT, groupId, senderLeafIndex, tree, null, groupContext.extensions, policy, now = null, suite = suite, signatureKeys = signatureKeys)
                // A resync replaces a member's earlier leaf, and must be the same member.
                applied.resyncedLeaf?.let { old -> policy.validateCredentialSuccession(old.credential, updatePath.leafNode.credential) }
                policy.authorizeExternalCommit(view(), updatePath.leafNode, applied.resyncedLeaf)
                requireFreshPathKeys(updatePath)
                check(tree.addLeaf(updatePath.leafNode) == senderLeafIndex)
                enforceRequiredAppComponents(requiredAppComponents(), emptySet(), mapOf(senderLeafIndex to null))
            } else {
                senderLeafIndex = committer
                val previous = checkNotNull(tree.getLeaf(committer))
                GroupValidation.validateLeafNode(updatePath.leafNode, LeafNodeSource.COMMIT, groupId, committer, tree, committer, groupContext.extensions, policy, now = null, suite = suite, signatureKeys = signatureKeys)
                require(!updatePath.leafNode.encryptionKey.contentEquals(previous.encryptionKey)) {
                    "UpdatePath leaf reuses the committer's encryption key"
                }
                policy.validateCredentialSuccession(previous.credential, updatePath.leafNode.credential)
                requireFreshPathKeys(updatePath)
                tree.setLeaf(committer, updatePath.leafNode)
                // The committer's replacement leaf may not drop a component the group requires.
                enforceRequiredAppComponents(requiredAppComponents(), emptySet(), mapOf(committer to previous))
            }

            val expectedLeafParentHash = TreeKem.mergePathKeys(tree, senderLeafIndex, updatePath.nodes.map { it.encryptionKey }, suite)
            require((updatePath.leafNode.parentHash ?: ByteArray(0)).contentEquals(expectedLeafParentHash)) {
                "Parent hash verification failed for UpdatePath"
            }
            prunePathKeys()

            if (followsKeySchedule) {
                val provisional = groupContext.copy(epoch = epoch + 1, treeHash = newTreeHash).toTlsBytes()
                val decrypted =
                    TreeKem.decryptPathSecrets(
                        tree = tree,
                        senderLeafIndex = senderLeafIndex,
                        myLeafIndex = myLeafIndex,
                        updatePath = updatePath,
                        excludedLeaves = applied.addedLeaves.map { it.first }.toSet(),
                        groupContext = provisional,
                        suite = suite,
                        privateKeyFor = ::privateKeyFor,
                    )
                pathPrivateKeys.putAll(decrypted.nodePrivateKeys)
                rememberPathPublicKeysFromTree(decrypted.nodePrivateKeys)
                commitSecret = decrypted.commitSecret
            }
        }
        prunePathKeys()

        // The application's rules on the resulting state, once every proposal
        // and the committer's new leaf are in. A commit that removes us is
        // judged too: it still has to be one the others accept.
        policy.validateResultingState(parentExtensions, resolved, committer ?: joinerLeafIndex, view())

        val confirmedTranscriptHash =
            suite.hash(interimTranscriptHash + Framing.confirmedTranscriptHashInput(wireFormat, content, signature))

        if (removesUs) {
            // The tree we keep shows the commit that took us out; nothing else follows.
            removedFromGroup = true
            pendingProposals.clear()
            forgetSentApplicationMessages()
            pendingCommit = null
            return
        }

        if (observer) {
            // Everything public about the new epoch, on the committer's word for the tag.
            groupContext = groupContext.copy(epoch = epoch + 1, treeHash = newTreeHash, confirmedTranscriptHash = confirmedTranscriptHash)
            interimTranscriptHash = interimTranscriptHashOf(confirmedTranscriptHash, confirmationTag, suite)
            applied.reInit?.let { reInitPending = it }
            pendingProposals.clear()
            return
        }

        rememberResumptionPsk()
        groupContext =
            groupContext.copy(
                epoch = epoch + 1,
                treeHash = newTreeHash,
                confirmedTranscriptHash = confirmedTranscriptHash,
            )
        epochSecrets = KeySchedule(groupContext.toTlsBytes(), suite).deriveEpochSecrets(commitSecret, externalInitSecret ?: initSecret, pskSecret)
        initSecret = epochSecrets.initSecret
        commitSecret.fill(0)
        externalInitSecret?.fill(0)

        // The last line of defense: a committer with a valid signing key but a
        // forged tree or key schedule cannot produce this tag.
        val expectedTag = computeConfirmationTag(epochSecrets.confirmationKey, confirmedTranscriptHash, suite)
        require(constantTimeEquals(confirmationTag, expectedTag)) {
            "Confirmation tag verification failed"
        }
        interimTranscriptHash = interimTranscriptHashOf(confirmedTranscriptHash, expectedTag, suite)
        secretTree = secretTreeFor(policy, epochSecrets.encryptionSecret, tree.leafCount, suite)
        pushRetainedEpoch(checkNotNull(retainedForThisEpoch))

        applied.reInit?.let { reInitPending = it }
        pendingProposals.clear()
        pendingUpdateKeys.clear()
        forgetSentApplicationMessages()
        pendingCommit = null
    }

    /** The proposals of the last inbound commit applied, for [processMessage]'s result. */
    private var lastAppliedProposals: List<PendingProposal> = emptyList()

    /**
     * RFC 9420 §12.4.2: none of the public keys in an UpdatePath may already
     * appear anywhere in the tree, and they must differ from each other. Each
     * must also be a key encapsulation accepts.
     */
    private fun requireFreshPathKeys(updatePath: UpdatePath) {
        val inTree = mutableSetOf<String>()
        for (node in 0 until BinaryTree.nodeCount(maxOf(tree.leafCount, 1))) {
            when (val n = tree.getNode(node)) {
                is TreeNode.Leaf -> inTree.add(Hex.encode(n.leafNode.encryptionKey))
                is TreeNode.Parent -> inTree.add(Hex.encode(n.parentNode.encryptionKey))
                null -> Unit
            }
        }
        // The leaf's key is checked with the rest of the leaf (validateLeafNode).
        for ((i, node) in updatePath.nodes.withIndex()) GroupValidation.requireValidHpkeKey(suite, node.encryptionKey, "UpdatePath node $i encryption_key")
        val keys = listOf(updatePath.leafNode.encryptionKey) + updatePath.nodes.map { it.encryptionKey }
        val seen = mutableSetOf<String>()
        for (key in keys) {
            val hex = Hex.encode(key)
            require(hex !in inTree) { "UpdatePath reuses a public key already in the tree" }
            require(seen.add(hex)) { "UpdatePath repeats a public key" }
        }
    }

    /**
     * The pooled proposal a commit's ProposalRef names. Only proposals that
     * travelled on their own have a reference (RFC 9420 §5.2 hashes the
     * AuthenticatedContent they came in); one we staged and never sent has
     * none, since nobody else holds it to reference.
     */
    private fun findPendingProposal(ref: ByteArray): PendingProposal? = pendingProposals.find { it.refUnder(suite)?.contentEquals(ref) == true }

    // --- Proposal Reception ---

    /**
     * Authenticate and stage a standalone proposal that arrived as a
     * PublicMessage (RFC 9420 §6.2, §12.1).
     *
     * Accepts proposals from members (membership_tag and signature checked),
     * from the group's `external_senders` and from a new member proposing its
     * own Add. Each is validated as RFC 9420 §12.1 describes and offered to
     * [MlsGroupPolicy.authorizeProposal] before it joins the pending pool.
     */
    public fun receivePublicMessageProposal(pubMsg: PublicMessage) {
        require(pubMsg.contentType == ContentType.PROPOSAL) {
            "Expected PublicMessage with content_type == PROPOSAL, got ${pubMsg.contentType}"
        }
        receivePublicProposal(pubMsg)
    }

    private fun receivePublicProposal(pubMsg: PublicMessage): PendingProposal {
        require(pubMsg.epoch == groupContext.epoch) {
            "Proposal epoch ${pubMsg.epoch} doesn't match current epoch ${groupContext.epoch}"
        }
        require(pubMsg.groupId.contentEquals(groupContext.groupId)) {
            "Proposal group_id doesn't match current group"
        }
        val content = pubMsg.framedContent()
        val contextBytes = groupContext.toTlsBytes()
        when (pubMsg.sender.senderType) {
            SenderType.MEMBER -> {
                val senderLeafIndex = pubMsg.sender.leafIndex
                require(senderLeafIndex in 0 until tree.leafCount) { "Sender leaf index $senderLeafIndex out of range" }
                val senderLeaf = requireNotNull(tree.getLeaf(senderLeafIndex)) { "Sender leaf is blank at index $senderLeafIndex" }
                require(Framing.verify(signatureKeys, senderLeaf.signatureKey, WireFormat.PUBLIC_MESSAGE, content, contextBytes, pubMsg.signature, suite)) {
                    "Invalid FramedContentTBS signature on PublicMessage proposal from leaf $senderLeafIndex"
                }
                val membershipTag =
                    requireNotNull(pubMsg.membershipTag) {
                        "PublicMessage proposal from leaf $senderLeafIndex is missing membership_tag"
                    }
                require(observer || constantTimeEquals(Framing.membershipTag(epochSecrets.membershipKey, content, contextBytes, pubMsg.signature, null, suite), membershipTag)) {
                    "Invalid membership_tag on PublicMessage proposal from leaf $senderLeafIndex"
                }
            }

            SenderType.EXTERNAL -> {
                val externalSenders = externalSenders()
                val index = pubMsg.sender.leafIndex
                require(index in externalSenders.indices) { "Unknown external sender $index" }
                require(Framing.verify(signatureKeys, externalSenders[index].signatureKey, WireFormat.PUBLIC_MESSAGE, content, null, pubMsg.signature, suite)) {
                    "Invalid FramedContentTBS signature on proposal from external sender $index"
                }
            }

            SenderType.NEW_MEMBER_PROPOSAL -> {
                val add = content.proposal() as? Proposal.Add ?: throw IllegalArgumentException("A new_member_proposal sender may only propose its own Add")
                require(Framing.verify(add.keyPackage.leafNode.signatureKey, WireFormat.PUBLIC_MESSAGE, content, null, pubMsg.signature, suite)) {
                    "Invalid FramedContentTBS signature on new member's Add proposal"
                }
            }

            SenderType.NEW_MEMBER_COMMIT -> {
                throw IllegalArgumentException("A new_member_commit sender cannot send a proposal")
            }
        }
        return receiveProposal(content, WireFormat.PUBLIC_MESSAGE, pubMsg.signature)
    }

    /**
     * Validate an authenticated standalone proposal (RFC 9420 §12.1) and add
     * it to the pending pool, keyed for ProposalRef lookup by the exact
     * AuthenticatedContent it arrived in (§5.2).
     */
    private fun receiveProposal(
        content: FramedContent,
        wireFormat: WireFormat,
        signature: ByteArray,
    ): PendingProposal {
        val proposal = content.proposal()
        val sender = content.sender
        when (sender.senderType) {
            SenderType.MEMBER -> {
                require(proposal !is Proposal.ExternalInit) { "ExternalInit is never sent on its own" }
                if (proposal is Proposal.SelfRemove) {
                    // The draft states the rule for the sender; a receiver
                    // holds it to it, whatever the policy accepts otherwise.
                    require(wireFormat == WireFormat.PUBLIC_MESSAGE) { SELF_REMOVE_WIRE_FORMAT }
                } else {
                    require(policy.wireFormatPolicy.accepts(wireFormat)) { "The group's wire format policy refuses a member's proposal as $wireFormat" }
                }
            }

            SenderType.EXTERNAL -> {
                // RFC 9420 §12.1.8: external senders may propose these only.
                require(
                    proposal is Proposal.Add ||
                        proposal is Proposal.Remove ||
                        proposal is Proposal.Psk ||
                        proposal is Proposal.ReInit ||
                        proposal is Proposal.GroupContextExtensions,
                ) { "An external sender cannot propose ${proposal.proposalType}" }
            }

            SenderType.NEW_MEMBER_PROPOSAL -> {
                require(proposal is Proposal.Add) { "A new_member_proposal sender may only propose its own Add" }
            }

            SenderType.NEW_MEMBER_COMMIT -> {
                throw IllegalArgumentException("A new_member_commit sender cannot send a proposal")
            }
        }

        // RFC 9420 §12.1: the proposal on its own must be valid against this epoch.
        when (proposal) {
            is Proposal.Add -> {
                // No lifetime check: the commit that references this proposal
                // would then be unresolvable here alone. The committer checks it
                // (see selectProposalsForCommit).
                GroupValidation.validateKeyPackage(proposal.keyPackage, groupContext, tree, policy, now = null)
            }

            is Proposal.Update -> {
                val previous = checkNotNull(tree.getLeaf(sender.leafIndex))
                GroupValidation.validateLeafNode(proposal.leafNode, LeafNodeSource.UPDATE, groupId, sender.leafIndex, tree, sender.leafIndex, groupContext.extensions, policy, now = null, suite = suite, signatureKeys = signatureKeys)
                require(!proposal.leafNode.encryptionKey.contentEquals(previous.encryptionKey)) { "Update proposal reuses the leaf's encryption key" }
                policy.validateCredentialSuccession(previous.credential, proposal.leafNode.credential)
            }

            is Proposal.Remove -> {
                require(isLiveLeaf(proposal.removedLeafIndex)) { "Cannot remove blank leaf at index ${proposal.removedLeafIndex}" }
            }

            is Proposal.Psk -> {
                require(proposal.psk.pskNonce.size == suite.hashLength) { "psk_nonce must be KDF.Nh bytes" }
            }

            is Proposal.ReInit -> {
                requireSupportedReInit(proposal)
            }

            else -> {}
        }

        val authenticatedContent = Framing.authenticatedContent(wireFormat, content, signature)
        val pending =
            PendingProposal(
                proposal = proposal,
                senderLeafIndex = sender.leafIndex,
                authenticatedContentBytes = authenticatedContent,
                senderType = sender.senderType,
            )
        policy.authorizeProposal(view(), pending)

        // The same message delivered twice stages once.
        val ref = checkNotNull(pending.refUnder(suite))
        findPendingProposal(ref)?.let { return it }
        pendingProposals.add(pending)
        return pending
    }

    /** RFC 9420 §12.1.8.1 `external_senders`: who outside the group may send proposals to it. */
    private fun externalSenders(): List<ExternalSender> {
        val ext = groupContext.extensions.find { it.extensionType == EXTERNAL_SENDERS_EXTENSION_TYPE } ?: return emptyList()
        val reader = TlsReader(ext.extensionData)
        return reader.readVectorVarInt { r -> ExternalSender(r.readOpaqueVarInt(), Credential.decodeTls(r)) }.also {
            reader.requireFullyConsumed("external_senders")
        }
    }

    /** One entry of the `external_senders` GroupContext extension. */
    public class ExternalSender(
        public val signatureKey: ByteArray,
        public val credential: Credential,
    )
    // --- Exporter ---

    /**
     * MLS-Exporter function for deriving application-specific keys.
     *
     * Marmot, for instance, derives the outer ChaCha20-Poly1305 key for its
     * GroupEvents with label "marmot" and context "group-event" — see
     * [MlsGroupPolicy.commitExporter], which is how the engine reaches it
     * without naming any one binding.
     */
    public fun exporterSecret(
        label: String,
        context: ByteArray,
        length: Int,
    ): ByteArray = KeySchedule.mlsExporter(epochSecrets.exporterSecret, label, context, length, suite)

    // --- External Join Support (RFC 9420 Section 8.3, 12.4.3.2) ---

    /**
     * Get the group's external public key for external commits.
     * Non-members use this to join the group via external commit.
     *
     * external_priv, external_pub = KEM.DeriveKeyPair(external_secret)
     */
    public fun externalPub(): ByteArray {
        val kp = suite.deriveHpkeKeyPair(epochSecrets.externalSecret)
        return kp.publicKey
    }

    /**
     * Get the GroupInfo for publishing (needed by external joiners).
     * Includes the ratchet tree and the `external_pub` extension.
     */
    public fun groupInfo(): GroupInfo = signedGroupInfo(includeRatchetTree = true, includeExternalPub = true)

    /**
     * This epoch's GroupInfo as an MLSMessage (wire format `mls_group_info`),
     * the form other implementations publish for external joins.
     *
     * @param includeRatchetTree false when joiners get the tree out of band.
     */
    public fun groupInfoMessage(includeRatchetTree: Boolean = true): ByteArray = MlsMessage(wireFormat = WireFormat.GROUP_INFO, payload = signedGroupInfo(includeRatchetTree, includeExternalPub = true).toTlsBytes()).toTlsBytes()

    /**
     * RFC 9420 §12.4.3: GroupInfo signed by us, whose confirmation_tag is the
     * one the commit that created this epoch carried.
     */
    private fun signedGroupInfo(
        includeRatchetTree: Boolean,
        includeExternalPub: Boolean,
    ): GroupInfo {
        val extensions = mutableListOf<Extension>()
        if (includeRatchetTree) extensions.add(Extension(RATCHET_TREE_EXTENSION_TYPE, exportTreeBytesInternal()))
        // ExternalPub is `struct { HPKEPublicKey external_pub; }`, and an HPKEPublicKey is opaque<V>.
        if (includeExternalPub) extensions.add(Extension(EXTERNAL_PUB_EXTENSION_TYPE, TlsWriter().apply { putOpaqueVarInt(externalPub()) }.toByteArray()))
        val unsigned =
            GroupInfo(
                groupContext = groupContext,
                extensions = extensions,
                confirmationTag = computeConfirmationTag(epochSecrets.confirmationKey, groupContext.confirmedTranscriptHash, suite),
                signer = myLeafIndex,
                signature = ByteArray(0),
            )
        return unsigned.copy(signature = signatureKeys.signer(suite, signingPrivateKey).signWithLabel("GroupInfoTBS", unsigned.encodeTbs()))
    }

    private fun exportTreeBytesInternal(): ByteArray {
        val w = TlsWriter()
        tree.encodeTls(w)
        return w.toByteArray()
    }

    /**
     * Derive the external init_secret from an ExternalInit proposal's kem_output.
     * Used by existing members when processing an external commit.
     */
    internal fun deriveExternalInitSecret(kemOutput: ByteArray): ByteArray {
        val externalKp = suite.deriveHpkeKeyPair(epochSecrets.externalSecret)
        return suite.hpkeExportReceiver(kemOutput, externalKp.privateKey, ByteArray(0), "MLS 1.0 external init secret".encodeToByteArray(), suite.hashLength)
    }

    /**
     * `psk_secret` (RFC 9420 §8.4) for the PreSharedKey proposals in
     * [proposals], resolved from this group's PSKs. Zeros when there are none.
     */
    @InternalMlsApi
    public fun computePskSecret(proposals: List<Proposal>): ByteArray = KeySchedule.pskSecret(proposals.filterIsInstance<Proposal.Psk>().map { it.psk to requirePsk(it.psk) }, suite)

    /**
     * Verify the membership_tag on a PublicMessage (RFC 9420 Section 6.2).
     * membership_tag = HMAC(membership_key, AuthenticatedContentTBM)
     * where AuthenticatedContentTBM = AuthenticatedContent with the membership_tag zeroed.
     *
     * @param authenticatedContentBytes the TLS-serialized AuthenticatedContent (without tag)
     * @param membershipTag the received membership_tag to verify
     * @return true if the tag is valid
     */
    public fun verifyMembershipTag(
        authenticatedContentBytes: ByteArray,
        membershipTag: ByteArray,
    ): Boolean {
        val expectedTag = suite.mac(epochSecrets.membershipKey, authenticatedContentBytes)
        return constantTimeEquals(expectedTag, membershipTag)
    }

    /**
     * Resolve a commit's proposals as THIS state sees them, or null when it
     * references a proposal this state does not hold.
     *
     * Convergence needs this without applying anything: a candidate parent is
     * tried by several competing commits, and judging authorization must not
     * advance the state being judged against.
     */
    public fun resolveCommitProposals(pubMsg: PublicMessage): List<PendingProposal>? {
        val commit =
            try {
                Commit.decodeTls(TlsReader(pubMsg.content))
            } catch (_: Exception) {
                return null
            }
        val resolved = mutableListOf<PendingProposal>()
        for (proposalOrRef in commit.proposals) {
            when (proposalOrRef) {
                is ProposalOrRef.Inline -> {
                    resolved.add(PendingProposal(proposalOrRef.proposal, pubMsg.sender.leafIndex))
                }

                is ProposalOrRef.Reference -> {
                    val match = findPendingProposal(proposalOrRef.proposalRef) ?: return null
                    resolved.add(match)
                }
            }
        }
        return resolved
    }

    /**
     * Whether [pubMsg]'s committer is authorized to make it against THIS state,
     * without applying anything.
     *
     * Runs the same two gates the apply path runs, so an inbound commit and one
     * we authored are held to one rule rather than two that drift. Authorization
     * is parent-relative: this answer is only meaningful once MLS
     * authentication has already established that this state IS the commit's
     * candidate parent.
     */
    public fun isCommitAuthorized(pubMsg: PublicMessage): Boolean {
        val proposals = resolveCommitProposals(pubMsg) ?: return false
        return try {
            val hasUpdatePath = Commit.decodeTls(TlsReader(pubMsg.content)).updatePath != null
            policy.authorizeCommit(view(), proposals, pubMsg.sender.leafIndex, hasUpdatePath)
            true
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Whether every proposal in [pubMsg] is one its own sender may make without
     * admin authority — a self-Update, or SelfRemove of itself.
     *
     * This is the `ordinary` / `privileged` distinction convergence compares on:
     * a commit is `privileged` exactly when its applicable rule REQUIRES an
     * active admin, so one an ordinary member could also have made stays
     * ordinary even when an admin happened to send it.
     */
    public fun isSelfOnlyCommit(pubMsg: PublicMessage): Boolean {
        val proposals = resolveCommitProposals(pubMsg) ?: return false
        if (proposals.isEmpty()) return false
        val committer = pubMsg.sender.leafIndex
        val allSelfRemove =
            proposals.all { it.proposal is Proposal.SelfRemove && it.senderLeafIndex == committer }
        if (allSelfRemove) return true
        return proposals.size == 1 &&
            proposals[0].proposal is Proposal.Update &&
            proposals[0].senderLeafIndex == committer
    }

    /**
     * Verify RFC 9420 §6.2 membership_tag on an inbound PublicMessage Commit.
     * The tag binds the whole `(TBS || FramedContentAuthData)` payload to
     * the sender's epoch — if it's missing or wrong, the sender either
     * isn't a member or the message was tampered with. Returns false for
     * either case; callers should reject the commit before advancing state.
     */
    public fun verifyPublicMessageCommitMembershipTag(pubMsg: PublicMessage): Boolean {
        val membershipTag = pubMsg.membershipTag ?: return false
        if (membershipTag.isEmpty()) return false
        val confirmationTag = pubMsg.confirmationTag ?: return false
        if (pubMsg.sender.senderType != SenderType.MEMBER) return false
        val expected = Framing.membershipTag(epochSecrets.membershipKey, pubMsg.framedContent(), groupContext.toTlsBytes(), pubMsg.signature, confirmationTag, suite)
        return constantTimeEquals(expected, membershipTag)
    }

    /**
     * RFC 9420 §12.1.7: a commit is invalid if it leaves the group with a
     * `required_capabilities` extension some member does not satisfy.
     *
     * Run AFTER every proposal in the commit has been applied, which is what
     * makes the spec's parenthetical fall out for free: the tree already
     * includes members added in this commit and excludes members removed by
     * it, so iterating the current leaves is exactly the right set.
     *
     * The failure this prevents is a split group. A GroupContextExtensions
     * proposal that raises the bar above what a sitting member advertises is
     * rejected by every peer that checks and accepted by every peer that does
     * not, and the two halves diverge at the next epoch with nothing pointing
     * at the cause.
     */
    private fun enforceRequiredCapabilities() {
        val required = findRequiredCapabilities(groupContext.extensions) ?: return
        for (i in 0 until tree.leafCount) {
            val leaf = tree.getLeaf(i) ?: continue
            requireCapabilitiesMeetRequirements(leaf.capabilities, required, "Member leaf $i")
        }
    }

    /** The component ids the GroupContext's `app_components` entry requires, or empty when it has none. */
    private fun requiredAppComponents(): Set<Int> = ComponentsList.supportedOrRequired(appDataDictionary()).toSet()

    /**
     * draft-ietf-mls-extensions: every member must support the components the
     * GroupContext's `app_components` entry requires, as advertised by the
     * `app_components` entry in its own LeafNode's `app_data_dictionary`.
     *
     * A leaf a commit adds ([addedLeaves]) must advertise all of them, which
     * keeps an Add of an unsupported KeyPackage out. A leaf it replaces
     * ([replacedLeaves], new index to the leaf it had before) may not stop
     * advertising one its previous leaf did, which keeps a downgrading Update or
     * UpdatePath out; a replacement with no previous leaf counts as added. When
     * the commit grows the required set (an activation), every leaf is checked:
     * a component may be required only once all leaves advertise it.
     *
     * A sitting member whose leaf already lacked a required component (a group
     * that predates this check) can still commit with its old advertisement:
     * rejecting that would fork the group, because the committer merges its own
     * commit while every receiver refuses it.
     *
     * Run AFTER every proposal is applied, like [enforceRequiredCapabilities].
     */
    private fun enforceRequiredAppComponents(
        requiredBefore: Set<Int>,
        addedLeaves: Set<Int>,
        replacedLeaves: Map<Int, LeafNode?>,
    ) {
        val required = requiredAppComponents()
        if (required.isEmpty()) return
        if (!requiredBefore.containsAll(required)) {
            for (i in 0 until tree.leafCount) requireAdvertised(i, required)
            return
        }
        for (i in addedLeaves) requireAdvertised(i, required)
        for ((i, previous) in replacedLeaves) {
            if (previous == null) {
                requireAdvertised(i, required)
            } else {
                val previouslyAdvertised = advertisedComponents(previous)
                requireAdvertised(i, required.filterTo(mutableSetOf()) { it in previouslyAdvertised })
            }
        }
    }

    private fun advertisedComponents(leaf: LeafNode): List<Int> = AppDataDictionary.fromExtensions(leaf.extensions)?.let { ComponentsList.supportedOrRequired(it) }.orEmpty()

    private fun requireAdvertised(
        leafIndex: Int,
        components: Set<Int>,
    ) {
        if (components.isEmpty()) return
        val leaf = tree.getLeaf(leafIndex) ?: return
        val supported = advertisedComponents(leaf)
        val missing = components.filterNot { it in supported }
        require(missing.isEmpty()) {
            "Member leaf $leafIndex does not advertise required app components " +
                missing.joinToString { "0x" + it.toString(16).padStart(4, '0') }
        }
    }

    /**
     * Fold every `AppDataUpdate` proposal in a commit into the GroupContext
     * `app_data_dictionary`.
     *
     * Two ordering rules matter, and both change the resulting GroupContext
     * bytes — and therefore the epoch's key schedule — if we get them wrong:
     *
     *  1. These run AFTER the rest of the proposal list, so a
     *     `GroupContextExtensions` proposal in the same commit is already
     *     applied and we update the dictionary it produced.
     *  2. The dictionary extension is added-or-replaced in place and is never
     *     dropped, even when the last component is removed and the dictionary
     *     ends up empty. An absent extension and an empty one are different
     *     GroupContexts.
     *
     * MLS deliberately leaves the meaning of an update payload to the
     * application — openmls hands the proposals back for the app to resolve —
     * because a component's payload can be an arbitrary diff. The policy's
     * [MlsGroupPolicy.resolveAppDataUpdate] turns each payload into the new
     * value: the identity by default (full replacement), a diff applied to the
     * parent's value for a component that defines one (Marmot's device
     * roster). The parent value is the one in [parentExtensions], the
     * GroupContext the commit starts from, as OpenMLS's `old_value` is; a
     * policy that throws refuses the commit, and the caller's [atomically]
     * leaves the group as it was.
     */
    private fun applyAppDataUpdateProposals(
        updates: List<Proposal.AppDataUpdate>,
        parentExtensions: List<Extension>,
    ) {
        if (updates.isEmpty()) return

        val parentDictionary = AppDataDictionary.fromExtensionsOrEmpty(parentExtensions)
        var dictionary = AppDataDictionary.fromExtensionsOrEmpty(groupContext.extensions)
        for (update in updates) {
            dictionary =
                when (val operation = update.operation) {
                    is Proposal.AppDataUpdate.Operation.Update -> {
                        dictionary.with(
                            update.componentId,
                            policy.resolveAppDataUpdate(parentExtensions, update.componentId, parentDictionary[update.componentId], operation.data),
                        )
                    }

                    Proposal.AppDataUpdate.Operation.Remove -> {
                        dictionary.without(update.componentId)
                    }
                }
        }

        val extension = dictionary.toExtension()
        val existing = groupContext.extensions.indexOfFirst { it.extensionType == AppDataDictionary.EXTENSION_TYPE }
        val newExtensions =
            if (existing >= 0) {
                groupContext.extensions.toMutableList().also { it[existing] = extension }
            } else {
                groupContext.extensions + extension
            }
        groupContext = groupContext.copy(extensions = newExtensions)
    }

    /**
     * Build the Welcome for the members a commit added (RFC 9420 §12.4.3.1).
     *
     * Each joiner's GroupSecrets carries the path secret at the lowest common
     * ancestor of its leaf and ours when the commit had an UpdatePath —
     * without it the joiner holds no key above its own leaf and cannot decrypt
     * the next commit addressed to its (already merged) subtree — and the
     * PreSharedKeyIDs the commit used, so it can derive the same epoch.
     */
    private fun buildWelcome(
        addedMembers: List<Pair<Int, MlsKeyPackage>>,
        generated: TreeKem.GeneratedPath?,
        psks: List<PreSharedKeyId>,
        includeRatchetTree: Boolean,
    ): ByteArray {
        val groupInfo = signedGroupInfo(includeRatchetTree, includeExternalPub = false)
        val (welcomeKey, welcomeNonce) = welcomeKeyNonce(epochSecrets.welcomeSecret, suite)
        val encryptedGroupInfo = suite.aeadEncrypt(welcomeKey, welcomeNonce, ByteArray(0), groupInfo.toTlsBytes())

        val secrets =
            addedMembers.map { (leafIndex, kp) ->
                val groupSecrets =
                    GroupSecrets(
                        joinerSecret = epochSecrets.joinerSecret,
                        pathSecret = generated?.pathSecretFor(tree, myLeafIndex, leafIndex),
                        psks = psks,
                    )
                // The HPKE context is the encrypted_group_info (RFC 9420 §12.4.3.1).
                val sealed = suite.encryptWithLabel(kp.initKey, "Welcome", encryptedGroupInfo, groupSecrets.toTlsBytes())
                EncryptedGroupSecrets(kp.reference(), sealed)
            }

        return MlsMessage(
            wireFormat = WireFormat.WELCOME,
            payload = Welcome(cipherSuite = groupContext.cipherSuite, secrets = secrets, encryptedGroupInfo = encryptedGroupInfo).toTlsBytes(),
        ).toTlsBytes()
    }

    public companion object {
        private const val MAX_SENT_APPLICATION_MESSAGES = 10_000

        /** Plaintext and authenticated-data bytes kept for our own echoes: as much as one message of the default size cap. */
        private const val MAX_SENT_APPLICATION_BYTES: Long = 16L * 1024 * 1024
        private const val MAX_SENT_PROPOSAL_MESSAGES = 256

        /** draft-ietf-mls-extensions-11 §6.3.1, for a SelfRemove in any other wire format. */
        private const val SELF_REMOVE_WIRE_FORMAT = "A SelfRemove proposal MUST be sent as a PublicMessage (draft-ietf-mls-extensions §6.3.1)"

        // RFC 9420 §13.3 IANA registry: 0x0002 is ratchet_tree.
        // (0x0001 is application_id — using it here makes Welcomes
        // unreadable to OpenMLS/MDK/whitenoise.)
        private const val RATCHET_TREE_EXTENSION_TYPE = 0x0002

        /** How many former epochs' resumption PSKs a group remembers. */
        private const val RESUMPTION_PSK_EPOCHS = 64

        /** [capabilities] with GREASE values when [policy] asks for them (RFC 9420 §13.5). */
        private fun greased(
            policy: MlsGroupPolicy,
            capabilities: Capabilities,
        ): Capabilities = if (policy.greaseCapabilities) Grease.addTo(capabilities) else capabilities

        /**
         * [capabilities] with [suite] listed in its ciphersuites (RFC 9420
         * §7.2: a leaf lists the group's suite). 0x0001 leaves are returned
         * as given, so a 0x0001 leaf stays byte-for-byte what it was.
         */
        internal fun withSuite(
            capabilities: Capabilities,
            suite: MlsCipherSuite,
        ): Capabilities =
            if (suite.id == MlsCipherSuite.DEFAULT.id || suite.id in capabilities.ciphersuites) {
                capabilities
            } else {
                capabilities.copy(ciphersuites = listOf(suite.id) + capabilities.ciphersuites)
            }

        /** A SecretTree with [policy]'s ratchet limits. */
        private fun secretTreeFor(
            policy: MlsGroupPolicy,
            encryptionSecret: ByteArray,
            leafCount: Int,
            suite: MlsCipherSuite,
        ) = SecretTree(encryptionSecret, leafCount, policy.maxForwardRatchetDistance, policy.outOfOrderTolerance, suite)

        private fun interimTranscriptHashOf(
            confirmedTranscriptHash: ByteArray,
            confirmationTag: ByteArray,
            suite: MlsCipherSuite,
        ): ByteArray {
            val w = TlsWriter()
            w.putBytes(confirmedTranscriptHash)
            w.putOpaqueVarInt(confirmationTag)
            return suite.hash(w.toByteArray())
        }

        /** The AEAD key and nonce that seal a Welcome's GroupInfo. */
        private fun welcomeKeyNonce(
            welcomeSecret: ByteArray,
            suite: MlsCipherSuite,
        ): Pair<ByteArray, ByteArray> =
            suite.expandWithLabel(welcomeSecret, "key", ByteArray(0), suite.aeadKeyLength) to
                suite.expandWithLabel(welcomeSecret, "nonce", ByteArray(0), suite.aeadNonceLength)

        /**
         * Compute confirmation_tag = MAC(confirmation_key, confirmed_transcript_hash).
         * Static version usable from companion object factory methods.
         */
        private fun computeConfirmationTag(
            confirmationKey: ByteArray,
            confirmedTranscriptHash: ByteArray,
            suite: MlsCipherSuite,
        ): ByteArray = suite.mac(confirmationKey, confirmedTranscriptHash)

        // RFC 9420 §13.3 IANA registry: 0x0003 is required_capabilities.
        // (0x0002 is ratchet_tree — putting it here makes GroupContext
        // unreadable to OpenMLS/MDK, which type-validates extensions by
        // context.)
        public const val REQUIRED_CAPABILITIES_EXTENSION_TYPE: Int = 0x0003

        // RFC 9420 §13.3 IANA registry: 0x0004 is external_pub.
        // (0x0003 is required_capabilities — using it here makes
        // external-join GroupInfos unreadable to OpenMLS/MDK.)
        private const val EXTERNAL_PUB_EXTENSION_TYPE = 0x0004

        // 0x0005, not 0x0004: the two sat on the same value here, which made
        // the pair indistinguishable anywhere they were compared as a set.
        private const val EXTERNAL_SENDERS_EXTENSION_TYPE = 0x0005

        /**
         * The extension types RFC 9420 §7.2 calls "default".
         *
         * A capabilities field MUST NOT list them, so they can never satisfy
         * the §13.4 all-members-support rule and have to be exempt from it
         * instead. This is the whole exemption: a type being one the code
         * happens to recognise is not a reason to skip the check, and a
         * binding's own extension types come from [MlsGroupPolicy.knownExtensionTypes].
         */
        private val DEFAULT_EXTENSION_TYPES = GroupValidation.DEFAULT_EXTENSION_TYPES

        /** MLS self_remove proposal type (MIP-00 / MIP-03). */
        public const val SELF_REMOVE_PROPOSAL_TYPE: Int = 0x000A

        /** MLS extensions draft `app_data_update` proposal type. */
        public const val APP_DATA_UPDATE_PROPOSAL_TYPE: Int = 0x0008

        /**
         * How many former epochs [decryptFormerEpoch] can still read. Each one
         * keeps that epoch's decryption secrets, so this is a forward-secrecy
         * trade (RFC 9420 §15.2). 5 matches OpenMLS's default lookback, which
         * MDK and White Noise use: with fewer, a late message they still open
         * would be unreadable here. An epoch that leaves the window is dropped
         * from the group and from the next [saveState].
         */
        public const val RETAIN_EPOCHS: Int = 5

        /** How far back a fresh KeyPackage LeafNode's `not_before` is set. */
        private const val LIFETIME_SKEW_SECONDS = 3_600L

        /**
         * 84 days. The spec's ceiling is 84 days plus one hour of skew, so this
         * leaves the whole skew allowance as headroom rather than sitting
         * exactly on the limit.
         */
        private const val LIFETIME_SPAN_SECONDS = 84L * 24 * 60 * 60

        /**
         * Parsed view of the RFC 9420 §7.2 `required_capabilities` extension.
         *
         * The on-wire struct is three `uint16<V>` vectors —
         * `extensions / proposals / credentials` — that name the types every
         * member of the group MUST advertise in their leaf [Capabilities].
         */
        @InternalMlsApi
        public data class RequiredCapabilities(
            val extensions: List<Int>,
            val proposals: List<Int>,
            val credentials: List<Int>,
        )

        /**
         * Decode the `required_capabilities` extension from the GroupContext
         * extension list, or `null` if the group hasn't installed one (some
         * peers may omit it; treat missing as "no restriction").
         */
        @InternalMlsApi
        public fun findRequiredCapabilities(extensions: List<Extension>): RequiredCapabilities? {
            val ext = extensions.find { it.extensionType == REQUIRED_CAPABILITIES_EXTENSION_TYPE } ?: return null
            val r = TlsReader(ext.extensionData)

            fun readUint16List(data: ByteArray): List<Int> {
                val rr = TlsReader(data)
                val list = mutableListOf<Int>()
                while (rr.hasRemaining) list.add(rr.readUint16())
                return list
            }
            val exts = readUint16List(r.readOpaqueVarInt())
            val props = readUint16List(r.readOpaqueVarInt())
            val creds = readUint16List(r.readOpaqueVarInt())
            return RequiredCapabilities(exts, props, creds)
        }

        /**
         * RFC 9420 §7.2 + §12.4.2: every member's leaf [Capabilities] MUST
         * advertise every type listed in the group's `required_capabilities`
         * extension. Adding a member whose KeyPackage doesn't meet the
         * requirement leaves the group in a non-conformant state where
         * peers that DO enforce the requirement will reject any commit that
         * touches that leaf.
         *
         * Throws [IllegalStateException] with a precise diff so debugging
         * an interop break against another implementation is one log line.
         */
        @InternalMlsApi
        public fun requireCapabilitiesMeetRequirements(
            caps: Capabilities,
            req: RequiredCapabilities,
            who: String,
        ) {
            val missingExts = req.extensions.filter { it !in caps.extensions }
            val missingProps = req.proposals.filter { it !in caps.proposals }
            val missingCreds = req.credentials.filter { it !in caps.credentials }
            if (missingExts.isNotEmpty() || missingProps.isNotEmpty() || missingCreds.isNotEmpty()) {
                throw IllegalStateException(
                    "$who capabilities don't meet required_capabilities: " +
                        "missing extensions=$missingExts proposals=$missingProps credentials=$missingCreds",
                )
            }
        }

        /** RFC 9420 §7.9.2 ParentHashInput TLS encoding. */
        internal fun encodeParentHashInput(
            encryptionKey: ByteArray,
            parentHash: ByteArray,
            originalSiblingTreeHash: ByteArray,
        ): ByteArray = TreeKem.encodeParentHashInput(encryptionKey, parentHash, originalSiblingTreeHash)

        /**
         * RFC 9420 §7.9.2 "Verifying Parent Hashes", over the STATIC tree a
         * joiner reconstructs from a Welcome's GroupInfo.
         *
         * Without it a malicious or misconfigured GroupInfo signer could ship
         * a tree whose stored parent_hash values do not match its shape; peers
         * that DO validate would reject every commit produced from it, and the
         * joiner would not notice until an epoch silently rolled back.
         * Returns `null` on success, or a human-readable failure reason.
         *
         * The rule is per PARENT node, not per leaf: for each non-blank parent
         * P, EXACTLY ONE of its two subtrees must contain a node whose
         * `parent_hash` equals `ParentHash(P, other_subtree)`. That node is the
         * child the committer descended through when it set P; the other
         * subtree supplies the sibling hash.
         *
         * We used to re-derive every COMMIT-source leaf's `parent_hash`
         * top-down from the CURRENT tree and demand a match. That is a much
         * stronger claim than the RFC makes, and a false one: a later commit
         * refreshes ancestors and a later Add changes the tree's shape, so a
         * leaf set two epochs ago legitimately no longer re-derives. It
         * rejected every tree where the inviter was not the last committer —
         * in practice, every group invitation sent by anyone but the creator.
         *
         * Both sibling hashes and both resolutions exclude P's
         * `unmerged_leaves`: those are precisely the leaves added after P was
         * populated, so removing them reconstructs the tree as P's author saw
         * it.
         */
        @InternalMlsApi
        @Deprecated(
            "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
            ReplaceWith("verifyTreeParentHashesForJoin(tree, suite = MlsCipherSuite.DEFAULT)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
        )
        public fun verifyTreeParentHashesForJoin(tree: RatchetTree): String? = verifyTreeParentHashesForJoin(tree, MlsCipherSuite.DEFAULT)

        @InternalMlsApi
        public fun verifyTreeParentHashesForJoin(
            tree: RatchetTree,
            suite: MlsCipherSuite,
        ): String? {
            if (tree.leafCount == 0) return null
            for (parentIdx in tree.parentNodeIndices()) {
                val key = tree.parentEncryptionKeyOf(parentIdx) ?: continue
                val storedParentHash = tree.parentHashOf(parentIdx) ?: ByteArray(0)
                val excluded = tree.unmergedLeavesOf(parentIdx)
                val leftIdx = BinaryTree.left(parentIdx)
                val rightIdx = BinaryTree.right(parentIdx)

                fun hashWithSibling(siblingIdx: Int) =
                    suite.hash(
                        encodeParentHashInput(
                            encryptionKey = key,
                            parentHash = storedParentHash,
                            originalSiblingTreeHash = tree.originalTreeHash(siblingIdx, excluded, suite),
                        ),
                    )

                val expectedInLeft = hashWithSibling(rightIdx)
                val expectedInRight = hashWithSibling(leftIdx)

                val foundLeft =
                    tree.resolutionExcluding(leftIdx, excluded).any {
                        tree.parentHashOf(it)?.contentEquals(expectedInLeft) == true
                    }
                val foundRight =
                    tree.resolutionExcluding(rightIdx, excluded).any {
                        tree.parentHashOf(it)?.contentEquals(expectedInRight) == true
                    }

                if (foundLeft == foundRight) {
                    return "parent node $parentIdx is not parent-hash valid " +
                        "(matched left=$foundLeft right=$foundRight)"
                }
            }
            return null
        }

        @Deprecated("Binary compatibility: the overload without a ciphersuite.", level = DeprecationLevel.HIDDEN)
        public fun create(
            identity: ByteArray,
            signingKey: ByteArray? = null,
            initialExtensions: List<Extension> = emptyList(),
            leafExtensions: List<Extension> = emptyList(),
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
            capabilities: Capabilities = policy.defaultLeafCapabilities,
            requiredCapabilities: Extension? = policy.defaultRequiredCapabilities,
            groupId: ByteArray? = null,
        ): MlsGroup = create(identity, signingKey, initialExtensions, leafExtensions, policy, capabilities, requiredCapabilities, groupId, MlsCipherSuite.DEFAULT)

        /**
         * Create a new MLS group with a single member (the creator).
         */
        public fun create(
            identity: ByteArray,
            signingKey: ByteArray? = null,
            initialExtensions: List<Extension> = emptyList(),
            /**
             * LeafNode extensions for the creator's own leaf. A current-profile
             * group MUST put its `app_data_dictionary` here, carrying the
             * account identity proof — the proof is leaf-only and can never be
             * added later by a proposal.
             */
            leafExtensions: List<Extension> = emptyList(),
            /**
             * The application's rules for this group. Also supplies the
             * defaults below, so one argument selects a whole profile.
             */
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
            capabilities: Capabilities = policy.defaultLeafCapabilities,
            /**
             * The `required_capabilities` extension for epoch 0. Null means
             * the group carries none, which is the RFC 9420 default; a Marmot
             * current-profile group passes
             * `MarmotCapabilities.currentProfileRequired` (in Quartz).
             */
            requiredCapabilities: Extension? = policy.defaultRequiredCapabilities,
            /**
             * The RFC 9420 `group_id` for the new group. Null generates a
             * random 32-byte one, which is the right default: §8.1 only
             * requires it to be unique, and a random id tells a receiver
             * nothing.
             *
             * A binding may need to choose it. cordn's reference client sets
             * `group_id = utf8(gid)` so that a joiner can recover the delivery
             * id from a Welcome, which otherwise carries no way to learn it —
             * see `CordnGroupManager`. Anything a binding puts here is visible
             * to whoever handles the ciphertext, so it must carry nothing the
             * group would not publish.
             */
            groupId: ByteArray? = null,
            /**
             * The group's ciphersuite (RFC 9420 §5.1). 0x0001 unless the
             * binding picks another one the engine implements
             * ([MlsCipherSuite.SUPPORTED]); every member's leaf must list it.
             */
            cipherSuite: MlsCipherSuite = MlsCipherSuite.DEFAULT,
        ): MlsGroup {
            val suite = cipherSuite
            val sigKp = signingKey?.let { key -> suite.signatureKeyPair(key) } ?: suite.generateSignatureKeyPair()

            val encKp = suite.generateHpkeKeyPair()
            val newGroupId = groupId ?: suite.randomBytes(32)

            val leafNode =
                buildLeafNode(
                    encryptionKey = encKp.publicKey,
                    signatureKey = sigKp.publicKey,
                    identity = identity,
                    source = LeafNodeSource.KEY_PACKAGE,
                    signingKey = sigKp.privateKey,
                    capabilities = greased(policy, withSuite(capabilities, suite)),
                    leafExtensions = leafExtensions,
                    suite = suite,
                )

            val tree = RatchetTree(1)
            tree.setLeaf(0, leafNode)

            val treeHash = tree.treeHash(suite)
            // Start with required_capabilities, when the profile has any, plus
            // whatever the caller wants baked into epoch 0 — typically the
            // binding's own group-metadata extension, so a later joiner can read
            // it without first decrypting a pre-membership bootstrap commit.
            val baseExtensions = listOfNotNull(requiredCapabilities)
            GroupValidation.validateExtensions(baseExtensions + initialExtensions, GroupValidation.ExtensionContext.GROUP_CONTEXT)
            val groupContext =
                GroupContext(
                    cipherSuite = suite.id,
                    groupId = newGroupId,
                    epoch = 0,
                    treeHash = treeHash,
                    confirmedTranscriptHash = ByteArray(0),
                    extensions = baseExtensions + initialExtensions,
                )

            // RFC 9420 §11: the first epoch secret is a fresh random value.
            val seed = suite.randomBytes(suite.hashLength)
            val epochSecrets = KeySchedule(groupContext.toTlsBytes(), suite).deriveEpochSecrets(ByteArray(suite.hashLength), seed)
            seed.fill(0)

            val secretTree = secretTreeFor(policy, epochSecrets.encryptionSecret, 1, suite)

            return MlsGroup(
                groupContext = groupContext,
                tree = tree,
                myLeafIndex = 0,
                epochSecrets = epochSecrets,
                secretTree = secretTree,
                initSecret = epochSecrets.initSecret,
                signingPrivateKey = sigKp.privateKey,
                encryptionPrivateKey = encKp.privateKey,
                // RFC 9420 §11, over §8.2's interim_transcript_hash_[0] = "": the
                // interim hash follows from a confirmation tag over the empty
                // confirmed transcript, the tag the GroupInfo carries, so an
                // external joiner of epoch 0 derives the same one (as OpenMLS's
                // PublicGroup::new does). A group saved at epoch 0 by 1.3.0 or
                // older keeps its empty one until its first commit: repairing it
                // on restore would fork an observer saved alongside it, which
                // cannot redo the hash without the tag.
                interimTranscriptHash = interimTranscriptHashOf(ByteArray(0), computeConfirmationTag(epochSecrets.confirmationKey, ByteArray(0), suite), suite),
                policy = policy,
            )
        }

        /**
         * Join a group by processing a Welcome message (RFC 9420 §12.4.3.1).
         *
         * @param welcomeBytes the MLSMessage-wrapped Welcome
         * @param bundle the KeyPackageBundle that was used to create the invitation
         * @param ratchetTree the group's ratchet tree (`optional<Node> ratchet_tree<V>`),
         *   for a Welcome whose GroupInfo does not carry the `ratchet_tree`
         *   extension because the application delivers the tree out of band
         * @param psks resolves each PreSharedKeyID the Welcome names to its
         *   secret: external PSKs the application provisioned, or the resumption
         *   PSK of a predecessor group (ReInit, branch)
         */
        public fun processWelcome(
            welcomeBytes: ByteArray,
            bundle: KeyPackageBundle,
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
            ratchetTree: ByteArray? = null,
            psks: (PreSharedKeyId) -> ByteArray? = { null },
        ): MlsGroup = stageWelcome(welcomeBytes, bundle, policy, ratchetTree, psks).join()

        /**
         * Decrypt and validate a Welcome like [processWelcome], but stop short
         * of joining: the [StagedWelcome] shows the group — its members, who
         * added us, its extensions — and [StagedWelcome.join] becomes a member.
         */
        public fun stageWelcome(
            welcomeBytes: ByteArray,
            bundle: KeyPackageBundle,
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
            ratchetTree: ByteArray? = null,
            psks: (PreSharedKeyId) -> ByteArray? = { null },
        ): StagedWelcome = joinFromWelcome(welcomeBytes, bundle, policy, ratchetTree, psks, successorOf = null)

        /**
         * Join the group a ReInit or a branch of [predecessor] created
         * (RFC 9420 §11.2, §11.3), from its Welcome.
         *
         * Beyond [processWelcome]'s checks: the Welcome must name exactly one
         * resumption PSK of usage `reinit` or `branch` from [predecessor] —
         * which supplies it — and the new group must be what that usage
         * promises. A reinit group has the group_id, version, ciphersuite and
         * extensions [predecessor]'s committed ReInit asked for, and every
         * member of [predecessor]; a branch keeps the version and ciphersuite
         * and holds only members of [predecessor]. Members are compared by
         * credential.
         */
        public fun joinSuccessor(
            welcomeBytes: ByteArray,
            bundle: KeyPackageBundle,
            predecessor: MlsGroup,
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
            ratchetTree: ByteArray? = null,
        ): MlsGroup = stageSuccessorWelcome(welcomeBytes, bundle, predecessor, policy, ratchetTree).join()

        /**
         * [joinSuccessor] that stops short of joining, as [stageWelcome] does: every check has
         * passed, and the [StagedWelcome] shows the successor's members and extensions so a binding
         * can apply its own rules (who may have created it, what each leaf must prove) before
         * [StagedWelcome.join].
         */
        public fun stageSuccessorWelcome(
            welcomeBytes: ByteArray,
            bundle: KeyPackageBundle,
            predecessor: MlsGroup,
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
            ratchetTree: ByteArray? = null,
        ): StagedWelcome =
            joinFromWelcome(
                welcomeBytes,
                bundle,
                policy,
                ratchetTree,
                psks = { id -> (id as? PreSharedKeyId.Resumption)?.let { predecessor.ownResumptionPsk(it) } },
                successorOf = predecessor,
            )

        private fun joinFromWelcome(
            welcomeBytes: ByteArray,
            bundle: KeyPackageBundle,
            policy: MlsGroupPolicy,
            ratchetTree: ByteArray?,
            psks: (PreSharedKeyId) -> ByteArray?,
            successorOf: MlsGroup?,
        ): StagedWelcome {
            requireMessageSize(policy, welcomeBytes, ratchetTree)
            val mlsMsg = MlsMessage.decodeTls(TlsReader(welcomeBytes))
            require(mlsMsg.wireFormat == WireFormat.WELCOME) { "Expected Welcome message" }
            val welcomeReader = TlsReader(mlsMsg.payload)
            val welcome = Welcome.decodeTls(welcomeReader)
            welcomeReader.requireFullyConsumed("Welcome")

            require(welcome.cipherSuite == bundle.keyPackage.cipherSuite) {
                "Welcome ciphersuite ${welcome.cipherSuite} doesn't match KeyPackage ciphersuite ${bundle.keyPackage.cipherSuite}"
            }
            val suite = MlsCipherSuite.forId(welcome.cipherSuite)

            val myRef = bundle.keyPackage.reference()
            val mySecrets =
                welcome.secrets.find { it.newMember.contentEquals(myRef) }
                    ?: throw IllegalArgumentException("Welcome does not contain secrets for our KeyPackage")

            // The HPKE context is the encrypted_group_info field of the Welcome.
            val gsBytes =
                suite.decryptWithLabel(
                    bundle.initPrivateKey,
                    "Welcome",
                    welcome.encryptedGroupInfo,
                    mySecrets.encryptedGroupSecrets.kemOutput,
                    mySecrets.encryptedGroupSecrets.ciphertext,
                )
            val gsReader = TlsReader(gsBytes)
            val groupSecrets = GroupSecrets.decodeTls(gsReader)
            gsReader.requireFullyConsumed("GroupSecrets")

            // RFC 9420 §8.4: the PSKs the commit folded in, in the same order.
            val pskSecret =
                KeySchedule.pskSecret(
                    groupSecrets.psks.map { id ->
                        id to (psks(id) ?: throw IllegalStateException("PSK not available: ${id.identityKey()}"))
                    },
                    suite,
                )
            val memberSecret = suite.hkdfExtract(groupSecrets.joinerSecret, pskSecret)
            val (welcomeKey, welcomeNonce) = welcomeKeyNonce(suite.deriveSecret(memberSecret, "welcome"), suite)
            val groupInfoBytes = suite.aeadDecrypt(welcomeKey, welcomeNonce, ByteArray(0), welcome.encryptedGroupInfo)
            // Spent: the decoded GroupSecrets hold copies of what is still needed.
            gsBytes.fill(0)
            memberSecret.fill(0)
            welcomeKey.fill(0)
            val giReader = TlsReader(groupInfoBytes)
            val groupInfo = GroupInfo.decodeTls(giReader)
            giReader.requireFullyConsumed("GroupInfo")
            val groupContext = groupInfo.groupContext
            GroupValidation.validateExtensions(groupInfo.extensions, GroupValidation.ExtensionContext.GROUP_INFO)

            require(groupContext.version == bundle.keyPackage.version && groupContext.cipherSuite == bundle.keyPackage.cipherSuite) {
                "The group's version or ciphersuite doesn't match our KeyPackage"
            }

            val tree = treeFrom(groupInfo, ratchetTree)

            val signerLeaf =
                requireNotNull(tree.getLeaf(groupInfo.signer)) {
                    "Signer leaf is null at index ${groupInfo.signer} — cannot verify GroupInfo signature"
                }
            require(groupInfo.verifySignature(signerLeaf.signatureKey)) { "Invalid GroupInfo signature" }

            // RFC 9420 §12.4.3.1: the tree must hash to the signed tree_hash,
            // be parent-hash valid, and hold only valid leaves and parents.
            GroupValidation.validateTree(tree, groupContext, policy)

            // Our leaf is the one identical to our KeyPackage's.
            val myLeafIndex = (0 until tree.leafCount).firstOrNull { tree.getLeaf(it) == bundle.keyPackage.leafNode }
            requireNotNull(myLeafIndex) { "Joiner's signature key not found in ratchet tree" }

            // A component may impose per-member requirements MLS cannot carry.
            policy.validateJoin(
                GroupView(
                    extensions = groupContext.extensions,
                    leafCount = tree.leafCount,
                    myLeafIndex = myLeafIndex,
                    identityAt = { leaf -> (tree.getLeaf(leaf)?.credential as? Credential.Basic)?.identity?.let { Hex.encode(it) } },
                    capabilitiesAt = { tree.getLeaf(it)?.capabilities },
                    leafAt = { tree.getLeaf(it) },
                    cipherSuite = groupContext.cipherSuite,
                    groupId = groupContext.groupId,
                    epoch = groupContext.epoch,
                ),
                groupInfo.signer,
                groupInfo.extensions,
            )

            // RFC 9420 §12.4.3.1: a group a resumption PSK of usage reinit or
            // branch starts must be at epoch 1.
            if (groupSecrets.psks.any { it is PreSharedKeyId.Resumption && it.usage != PreSharedKeyId.USAGE_APPLICATION }) {
                require(groupContext.epoch == 1L) { "A ReInit/branch Welcome must start the group at epoch 1" }
            }
            successorOf?.verifySuccessor(groupContext, tree, groupSecrets.psks)

            val epochSecrets = KeySchedule(groupContext.toTlsBytes(), suite).fromJoinerSecret(groupSecrets.joinerSecret, pskSecret)

            // The confirmation tag binds the epoch secrets we derived to the
            // signed transcript.
            val confirmationTag = computeConfirmationTag(epochSecrets.confirmationKey, groupContext.confirmedTranscriptHash, suite)
            require(constantTimeEquals(groupInfo.confirmationTag, confirmationTag)) {
                "GroupInfo confirmation_tag does not match joiner-derived confirmation_key"
            }

            val joined =
                MlsGroup(
                    groupContext = groupContext,
                    tree = tree,
                    myLeafIndex = myLeafIndex,
                    epochSecrets = epochSecrets,
                    secretTree = secretTreeFor(policy, epochSecrets.encryptionSecret, tree.leafCount, suite),
                    initSecret = epochSecrets.initSecret,
                    signingPrivateKey = bundle.signaturePrivateKey,
                    encryptionPrivateKey = bundle.encryptionPrivateKey,
                    interimTranscriptHash = interimTranscriptHashOf(groupContext.confirmedTranscriptHash, confirmationTag, suite),
                    policy = policy,
                )
            // When the commit that added us carried an UpdatePath, its path
            // secret at our common ancestor with the committer gives us the
            // private keys above that ancestor — our subtree is already merged,
            // so the next commit addresses us there.
            groupSecrets.pathSecret?.let { pathSecret ->
                val keys = TreeKem.keysFromWelcomePathSecret(tree, groupInfo.signer, myLeafIndex, pathSecret, suite)
                joined.pathPrivateKeys.putAll(keys)
                joined.rememberPathPublicKeysFromTree(keys)
            }
            return StagedWelcome(joined, groupInfo.signer, groupSecrets.psks)
        }

        /** The ratchet tree from a GroupInfo's `ratchet_tree` extension, or the one delivered out of band. */
        private fun treeFrom(
            groupInfo: GroupInfo,
            ratchetTree: ByteArray?,
        ): RatchetTree {
            val bytes =
                groupInfo.extensions.find { it.extensionType == RATCHET_TREE_EXTENSION_TYPE }?.extensionData
                    ?: ratchetTree
                    ?: throw IllegalArgumentException("GroupInfo has no ratchet_tree extension and no tree was supplied")
            val reader = TlsReader(bytes)
            return RatchetTree.decodeTls(reader).also { reader.requireFullyConsumed("ratchet_tree") }
        }

        /**
         * Create a `0x0001` KeyPackage (RFC 9420 §10) with a fresh leaf
         * signature key: the signed, single-use invitation others add us to a
         * group with. Publish [KeyPackageBundle.keyPackage] (`toTlsBytes()`),
         * keep the bundle — its private keys open the Welcome — and use each
         * one once. The overload taking an [MlsCipherSuite] makes one for any
         * suite, and takes a leaf key the caller generated (to sign something
         * over it first).
         *
         * @param identity the BasicCredential identity of the new leaf
         * @param policy the profile the leaf is built for: its default
         *   capabilities, and whether to add GREASE values
         * @param lifetime the leaf's lifetime; null uses 84 days, backdated an
         *   hour for clock skew
         */
        public fun createKeyPackage(
            identity: ByteArray,
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
            leafExtensions: List<Extension> = emptyList(),
            capabilities: Capabilities = policy.defaultLeafCapabilities,
            keyPackageExtensions: List<Extension> = emptyList(),
            lifetime: Lifetime? = null,
        ): KeyPackageBundle = createKeyPackage(identity, MlsCipherSuite.DEFAULT, policy, null, leafExtensions, capabilities, keyPackageExtensions, lifetime)

        /** [createKeyPackage] for `0x0001` with an Ed25519 leaf key. */
        @Deprecated(
            "Pass the suite and a SignatureKeyPair, which every suite has.",
            ReplaceWith(
                "createKeyPackage(identity, MlsCipherSuite.DEFAULT, policy, SignatureKeyPair(leafSignatureKeyPair.privateKey, leafSignatureKeyPair.publicKey), leafExtensions, capabilities, keyPackageExtensions, lifetime)",
                "com.vitorpamplona.mls.crypto.MlsCipherSuite",
                "com.vitorpamplona.mls.crypto.SignatureKeyPair",
            ),
        )
        public fun createKeyPackage(
            identity: ByteArray,
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
            leafSignatureKeyPair: Ed25519KeyPair? = null,
            leafExtensions: List<Extension> = emptyList(),
            capabilities: Capabilities = policy.defaultLeafCapabilities,
            keyPackageExtensions: List<Extension> = emptyList(),
            lifetime: Lifetime? = null,
        ): KeyPackageBundle = createKeyPackage(identity, MlsCipherSuite.DEFAULT, policy, leafSignatureKeyPair?.let { SignatureKeyPair(it.privateKey, it.publicKey) }, leafExtensions, capabilities, keyPackageExtensions, lifetime)

        /**
         * Create a KeyPackage for [cipherSuite] (RFC 9420 §10), as the
         * overload above does for 0x0001. The leaf lists [cipherSuite] in its
         * capabilities, added in front when [capabilities] lacks it; a
         * [leafSignatureKeyPair] must be one of the suite's signature scheme.
         */
        public fun createKeyPackage(
            identity: ByteArray,
            cipherSuite: MlsCipherSuite,
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
            leafSignatureKeyPair: SignatureKeyPair? = null,
            leafExtensions: List<Extension> = emptyList(),
            capabilities: Capabilities = policy.defaultLeafCapabilities,
            keyPackageExtensions: List<Extension> = emptyList(),
            lifetime: Lifetime? = null,
        ): KeyPackageBundle {
            val suite = cipherSuite
            if (leafSignatureKeyPair != null) {
                require(leafSignatureKeyPair.publicKey.size == suite.signaturePublicKeyLength && leafSignatureKeyPair.privateKey.size == suite.signaturePrivateKeyLength) {
                    "Leaf signature key pair of ${leafSignatureKeyPair.publicKey.size}/${leafSignatureKeyPair.privateKey.size} bytes does not match ciphersuite ${suite.name}"
                }
                // A private key that is not the public key's half would sign a leaf no one can verify.
                require(suite.signaturePublicKey(leafSignatureKeyPair.privateKey).contentEquals(leafSignatureKeyPair.publicKey)) {
                    "Leaf signature private key does not match its public key"
                }
            }
            val initKp = suite.generateHpkeKeyPair()
            val encKp = suite.generateHpkeKeyPair()
            val sigKp = leafSignatureKeyPair ?: suite.generateSignatureKeyPair()

            val leafNode =
                buildLeafNode(
                    encryptionKey = encKp.publicKey,
                    signatureKey = sigKp.publicKey,
                    identity = identity,
                    source = LeafNodeSource.KEY_PACKAGE,
                    signingKey = sigKp.privateKey,
                    capabilities = greased(policy, withSuite(capabilities, suite)),
                    leafExtensions = leafExtensions,
                    lifetime = lifetime,
                    suite = suite,
                )

            val unsigned =
                MlsKeyPackage(
                    cipherSuite = suite.id,
                    initKey = initKp.publicKey,
                    leafNode = leafNode,
                    extensions = keyPackageExtensions,
                    signature = ByteArray(0),
                )
            val kp =
                unsigned.copy(
                    signature = suite.signWithLabel(sigKp.privateKey, "KeyPackageTBS", unsigned.encodeTbs()),
                )

            return KeyPackageBundle(kp, initKp.privateKey, encKp.privateKey, sigKp.privateKey)
        }

        /** Refuses, before decoding anything, input larger than [MlsGroupPolicy.maxMessageSize]. */
        private fun requireMessageSize(
            policy: MlsGroupPolicy,
            vararg inputs: ByteArray?,
        ) {
            for (input in inputs) {
                if (input != null) require(input.size <= policy.maxMessageSize) { "Message of ${input.size} bytes exceeds the policy's maxMessageSize of ${policy.maxMessageSize}" }
            }
        }

        /**
         * The engine behind [PublicGroup.fromGroupInfo]: the group a signed,
         * valid GroupInfo describes, seen from outside.
         */
        internal fun observe(
            groupInfoBytes: ByteArray,
            policy: MlsGroupPolicy,
            ratchetTree: ByteArray?,
        ): MlsGroup {
            requireMessageSize(policy, groupInfoBytes, ratchetTree)
            val groupInfo = decodeGroupInfo(groupInfoBytes)
            val groupContext = groupInfo.groupContext
            GroupValidation.validateExtensions(groupInfo.extensions, GroupValidation.ExtensionContext.GROUP_INFO)
            require(groupContext.version == GroupValidation.MLS_VERSION && MlsCipherSuite.forIdOrNull(groupContext.cipherSuite) != null) {
                "Unsupported group version ${groupContext.version} / ciphersuite ${groupContext.cipherSuite}"
            }
            val suite = MlsCipherSuite.forId(groupContext.cipherSuite)
            val tree = treeFrom(groupInfo, ratchetTree)
            val signerLeaf = requireNotNull(tree.getLeaf(groupInfo.signer)) { "GroupInfo signer leaf ${groupInfo.signer} is blank" }
            require(groupInfo.verifySignature(signerLeaf.signatureKey)) { "Invalid GroupInfo signature" }
            GroupValidation.validateTree(tree, groupContext, policy)

            // No secrets: the engine never derives a key from these.
            val none = ByteArray(suite.hashLength)
            val epochSecrets = KeySchedule(groupContext.toTlsBytes(), suite).deriveEpochSecrets(none, none, none)
            return MlsGroup(
                groupContext = groupContext,
                tree = tree,
                myLeafIndex = -1,
                epochSecrets = epochSecrets,
                secretTree = secretTreeFor(policy, epochSecrets.encryptionSecret, tree.leafCount, suite),
                initSecret = none,
                signingPrivateKey = ByteArray(0),
                encryptionPrivateKey = ByteArray(0),
                interimTranscriptHash = interimTranscriptHashOf(groupContext.confirmedTranscriptHash, groupInfo.confirmationTag, suite),
                policy = policy,
                observer = true,
            )
        }

        /** A GroupInfo given bare or wrapped in an MLSMessage (`mls_group_info`). */
        private fun decodeGroupInfo(bytes: ByteArray): GroupInfo {
            val probe = TlsReader(bytes)
            // GroupInfo opens with GroupContext.version and cipher_suite; an
            // MLSMessage with version and wire_format 4. We implement suite 1 only.
            val payload =
                if (bytes.size >= 4 && probe.readUint16() == MlsMessage.MLS_VERSION_10 && probe.readUint16() == WireFormat.GROUP_INFO.value) {
                    MlsMessage.decodeTls(TlsReader(bytes)).payload
                } else {
                    bytes
                }
            val reader = TlsReader(payload)
            return GroupInfo.decodeTls(reader).also { reader.requireFullyConsumed("GroupInfo") }
        }

        /**
         * Join a group via external commit (RFC 9420 §12.4.3.2).
         *
         * The joiner obtains the GroupInfo (with external_pub), creates an
         * ExternalInit proposal with HPKE encapsulation, and produces a signed
         * Commit — sender `new_member_commit` — that existing members process
         * to add the joiner.
         *
         * @param groupInfoBytes the GroupInfo, bare or as an MLSMessage
         * @param identity the joiner's BasicCredential identity
         * @param signingKey the joiner's signature private key in the group's
         *   suite's form ([MlsCipherSuite.signatureKeyPair]); generated if null
         * @param capabilities the joiner leaf's capabilities. A current-profile
         *   join MUST pass [currentProfileLeafCapabilities]; the default only
         *   satisfies a legacy group's `required_capabilities`.
         * @param leafExtensions the joiner leaf's extensions. A current-profile
         *   join MUST pass the `app_data_dictionary` carrying its account
         *   identity proof — leaf extensions cannot be added after the fact.
         * @param ratchetTree the tree, when the GroupInfo does not carry it
         * @param resyncLeafIndex our own earlier leaf to replace (a "resync"
         *   commit); its credential must equal the new one
         * @param psks external or resumption PSKs to fold into the new epoch
         * @param authenticatedData the commit's `authenticated_data`
         * @param selfRemoveProposals the group's pending SelfRemove proposals,
         *   each the PublicMessage it was sent in, for the commit to carry by
         *   reference. draft-ietf-mls-extensions §6.3.1 has a joiner fetch them
         *   along with the GroupInfo and include them all. Each must be a
         *   SelfRemove of this epoch signed by a member of the GroupInfo's tree;
         *   its membership tag needs the epoch's secrets and is left to the
         *   members.
         * @return the new MlsGroup along with the raw inner commit bytes and a
         *   wire-ready PublicMessage envelope. Existing group members consume
         *   the framed bytes via [MlsGroup.processFramedCommit].
         */
        public fun externalJoin(
            groupInfoBytes: ByteArray,
            identity: ByteArray,
            signingKey: ByteArray? = null,
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
            capabilities: Capabilities = policy.defaultLeafCapabilities,
            leafExtensions: List<Extension> = emptyList(),
            ratchetTree: ByteArray? = null,
            resyncLeafIndex: Int? = null,
            psks: List<Pair<PreSharedKeyId, ByteArray>> = emptyList(),
            authenticatedData: ByteArray = ByteArray(0),
            selfRemoveProposals: List<ByteArray> = emptyList(),
        ): ExternalJoinResult {
            requireMessageSize(policy, groupInfoBytes, ratchetTree)
            for (message in selfRemoveProposals) requireMessageSize(policy, message)
            val groupInfo = decodeGroupInfo(groupInfoBytes)
            val groupContext = groupInfo.groupContext
            GroupValidation.validateExtensions(groupInfo.extensions, GroupValidation.ExtensionContext.GROUP_INFO)
            require(groupContext.version == GroupValidation.MLS_VERSION && MlsCipherSuite.forIdOrNull(groupContext.cipherSuite) != null) {
                "Unsupported group version ${groupContext.version} / ciphersuite ${groupContext.cipherSuite}"
            }
            val suite = MlsCipherSuite.forId(groupContext.cipherSuite)
            val tree = treeFrom(groupInfo, ratchetTree)

            val signerLeaf =
                requireNotNull(tree.getLeaf(groupInfo.signer)) {
                    "Signer leaf is null at index ${groupInfo.signer} — cannot verify GroupInfo signature"
                }
            require(groupInfo.verifySignature(signerLeaf.signatureKey)) { "Invalid GroupInfo signature in externalJoin" }
            GroupValidation.validateTree(tree, groupContext, policy)

            val externalPubData =
                groupInfo.extensions.find { it.extensionType == EXTERNAL_PUB_EXTENSION_TYPE }?.extensionData
                    ?: throw IllegalArgumentException("GroupInfo missing external_pub extension")
            val externalPub = GroupValidation.externalPubKey(externalPubData, suite)

            val sigKp = signingKey?.let { key -> suite.signatureKeyPair(key) } ?: suite.generateSignatureKeyPair()

            // RFC 9420 §8.3: the joiner's init_secret comes from an HPKE export
            // to the group's external public key.
            val (kemOutput, externalInitSecret) = suite.hpkeExportSender(externalPub, ByteArray(0), "MLS 1.0 external init secret".encodeToByteArray(), suite.hashLength)

            // The joiner runs the same proposal pipeline as every member, on a
            // group object that holds only what the GroupInfo says — so the
            // rules it applies are the ones the members will apply.
            val unusedSecrets = KeySchedule(groupContext.toTlsBytes(), suite).fromJoinerSecret(ByteArray(suite.hashLength))
            val joiner =
                MlsGroup(
                    groupContext = groupContext,
                    tree = tree,
                    myLeafIndex = -1,
                    epochSecrets = unusedSecrets,
                    secretTree = SecretTree(ByteArray(0), tree.leafCount, suite = suite),
                    initSecret = externalInitSecret,
                    signingPrivateKey = sigKp.privateKey,
                    encryptionPrivateKey = ByteArray(0),
                    // Epoch 0 included: a new group's interim hash follows from its tag too (see create).
                    interimTranscriptHash = interimTranscriptHashOf(groupContext.confirmedTranscriptHash, groupInfo.confirmationTag, suite),
                    policy = policy,
                )
            for ((id, value) in psks) joiner.pskStore[id.identityKey()] = value
            val selfRemoves = selfRemoveProposals.map { joiner.pendingSelfRemove(it) }
            val commitBytes =
                joiner.buildExternalCommit(
                    kemOutput = kemOutput,
                    signingKeyPair = sigKp,
                    credential = Credential.Basic(identity),
                    capabilities = greased(policy, withSuite(capabilities, suite)),
                    leafExtensions = leafExtensions,
                    resyncLeafIndex = resyncLeafIndex,
                    psks = psks.map { it.first },
                    authenticatedData = authenticatedData,
                    selfRemoves = selfRemoves,
                )
            return ExternalJoinResult(group = joiner, commitBytes = commitBytes.first, framedCommitBytes = commitBytes.second)
        }

        /** [externalJoin] as it was before `selfRemoveProposals`, kept so code compiled against it still links. */
        @Deprecated("Kept for binary compatibility", level = DeprecationLevel.HIDDEN)
        public fun externalJoin(
            groupInfoBytes: ByteArray,
            identity: ByteArray,
            signingKey: ByteArray? = null,
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
            capabilities: Capabilities = policy.defaultLeafCapabilities,
            leafExtensions: List<Extension> = emptyList(),
            ratchetTree: ByteArray? = null,
            resyncLeafIndex: Int? = null,
            psks: List<Pair<PreSharedKeyId, ByteArray>> = emptyList(),
            authenticatedData: ByteArray = ByteArray(0),
        ): ExternalJoinResult = externalJoin(groupInfoBytes, identity, signingKey, policy, capabilities, leafExtensions, ratchetTree, resyncLeafIndex, psks, authenticatedData, selfRemoveProposals = emptyList())

        /**
         * Restore a group from a previously saved [MlsGroupState].
         *
         * The SecretTree is reconstructed from the stored encryption_secret,
         * then seeded with the persisted per-sender ratchet positions
         * ([MlsGroupState.senderRatchetStates]). Seeding is what keeps the
         * local member's generation counter monotonic across a restart — a
         * fresh SecretTree would restart every sender at generation 0, so our
         * next send would reuse generation 0's AEAD key+nonce within the same
         * epoch and be rejected by strict receivers (openmls / MDK /
         * Whitenoise) that forbid generation reuse.
         *
         * Receive-only ratchets that weren't persisted (STATE_VERSION 1 blobs,
         * or senders we never decrypted) simply re-derive from generation 0 on
         * first use — safe, because those messages were already processed.
         */
        public fun restore(
            state: MlsGroupState,
            policy: MlsGroupPolicy = MlsGroupPolicy.Permissive,
        ): MlsGroup = restore(state, policy, observer = false)

        internal fun restore(
            state: MlsGroupState,
            policy: MlsGroupPolicy,
            observer: Boolean,
        ): MlsGroup {
            val suite = MlsCipherSuite.forId(state.groupContext.cipherSuite)
            val tree = RatchetTree.decodeTls(TlsReader(state.treeBytes))
            val secretTree = secretTreeFor(policy, state.encryptionSecret, tree.leafCount, suite)
            secretTree.importSenderStates(state.senderRatchetStates)
            secretTree.importSkippedSecrets(state.skippedApplicationSecrets, state.skippedHandshakeSecrets)
            if (state.nodeSecrets.isNotEmpty()) secretTree.importNodeSecrets(state.nodeSecrets)

            return MlsGroup(
                groupContext = state.groupContext,
                tree = tree,
                myLeafIndex = state.myLeafIndex,
                epochSecrets = state.epochSecrets,
                secretTree = secretTree,
                initSecret = state.initSecret,
                signingPrivateKey = state.signingPrivateKey,
                encryptionPrivateKey = state.encryptionPrivateKey,
                interimTranscriptHash = state.interimTranscriptHash,
                pathPrivateKeys = state.pathPrivateKeys.toMutableMap(),
                pendingProposals = state.pendingProposals.toMutableList(),
                retainedEpochs = ArrayDeque(state.retainedEpochs),
                policy = policy,
                resumptionPsks = state.resumptionPsks.toMutableMap(),
                pendingUpdateKeys = state.pendingUpdateKeys.associateByTo(mutableMapOf()) { Hex.encode(it.encryptionKey) },
                pendingSigningKey = state.pendingSigningKey,
                pendingEncryptionKey = state.pendingEncryptionKey,
                observer = observer,
            ).also { group ->
                group.pendingLeafAdvertisement = state.pendingLeafAdvertisement
                group.reInitPending = state.reInitPending
                group.removedFromGroup = state.removedFromGroup
                state.pendingCommit?.let { staged ->
                    group.pendingCommit = StagedCommit(staged.fromEpoch, staged.result, restore(staged.after, policy).captureState())
                }
            }
        }

        /**
         * Build a LeafNode with signature.
         */
        private fun buildLeafNode(
            encryptionKey: ByteArray,
            signatureKey: ByteArray,
            identity: ByteArray,
            source: LeafNodeSource,
            signingKey: ByteArray,
            groupId: ByteArray? = null,
            leafIndex: Int? = null,
            parentHash: ByteArray? = null,
            capabilities: Capabilities,
            leafExtensions: List<Extension> = emptyList(),
            lifetime: Lifetime? = null,
            /** The leaf's credential; a BasicCredential of [identity] when null. */
            credential: Credential? = null,
            suite: MlsCipherSuite,
            /** [signingKey] prepared, when the group holds it so. */
            signer: PreparedSigningKey? = null,
        ): LeafNode {
            val unsigned =
                LeafNode(
                    encryptionKey = encryptionKey,
                    signatureKey = signatureKey,
                    credential = credential ?: Credential.Basic(identity),
                    // Advertise the profile's required capabilities so we can be
                    // added to compliant groups that mark them as required.
                    capabilities = capabilities,
                    leafNodeSource = source,
                    lifetime =
                        if (source == LeafNodeSource.KEY_PACKAGE && lifetime != null) {
                            lifetime
                        } else if (source == LeafNodeSource.KEY_PACKAGE) {
                            // A real, bounded window. `Lifetime(0, Long.MAX_VALUE)`
                            // used to go here, which any receiver enforcing
                            // `foundation/key-packages.md` rejects outright: the
                            // extension must be current AND span at most
                            // 7,261,200s (84 days + an hour of clock skew).
                            // The one-hour backdate gives a peer with a slow
                            // clock a window in which the package is already
                            // valid.
                            val notBefore = TimeUtils.now() - LIFETIME_SKEW_SECONDS
                            Lifetime(notBefore, notBefore + LIFETIME_SPAN_SECONDS)
                        } else {
                            null
                        },
                    parentHash = parentHash,
                    extensions = leafExtensions,
                    signature = ByteArray(0), // Placeholder
                )

            val tbs = unsigned.encodeTbs(groupId, leafIndex)
            val signature = signer?.signWithLabel("LeafNodeTBS", tbs) ?: suite.signWithLabel(signingKey, "LeafNodeTBS", tbs)

            return unsigned.copy(signature = signature)
        }
    }

    /**
     * The external joiner's half of [externalJoin]: on a group object holding
     * only the GroupInfo's state, apply the external commit's proposals, take
     * the leftmost free leaf, build and encrypt the UpdatePath, sign the commit
     * as `new_member_commit`, and move into the new epoch exactly as the
     * members will.
     *
     * @return the Commit bytes and the framed PublicMessage.
     */
    private fun buildExternalCommit(
        kemOutput: ByteArray,
        signingKeyPair: SignatureKeyPair,
        credential: Credential,
        capabilities: Capabilities,
        leafExtensions: List<Extension>,
        resyncLeafIndex: Int?,
        psks: List<PreSharedKeyId>,
        authenticatedData: ByteArray,
        selfRemoves: List<PendingProposal>,
    ): Pair<ByteArray, ByteArray> {
        val preContext = groupContext
        val preContextBytes = preContext.toTlsBytes()

        val inline = mutableListOf<Proposal>(Proposal.ExternalInit(kemOutput))
        resyncLeafIndex?.let { inline.add(Proposal.Remove(it)) }
        psks.forEach { inline.add(Proposal.Psk(it)) }
        val proposals = inline.map { PendingProposal(it, 0, senderType = SenderType.NEW_MEMBER_COMMIT) } + selfRemoves

        val applied = applyProposalList(proposals, committer = null)
        val pskSecret = KeySchedule.pskSecret(applied.psks.map { it to requirePsk(it) }, suite)

        val encKp = suite.generateHpkeKeyPair()
        val leafIndex = (0 until tree.leafCount).firstOrNull { tree.getLeaf(it) == null } ?: tree.leafCount
        val placeholder =
            buildLeafNode(
                encryptionKey = encKp.publicKey,
                signatureKey = signingKeyPair.publicKey,
                identity = ByteArray(0),
                credential = credential,
                source = LeafNodeSource.COMMIT,
                signingKey = signingKeyPair.privateKey,
                groupId = groupId,
                leafIndex = leafIndex,
                capabilities = capabilities,
                leafExtensions = leafExtensions,
                suite = suite,
            )
        check(tree.addLeaf(placeholder) == leafIndex)
        myLeafIndex = leafIndex

        val generated = TreeKem.generate(tree, leafIndex, suite = suite)
        val leafParentHash = TreeKem.mergePathKeys(tree, leafIndex, generated.nodeKeys.map { it.second }, suite)
        val leaf =
            buildLeafNode(
                encryptionKey = encKp.publicKey,
                signatureKey = signingKeyPair.publicKey,
                identity = ByteArray(0),
                credential = credential,
                source = LeafNodeSource.COMMIT,
                signingKey = signingKeyPair.privateKey,
                groupId = groupId,
                leafIndex = leafIndex,
                parentHash = leafParentHash,
                capabilities = capabilities,
                leafExtensions = leafExtensions,
                suite = suite,
            )
        tree.setLeaf(leafIndex, leaf)
        GroupValidation.validateLeafNode(leaf, LeafNodeSource.COMMIT, groupId, leafIndex, tree, leafIndex, groupContext.extensions, policy, now = null, suite = suite)
        applied.resyncedLeaf?.let { old -> policy.validateCredentialSuccession(old.credential, credential) }
        enforceRequiredAppComponents(requiredAppComponents(), emptySet(), mapOf(leafIndex to null))
        policy.validateResultingState(preContext.extensions, proposals, leafIndex, view())
        encryptionPrivateKey = encKp.privateKey
        pathPrivateKeys.putAll(generated.privateKeysByNode())
        generated.filteredPath.forEachIndexed { i, node -> rememberPathPublicKey(node, generated.nodeKeys[i].first, generated.nodeKeys[i].second) }

        val newTreeHash = tree.treeHash(suite)
        val provisional = groupContext.copy(epoch = preContext.epoch + 1, treeHash = newTreeHash).toTlsBytes()
        val nodes = TreeKem.encryptPathSecrets(tree, leafIndex, generated, emptySet(), provisional, suite)
        val proposalsOrRefs = inline.map { ProposalOrRef.Inline(it) } + selfRemoves.map { ProposalOrRef.Reference(checkNotNull(it.proposalRef(suite))) }
        val commitBytes = Commit(proposalsOrRefs, UpdatePath(leaf, nodes)).toTlsBytes()

        // RFC 9420 §12.4.3.2: signed by the new member, sender new_member_commit,
        // over the GroupContext of the epoch it joins from.
        val content =
            FramedContent(
                groupId = preContext.groupId,
                epoch = preContext.epoch,
                sender = Sender(SenderType.NEW_MEMBER_COMMIT),
                authenticatedData = authenticatedData,
                contentType = ContentType.COMMIT,
                body = commitBytes,
            )
        val signature = Framing.sign(signingKeyPair.privateKey, WireFormat.PUBLIC_MESSAGE, content, preContextBytes, suite)
        val confirmedTranscriptHash =
            suite.hash(interimTranscriptHash + Framing.confirmedTranscriptHashInput(WireFormat.PUBLIC_MESSAGE, content, signature))

        groupContext =
            groupContext.copy(
                epoch = preContext.epoch + 1,
                treeHash = newTreeHash,
                confirmedTranscriptHash = confirmedTranscriptHash,
            )
        // initSecret was seeded with the external init secret (RFC 9420 §8.3).
        epochSecrets = KeySchedule(groupContext.toTlsBytes(), suite).deriveEpochSecrets(generated.commitSecret, initSecret, pskSecret)
        initSecret = epochSecrets.initSecret
        secretTree = secretTreeFor(policy, epochSecrets.encryptionSecret, tree.leafCount, suite)
        val confirmationTag = computeConfirmationTag(epochSecrets.confirmationKey, confirmedTranscriptHash, suite)
        interimTranscriptHash = interimTranscriptHashOf(confirmedTranscriptHash, confirmationTag, suite)

        val framed = MlsMessage.fromPublicMessage(Framing.publicMessage(content, signature, confirmationTag, membershipTag = null)).toTlsBytes()
        return commitBytes to framed
    }

    /**
     * A pending SelfRemove an external joiner was handed with the GroupInfo
     * (draft-ietf-mls-extensions §6.3.1), checked as far as a non-member can:
     * a PublicMessage SelfRemove of this group and epoch, signed by the member
     * at its sender leaf. Its membership tag needs the epoch's secrets, which
     * only the members hold, and they check it.
     */
    private fun pendingSelfRemove(messageBytes: ByteArray): PendingProposal {
        val mlsMsg = MlsMessage.decodeTls(TlsReader(messageBytes))
        require(mlsMsg.wireFormat == WireFormat.PUBLIC_MESSAGE) { SELF_REMOVE_WIRE_FORMAT }
        val pubMsg = decodePublicMessage(mlsMsg)
        require(pubMsg.contentType == ContentType.PROPOSAL) { "Expected a SelfRemove proposal, got ${pubMsg.contentType}" }
        require(pubMsg.groupId.contentEquals(groupId)) { "SelfRemove group ID doesn't match the GroupInfo's" }
        require(pubMsg.epoch == epoch) { "SelfRemove epoch ${pubMsg.epoch} doesn't match the GroupInfo's epoch $epoch" }
        require(pubMsg.sender.senderType == SenderType.MEMBER) { "A SelfRemove comes from a member" }
        val content = pubMsg.framedContent()
        require(content.proposal() is Proposal.SelfRemove) { "An external commit takes only SelfRemove proposals by reference" }
        val leafIndex = pubMsg.sender.leafIndex
        val leaf = requireNotNull(tree.getLeaf(leafIndex)) { "SelfRemove from a non-member leaf $leafIndex" }
        require(Framing.verify(leaf.signatureKey, WireFormat.PUBLIC_MESSAGE, content, groupContext.toTlsBytes(), pubMsg.signature, suite)) {
            "Invalid FramedContentTBS signature on SelfRemove from leaf $leafIndex"
        }
        return PendingProposal(Proposal.SelfRemove(), leafIndex, Framing.authenticatedContent(WireFormat.PUBLIC_MESSAGE, content, pubMsg.signature))
    }

    /**
     * Add a member to the group by their KeyPackage.
     * Creates and applies a Commit with an Add proposal. The resulting
     * [CommitResult.preCommitExporterSecret] is the key the outer kind:445
     * MUST be encrypted with (RFC 9420 §12.4 + MDK parity).
     */
    public fun addMember(keyPackageBytes: ByteArray): CommitResult = addMembers(listOf(keyPackageBytes))

    /**
     * Add several members in ONE commit.
     *
     * Not a convenience wrapper over [addMember] — a commit per Add costs an
     * epoch and a publish round trip each, and every existing member processes
     * each one. The Welcome already carries a separate `EncryptedGroupSecrets`
     * per added member, keyed by KeyPackage reference (RFC 9420 §12.4.3.1), so
     * one commit serves all of them and each joiner finds its own secrets.
     *
     * The reference implementation adds every invitee named at group creation
     * this way, which is why a group it creates with two invitees sits at epoch
     * 1 while ours used to reach epoch 2.
     */
    public fun addMembers(keyPackagesBytes: List<ByteArray>): CommitResult {
        require(keyPackagesBytes.isNotEmpty()) { "addMembers needs at least one KeyPackage" }
        return proposeAndCommit { keyPackagesBytes.forEach { proposeAdd(it) } }
    }

    /**
     * Remove a member from the group.
     * Creates and applies a Commit with a Remove proposal. See [addMember]
     * for the pre-commit exporter key contract on the returned [CommitResult].
     */
    public fun removeMember(targetLeafIndex: Int): CommitResult = proposeAndCommit { proposeRemove(targetLeafIndex) }

    /**
     * Queue what [propose] queues and commit the pool. A refused commit leaves
     * the group as it was, pool included: the proposals queued here are taken
     * back out rather than swept into every later commit, which the policy
     * would keep refusing.
     */
    private inline fun proposeAndCommit(propose: () -> Unit): CommitResult {
        // commit() already restores everything else when it refuses; only the
        // pool holds what propose() added.
        val pool = pendingProposals.toList()
        try {
            propose()
            return commit()
        } catch (t: Throwable) {
            pendingProposals.clear()
            pendingProposals.addAll(pool)
            throw t
        }
    }

    /**
     * Build a standalone SelfRemove proposal (draft-ietf-mls-extensions) as a
     * PublicMessage, whatever the policy's [WireFormatPolicy.outgoing] format
     * (§6.3.1: "these proposals MUST be sent in an MLS PublicMessage"),
     * staged in our own pool too.
     *
     * A member leaves by asking: it cannot commit its own removal, so another
     * member commits the proposal by reference. The second return value is
     * the epoch's [MlsGroupPolicy.commitExporter] secret, the key a binding
     * outer-encrypts this message under.
     */
    public fun buildSelfRemoveProposalMessage(): Pair<ByteArray, ByteArray> {
        policy.authorizeSelfRemove(view())
        val preCommitExporterSecret =
            policy.commitExporter?.let { exporterSecret(it.label, it.context, it.length) } ?: ByteArray(0)
        return proposalMessage(Proposal.SelfRemove(), WireFormat.PUBLIC_MESSAGE) to preCommitExporterSecret
    }
}

/**
 * A proposal waiting in the pending pool for a commit.
 *
 * [senderLeafIndex] is a leaf index for a member sender and an index into
 * the `external_senders` extension for an external one.
 */
public data class PendingProposal(
    val proposal: Proposal,
    val senderLeafIndex: Int,
    /**
     * Encoded `AuthenticatedContent` bytes for the message that delivered
     * this proposal — the input to `MakeProposalRef` per RFC 9420 §5.2.
     * Null when the proposal was created locally and never sent: then it has
     * no reference, and only our own commit can carry it, inline.
     */
    val authenticatedContentBytes: ByteArray? = null,
    /** Who sent it: a member, an external sender, or a new member proposing its own Add. */
    val senderType: SenderType = SenderType.MEMBER,
) {
    /** Whether the member at [leafIndex] sent this proposal. */
    public fun isFrom(leafIndex: Int): Boolean = senderType == SenderType.MEMBER && senderLeafIndex == leafIndex

    /** Its RFC 9420 §5.2 ProposalRef under ciphersuite `0x0001`, hashed once; null for one never sent. */
    @Deprecated("The 0x0001 reference, whatever the group's suite.", ReplaceWith("proposalRef(suite)"))
    val proposalRef: ByteArray? by lazy { authenticatedContentBytes?.let { Framing.proposalRef(it, MlsCipherSuite.DEFAULT) } }

    /** Its RFC 9420 §5.2 ProposalRef under [suite]'s hash; null for one never sent. */
    public fun proposalRef(suite: MlsCipherSuite): ByteArray? = refUnder(suite)?.copyOf()

    /**
     * [proposalRef] without the copy: hashed once per suite and kept, because the engine looks a
     * pending proposal up by reference for every proposal a commit names. Callers must not
     * change the array.
     */
    internal fun refUnder(suite: MlsCipherSuite): ByteArray? {
        val bytes = authenticatedContentBytes ?: return null
        cachedRef?.let { if (it.suite === suite) return it.ref }
        return Framing.proposalRef(bytes, suite).also { cachedRef = CachedRef(suite, it) }
    }

    /** The last suite's reference; not part of the data class's equality or copies. */
    @Volatile
    private var cachedRef: CachedRef? = null

    private class CachedRef(
        val suite: MlsCipherSuite,
        val ref: ByteArray,
    )
}

public data class DecryptedMessage(
    val senderLeafIndex: Int,
    val contentType: ContentType,
    val content: ByteArray,
    val epoch: Long,
    /**
     * MLS `authenticated_data` as the sender wrote it — authenticated by the
     * AEAD, but readable by anyone who carried the message.
     *
     * Empty when the sender set none. A binding that puts meaning here (cordn
     * binds the sender's account pubkey) must treat empty as a rejection rather
     * than a default, or an attacker simply omits the field.
     */
    val authenticatedData: ByteArray = ByteArray(0),
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DecryptedMessage) return false
        return senderLeafIndex == other.senderLeafIndex &&
            content.contentEquals(other.content) &&
            epoch == other.epoch &&
            authenticatedData.contentEquals(other.authenticatedData)
    }

    override fun hashCode(): Int {
        var result = senderLeafIndex
        result = 31 * result + content.contentHashCode()
        result = 31 * result + epoch.hashCode()
        result = 31 * result + authenticatedData.contentHashCode()
        return result
    }
}

/** What [MlsGroup.processMessage] did with a message. */
public sealed class ProcessedMessage {
    /** An application message, decrypted and authenticated. */
    public class Application(
        public val message: DecryptedMessage,
    ) : ProcessedMessage()

    /** A standalone proposal, now waiting in the pending pool under [proposalRef]. */
    public class StagedProposal(
        public val proposal: Proposal,
        public val sender: Sender,
        public val proposalRef: ByteArray,
    ) : ProcessedMessage()

    /**
     * A commit, applied: the group is now at [epoch]. [removedSelf] means the
     * commit removed us — the group can no longer be used.
     */
    public class AppliedCommit(
        public val sender: Sender,
        public val epoch: Long,
        public val removedSelf: Boolean,
        /** What the commit applied, each with its sender; [Proposal.Custom] ones are the application's to act on. */
        public val proposals: List<PendingProposal> = emptyList(),
    ) : ProcessedMessage()
}
