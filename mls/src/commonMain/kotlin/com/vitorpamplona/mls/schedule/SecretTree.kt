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
package com.vitorpamplona.mls.schedule

import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.tree.BinaryTree

/**
 * MLS Secret Tree (RFC 9420 Section 9).
 *
 * Derives per-sender encryption keys and nonces from the epoch's
 * encryption_secret using a binary tree structure.
 *
 * The secret tree has the same shape as the ratchet tree. Starting from the
 * encryption_secret at the root, each node's secret is split into left and
 * right child secrets. The leaf secrets are then used to derive per-sender
 * handshake and application ratchets.
 *
 * Each sender maintains a generation counter. For each message sent,
 * the ratchet advances:
 *
 * ```
 * application_nonce_[N] = ExpandWithLabel(application_secret_[N], "nonce", "", nonce_len)
 * application_key_[N]   = ExpandWithLabel(application_secret_[N], "key", "", key_len)
 * application_secret_[N+1] = ExpandWithLabel(application_secret_[N], "secret", "", Hash.length)
 * ```
 */
public class SecretTree(
    encryptionSecret: ByteArray,
    private val leafCount: Int,
    /**
     * How many generations one message may jump a sender's ratchet ahead.
     * Each step is a hash, and the generation comes from the (authenticated
     * but sender-chosen) sender data, so this bounds the work one message can
     * cause. A member that missed more messages than this cannot read the
     * next one at this epoch.
     */
    private val maxForwardDistance: Int = DEFAULT_MAX_FORWARD_DISTANCE,
    /** How many skipped generations' keys are kept for late, out-of-order messages. */
    private val outOfOrderTolerance: Int = DEFAULT_OUT_OF_ORDER_TOLERANCE,
    /** The group's ciphersuite: its KDF, `Nh` and AEAD key and nonce sizes. */
    private val suite: MlsCipherSuite,
) {
    @Deprecated(
        "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
        ReplaceWith("SecretTree(encryptionSecret, leafCount, maxForwardDistance, outOfOrderTolerance, suite = MlsCipherSuite.DEFAULT)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
    )
    public constructor(
        encryptionSecret: ByteArray,
        leafCount: Int,
        maxForwardDistance: Int = DEFAULT_MAX_FORWARD_DISTANCE,
        outOfOrderTolerance: Int = DEFAULT_OUT_OF_ORDER_TOLERANCE,
    ) : this(encryptionSecret, leafCount, maxForwardDistance, outOfOrderTolerance, MlsCipherSuite.DEFAULT)

    /** Per-sender ratchet state: (handshake generation, handshake secret, app generation, app secret) */
    private val senderState = mutableMapOf<Int, SenderRatchetState>()

    /** Consumed (sender, generation) pairs for replay detection on the APPLICATION ratchet. */
    private val consumedGenerations = mutableMapOf<Int, MutableSet<Int>>()

    /** Same replay tracker, but for the HANDSHAKE ratchet (commits / proposals). */
    private val consumedHandshakeGenerations = mutableMapOf<Int, MutableSet<Int>>()

    /**
     * Ratchet secrets of skipped APPLICATION generations, for messages that
     * arrive out of order. Key: (leafIndex, generation) -> that generation's
     * secret; the key and nonce are derived when it is used.
     *
     * The secret rather than the derived pair so the cache can be persisted
     * (see [exportSkippedApplicationSecrets]) in the same form other MLS
     * implementations keep it (ts-mls `unusedGenerations`).
     */
    private val skippedKeys = mutableMapOf<Pair<Int, Int>, ByteArray>()

    /** Same cache for the HANDSHAKE ratchet. */
    private val handshakeSkippedKeys = mutableMapOf<Pair<Int, Int>, ByteArray>()

    /**
     * Tree-node secrets not expanded yet, by node index. Starts as
     * `{root: encryptionSecret}`. Deriving a leaf replaces each node on the
     * way down with its other child, the way RFC 9420 §9 describes and ts-mls
     * keeps it (`intermediateNodes`).
     *
     * A state imported from another implementation usually no longer has the
     * root: once a sender has been derived, only the siblings along its path
     * are left. [importNodeSecrets] takes that map and later senders are
     * derived from their nearest known ancestor.
     */
    private val nodeSecrets =
        mutableMapOf<Int, ByteArray>().also {
            if (encryptionSecret.isNotEmpty()) it[BinaryTree.root(leafCount)] = encryptionSecret
        }

    public companion object {
        /** Default for [maxForwardDistance]; OpenMLS defaults to 1000. */
        public const val DEFAULT_MAX_FORWARD_DISTANCE: Int = 4096

        /** Default for [outOfOrderTolerance]. */
        public const val DEFAULT_OUT_OF_ORDER_TOLERANCE: Int = 1000

        /** Maximum consumed generation entries to track per sender before pruning. */
        private const val MAX_CONSUMED_GENERATIONS_PER_SENDER = 1000
    }

    /**
     * Get the next (key, nonce) for application messages from a given sender.
     */
    public fun nextApplicationKeyNonce(leafIndex: Int): KeyNonceGeneration {
        val state = getOrInitSender(leafIndex)
        val result = deriveKeyNonce(state.applicationSecret, state.applicationGeneration)

        // Advance ratchet: DeriveTreeSecret(secret_[N], "secret", N, Nh)
        val nextSecret =
            suite.expandWithLabel(
                state.applicationSecret,
                "secret",
                generationContext(state.applicationGeneration),
                suite.hashLength,
            )
        senderState[leafIndex] =
            state.copy(
                applicationSecret = nextSecret,
                applicationGeneration = state.applicationGeneration + 1,
            )

        return result
    }

    /**
     * Get the next (key, nonce) for handshake messages from a given sender.
     */
    public fun nextHandshakeKeyNonce(leafIndex: Int): KeyNonceGeneration {
        val state = getOrInitSender(leafIndex)
        val result = deriveKeyNonce(state.handshakeSecret, state.handshakeGeneration)

        val nextSecret =
            suite.expandWithLabel(
                state.handshakeSecret,
                "secret",
                generationContext(state.handshakeGeneration),
                suite.hashLength,
            )
        senderState[leafIndex] =
            state.copy(
                handshakeSecret = nextSecret,
                handshakeGeneration = state.handshakeGeneration + 1,
            )

        return result
    }

    /**
     * Get the (key, nonce) for a specific generation, consuming secrets up to that point.
     * Used when decrypting an out-of-order message.
     *
     * When fast-forwarding past intermediate generations, their key/nonce pairs
     * are cached in [skippedKeys] so that out-of-order messages arriving later
     * can still be decrypted.
     */
    public fun applicationKeyNonceForGeneration(
        leafIndex: Int,
        generation: Int,
    ): KeyNonceGeneration {
        // Check skipped keys cache first (out-of-order message for a previously skipped generation)
        val cachedSecret = skippedKeys.remove(Pair(leafIndex, generation))
        if (cachedSecret != null) {
            // Still mark as consumed for replay detection
            val senderConsumed = consumedGenerations.getOrPut(leafIndex) { mutableSetOf() }
            if (generation in senderConsumed) {
                throw StaleGenerationException(leafIndex, generation, null, "Replay detected: generation $generation from sender $leafIndex already consumed")
            }
            senderConsumed.add(generation)
            return deriveKeyNonce(cachedSecret, generation)
        }

        val state = getOrInitSender(leafIndex)

        if (generation < state.applicationGeneration) {
            throw StaleGenerationException(
                leafIndex,
                generation,
                state.applicationGeneration,
                "Generation $generation already consumed (current: ${state.applicationGeneration})",
            )
        }
        // DoS guard: a malicious sender can put any uint32 in the
        // PrivateMessage generation field, and without this cap a single
        // packet would force unbounded HKDF-Expand work. See
        // maxForwardDistance.
        require(generation - state.applicationGeneration <= maxForwardDistance) {
            "Application generation jump too large: " +
                "${generation - state.applicationGeneration} steps (cap $maxForwardDistance); " +
                "sender $leafIndex from ${state.applicationGeneration} to $generation"
        }

        // Replay detection: reject if this (sender, generation) was already used
        val senderConsumed = consumedGenerations.getOrPut(leafIndex) { mutableSetOf() }
        if (generation in senderConsumed) {
            throw StaleGenerationException(leafIndex, generation, null, "Replay detected: generation $generation from sender $leafIndex already consumed")
        }
        senderConsumed.add(generation)

        // Prune consumed generations below the current minimum for this sender
        if (senderConsumed.size > MAX_CONSUMED_GENERATIONS_PER_SENDER) {
            val minGeneration = state.applicationGeneration
            senderConsumed.removeAll { it < minGeneration }
        }

        // Fast-forward the ratchet, caching intermediate key/nonce pairs
        var secret = state.applicationSecret
        var gen = state.applicationGeneration
        while (gen < generation) {
            // Save the intermediate generation's secret for later out-of-order retrieval
            val cacheKey = Pair(leafIndex, gen)
            if (skippedKeys.size < outOfOrderTolerance) {
                skippedKeys[cacheKey] = secret
            }
            secret = suite.expandWithLabel(secret, "secret", generationContext(gen), suite.hashLength)
            gen++
        }

        val result = deriveKeyNonce(secret, generation)

        // Advance past this generation
        val nextSecret = suite.expandWithLabel(secret, "secret", generationContext(generation), suite.hashLength)
        senderState[leafIndex] =
            state.copy(
                applicationSecret = nextSecret,
                applicationGeneration = generation + 1,
            )

        return result
    }

    /**
     * Handshake-ratchet counterpart to [applicationKeyNonceForGeneration].
     *
     * PrivateMessage commits / proposals (RFC 9420 §6.3.2) are encrypted
     * with a separate handshake ratchet per sender leaf — NOT the
     * application ratchet. openmls / mdk use this path by default
     * (`MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY`), so quartz must also
     * ratchet-forward the handshake chain when decrypting an inbound
     * PrivateMessage commit.
     */
    public fun handshakeKeyNonceForGeneration(
        leafIndex: Int,
        generation: Int,
    ): KeyNonceGeneration {
        val cachedSecret = handshakeSkippedKeys.remove(Pair(leafIndex, generation))
        if (cachedSecret != null) {
            val senderConsumed = consumedHandshakeGenerations.getOrPut(leafIndex) { mutableSetOf() }
            if (generation in senderConsumed) {
                throw StaleGenerationException(
                    leafIndex,
                    generation,
                    null,
                    "Replay detected: handshake generation $generation from sender $leafIndex already consumed",
                )
            }
            senderConsumed.add(generation)
            return deriveKeyNonce(cachedSecret, generation)
        }

        val state = getOrInitSender(leafIndex)

        if (generation < state.handshakeGeneration) {
            throw StaleGenerationException(
                leafIndex,
                generation,
                state.handshakeGeneration,
                "Handshake generation $generation already consumed (current: ${state.handshakeGeneration})",
            )
        }
        require(generation - state.handshakeGeneration <= maxForwardDistance) {
            "Handshake generation jump too large: " +
                "${generation - state.handshakeGeneration} steps (cap $maxForwardDistance); " +
                "sender $leafIndex from ${state.handshakeGeneration} to $generation"
        }

        val senderConsumed = consumedHandshakeGenerations.getOrPut(leafIndex) { mutableSetOf() }
        if (generation in senderConsumed) {
            throw StaleGenerationException(
                leafIndex,
                generation,
                null,
                "Replay detected: handshake generation $generation from sender $leafIndex already consumed",
            )
        }
        senderConsumed.add(generation)

        if (senderConsumed.size > MAX_CONSUMED_GENERATIONS_PER_SENDER) {
            val minGeneration = state.handshakeGeneration
            senderConsumed.removeAll { it < minGeneration }
        }

        var secret = state.handshakeSecret
        var gen = state.handshakeGeneration
        while (gen < generation) {
            val cacheKey = Pair(leafIndex, gen)
            if (handshakeSkippedKeys.size < outOfOrderTolerance) {
                handshakeSkippedKeys[cacheKey] = secret
            }
            secret = suite.expandWithLabel(secret, "secret", generationContext(gen), suite.hashLength)
            gen++
        }

        val result = deriveKeyNonce(secret, generation)
        val nextSecret = suite.expandWithLabel(secret, "secret", generationContext(generation), suite.hashLength)
        senderState[leafIndex] =
            state.copy(
                handshakeSecret = nextSecret,
                handshakeGeneration = generation + 1,
            )

        return result
    }

    /**
     * Encode a generation counter as a 4-byte big-endian uint32 for DeriveTreeSecret context.
     */
    private fun generationContext(generation: Int): ByteArray =
        byteArrayOf(
            (generation shr 24).toByte(),
            (generation shr 16).toByte(),
            (generation shr 8).toByte(),
            generation.toByte(),
        )

    /**
     * DeriveTreeSecret(Secret, Label, Generation, Length) =
     *     ExpandWithLabel(Secret, Label, uint32(Generation), Length)
     */
    private fun deriveKeyNonce(
        secret: ByteArray,
        generation: Int,
    ): KeyNonceGeneration {
        val genCtx = generationContext(generation)
        val key =
            suite.expandWithLabel(
                secret,
                "key",
                genCtx,
                suite.aeadKeyLength,
            )
        val nonce =
            suite.expandWithLabel(
                secret,
                "nonce",
                genCtx,
                suite.aeadNonceLength,
            )
        return KeyNonceGeneration(key, nonce, generation)
    }

    private fun getOrInitSender(leafIndex: Int): SenderRatchetState =
        senderState.getOrPut(leafIndex) {
            val leafSecret = getLeafSecret(leafIndex)
            val handshakeSecret =
                suite.expandWithLabel(
                    leafSecret,
                    "handshake",
                    ByteArray(0),
                    suite.hashLength,
                )
            val applicationSecret =
                suite.expandWithLabel(
                    leafSecret,
                    "application",
                    ByteArray(0),
                    suite.hashLength,
                )
            SenderRatchetState(handshakeSecret, 0, applicationSecret, 0)
        }

    /**
     * Derive the leaf secret by walking DOWN the binary tree from the nearest
     * ancestor in [nodeSecrets] (the root, in a fresh tree) to the target
     * leaf (RFC 9420 §9).
     *
     * At each step we pick left or right based on which subtree contains the
     * target. In an MLS left-balanced tree the left-subtree node indices are
     * always strictly less than the current node, and the right-subtree
     * indices strictly greater — so the direction is simply
     * `targetNode < currentNode`.
     *
     * This also correctly handles non-power-of-2 leaf counts (3, 5, 6, 7, 9
     * …) where the rightmost leaves live beneath "virtual" intermediate
     * nodes that are beyond `nodeCount`. Walking down still succeeds because
     * [BinaryTree.left] / [BinaryTree.right] give the correct descendants
     * even for virtual nodes, and the target leaf is reachable via a chain
     * of left/right steps that mixes real and virtual intermediates.
     *
     * The previous implementation derived the target's secret from
     * `BinaryTree.parent(target)` which, for leaves on the right edge of a
     * non-full tree, returned a high ancestor (often the root) that is NOT
     * the target's direct parent. Its `left()` and `right()` then pointed
     * at different nodes entirely, the target stayed un-cached, and the
     * follow-up `return treeSecrets[nodeIndex]!!` either threw NPE (on
     * JVM) or — when repeatedly re-entered — recursed into
     * [getNodeSecret] until the stack was exhausted (on ART).
     */
    private fun getLeafSecret(leafIndex: Int): ByteArray {
        val targetNode = BinaryTree.leafToNode(leafIndex)
        nodeSecrets.remove(targetNode)?.let { return it }

        val path = mutableListOf(BinaryTree.root(leafCount))
        while (path.last() != targetNode) {
            val node = path.last()
            path.add(if (targetNode < node) BinaryTree.left(node) else BinaryTree.right(node))
        }

        // Start from the nearest ancestor whose secret is still known.
        val start = path.indexOfLast { it in nodeSecrets }
        require(start >= 0) { "No secret-tree node secret left to derive leaf $leafIndex" }

        var currentSecret = nodeSecrets.remove(path[start])!!
        for (k in start until path.size - 1) {
            val node = path[k]
            val left = suite.expandWithLabel(currentSecret, "tree", "left".encodeToByteArray(), suite.hashLength)
            val right = suite.expandWithLabel(currentSecret, "tree", "right".encodeToByteArray(), suite.hashLength)
            // keep the other child's secret for the senders under it
            if (path[k + 1] == BinaryTree.left(node)) {
                nodeSecrets[BinaryTree.right(node)] = right
                currentSecret = left
            } else {
                nodeSecrets[BinaryTree.left(node)] = left
                currentSecret = right
            }
        }
        return currentSecret
    }

    /**
     * Snapshot every sender's current ratchet position so the enclosing
     * group state can be persisted (RFC 9420 §9).
     *
     * Without this, a restore rebuilds the tree at generation 0 for every
     * sender, and the LOCAL member then re-emits generation 0 within the
     * same epoch on its next send — reusing the AEAD key+nonce (a
     * confidentiality break) and getting rejected by strict receivers
     * (openmls / MDK / Whitenoise) that forbid generation reuse.
     *
     * Only the live ratchet position (secret + generation) per sender is
     * captured. The replay-detection and skipped-key caches are runtime-only
     * and deliberately excluded — they are safe to drop across a restart.
     */
    public fun exportSenderStates(): Map<Int, SenderRatchetState> = senderState.toMap()

    /**
     * Seed per-sender ratchet positions from an [exportSenderStates]
     * snapshot. Called by `MlsGroup.restore`. Any sender absent from
     * [states] simply re-derives from generation 0 on first use, which is
     * correct for receive-only ratchets.
     */
    public fun importSenderStates(states: Map<Int, SenderRatchetState>) {
        senderState.putAll(states)
    }

    /**
     * Secrets of skipped APPLICATION generations, keyed (leafIndex, generation).
     *
     * Persisted next to [exportSenderStates]: the ratchet has already moved
     * past these generations, so a message that was skipped before a restart
     * can only be opened after it if its secret survives.
     */
    public fun exportSkippedApplicationSecrets(): Map<Pair<Int, Int>, ByteArray> = skippedKeys.toMap()

    /** Same for the HANDSHAKE ratchet. */
    public fun exportSkippedHandshakeSecrets(): Map<Pair<Int, Int>, ByteArray> = handshakeSkippedKeys.toMap()

    /** Tree-node secrets not expanded yet, by node index (ts-mls `intermediateNodes`). */
    public fun exportNodeSecrets(): Map<Int, ByteArray> = nodeSecrets.toMap()

    /** Replaces the unexpanded node secrets, e.g. with a state saved by another implementation. */
    public fun importNodeSecrets(secrets: Map<Int, ByteArray>) {
        nodeSecrets.clear()
        nodeSecrets.putAll(secrets)
    }

    /**
     * What a decryption by [leafIndex] can change: its ratchet position, its replay sets, its
     * skipped secrets and the unexpanded node secrets. Taken before a key is drawn for an
     * inbound message so that, if the message then fails to open or verify, [rollback] puts the
     * key back: a tampered copy must not burn the generation of the genuine message.
     */
    internal fun checkpoint(leafIndex: Int): SenderCheckpoint =
        SenderCheckpoint(
            leafIndex = leafIndex,
            state = senderState[leafIndex],
            consumed = consumedGenerations[leafIndex]?.toSet(),
            consumedHandshake = consumedHandshakeGenerations[leafIndex]?.toSet(),
            skipped = skippedKeys.filterKeys { it.first == leafIndex },
            skippedHandshake = handshakeSkippedKeys.filterKeys { it.first == leafIndex },
            nodeSecrets = nodeSecrets.toMap(),
        )

    /** Undoes every change to [checkpoint]'s sender since it was taken. */
    internal fun rollback(checkpoint: SenderCheckpoint) {
        val leaf = checkpoint.leafIndex
        if (checkpoint.state == null) senderState.remove(leaf) else senderState[leaf] = checkpoint.state
        restoreSet(consumedGenerations, leaf, checkpoint.consumed)
        restoreSet(consumedHandshakeGenerations, leaf, checkpoint.consumedHandshake)
        skippedKeys.keys.removeAll { it.first == leaf }
        skippedKeys.putAll(checkpoint.skipped)
        handshakeSkippedKeys.keys.removeAll { it.first == leaf }
        handshakeSkippedKeys.putAll(checkpoint.skippedHandshake)
        nodeSecrets.clear()
        nodeSecrets.putAll(checkpoint.nodeSecrets)
    }

    private fun restoreSet(
        sets: MutableMap<Int, MutableSet<Int>>,
        leaf: Int,
        saved: Set<Int>?,
    ) {
        if (saved == null) sets.remove(leaf) else sets[leaf] = saved.toMutableSet()
    }

    internal class SenderCheckpoint(
        val leafIndex: Int,
        val state: SenderRatchetState?,
        val consumed: Set<Int>?,
        val consumedHandshake: Set<Int>?,
        val skipped: Map<Pair<Int, Int>, ByteArray>,
        val skippedHandshake: Map<Pair<Int, Int>, ByteArray>,
        val nodeSecrets: Map<Int, ByteArray>,
    )

    /** Restores skipped-generation secrets, up to the usual cache bound per ratchet. */
    public fun importSkippedSecrets(
        application: Map<Pair<Int, Int>, ByteArray>,
        handshake: Map<Pair<Int, Int>, ByteArray>,
    ) {
        for ((k, v) in application) if (skippedKeys.size < outOfOrderTolerance) skippedKeys[k] = v
        for ((k, v) in handshake) if (handshakeSkippedKeys.size < outOfOrderTolerance) handshakeSkippedKeys[k] = v
    }
}

public data class SenderRatchetState(
    val handshakeSecret: ByteArray,
    val handshakeGeneration: Int,
    val applicationSecret: ByteArray,
    val applicationGeneration: Int,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SenderRatchetState) return false
        return handshakeGeneration == other.handshakeGeneration &&
            applicationGeneration == other.applicationGeneration
    }

    override fun hashCode(): Int = 31 * handshakeGeneration + applicationGeneration
}

public data class KeyNonceGeneration(
    val key: ByteArray,
    val nonce: ByteArray,
    val generation: Int,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KeyNonceGeneration) return false
        return key.contentEquals(other.key) && nonce.contentEquals(other.nonce) && generation == other.generation
    }

    override fun hashCode(): Int {
        var result = key.contentHashCode()
        result = 31 * result + nonce.contentHashCode()
        result = 31 * result + generation
        return result
    }
}

/**
 * A (sender, generation) this tree has already used: a replay, or two clients
 * sending from one leaf that each sealed the same generation (a restored
 * device, or linked devices sharing a leaf).
 *
 * Carries the sender so a caller can tell a collision on its own leaf from
 * another member's without parsing the message. Still an
 * [IllegalArgumentException] with the same messages as the `require`s it
 * replaces, so existing catch sites keep working.
 */
public class StaleGenerationException(
    public val leafIndex: Int,
    public val generation: Int,
    /** The sender's next expected generation, or null for a replay caught by the consumed set. */
    public val current: Int?,
    message: String,
) : IllegalArgumentException(message)
