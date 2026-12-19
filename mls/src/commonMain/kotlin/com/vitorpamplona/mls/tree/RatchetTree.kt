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
package com.vitorpamplona.mls.tree

import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsSerializable
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.crypto.MlsCipherSuite

/**
 * MLS Ratchet Tree (RFC 9420 Section 7).
 *
 * A left-balanced binary tree where leaves represent group members and
 * internal nodes contain derived key material. The tree provides forward
 * secrecy through the TreeKEM key agreement protocol.
 *
 * Each tree position is either:
 * - A leaf node (even index): contains member's HPKE key, credential, signature
 * - A parent node (odd index): contains derived HPKE key from path secret
 * - Blank: null (removed member or uninitialized)
 *
 * The tree is stored as a flat array indexed by node number.
 */
public class RatchetTree(
    initialLeafCount: Int = 0,
) {
    /** Node storage: null means blank. Every change to an entry goes through [put] or [dropLast]. */
    private val nodes = mutableListOf<TreeNode?>()
    private var _leafCount: Int = initialLeafCount

    /**
     * Tree hashes (RFC 9420 §7.9) under [hashesSuite] by node index, as [treeHashNode] computed
     * them. A node's hash covers its own subtree and nothing else (the children of a node follow
     * from its index alone), so a change to one node drops its hash and its ancestors' and no
     * other ([nodeChanged]). The arrays are shared: never handed out where a caller could change
     * them.
     */
    private var hashes = HashMap<Int, ByteArray>()
    private var hashesSuite: MlsCipherSuite? = null

    /** The highest level of any node in [hashes]: no ancestor above it can be cached. */
    private var hashesMaxLevel = -1

    public val leafCount: Int get() = _leafCount

    init {
        if (initialLeafCount > 0) {
            val nodeCount = BinaryTree.nodeCount(initialLeafCount)
            repeat(nodeCount) { nodes.add(null) }
        }
    }

    /** Get the node at a given node index */
    public fun getNode(nodeIndex: Int): TreeNode? = if (nodeIndex in nodes.indices) nodes[nodeIndex] else null

    /** Set a leaf node at the given leaf index */
    public fun setLeaf(
        leafIndex: Int,
        leafNode: LeafNode?,
    ) {
        // Expand tree if needed
        if (leafIndex >= _leafCount) {
            _leafCount = leafIndex + 1
        }
        val nodeIdx = BinaryTree.leafToNode(leafIndex)
        ensureCapacity(nodeIdx)
        put(
            nodeIdx,
            if (leafNode != null) {
                TreeNode.Leaf(leafNode)
            } else {
                null
            },
        )
    }

    /** Set a parent node at the given node index */
    public fun setParent(
        nodeIndex: Int,
        parentNode: ParentNode?,
    ) {
        require(BinaryTree.isParent(nodeIndex)) { "Node $nodeIndex is not a parent index" }
        ensureCapacity(nodeIndex)
        put(
            nodeIndex,
            if (parentNode != null) {
                TreeNode.Parent(parentNode)
            } else {
                null
            },
        )
    }

    /** Sets node [nodeIndex] (within [nodes]) and drops the tree hashes that covered it. */
    private fun put(
        nodeIndex: Int,
        node: TreeNode?,
    ) {
        nodes[nodeIndex] = node
        nodeChanged(nodeIndex)
    }

    /** Removes the last stored node, which reads as blank from then on. */
    private fun dropLast() {
        val last = nodes.size - 1
        nodes.removeAt(last)
        nodeChanged(last)
    }

    /**
     * Drops the cached tree hash of [nodeIndex] and of every node whose subtree contains it: at
     * each level L from the node's own, the one node of level L spanning it,
     * `(nodeIndex >> (L + 1) << (L + 1)) + 2^L - 1`.
     */
    private fun nodeChanged(nodeIndex: Int) {
        if (hashes.isEmpty()) return
        var level = BinaryTree.level(nodeIndex)
        while (level <= hashesMaxLevel) {
            hashes.remove(((nodeIndex shr (level + 1)) shl (level + 1)) + (1 shl level) - 1)
            level++
        }
    }

    /** Get a leaf node at the given leaf index */
    public fun getLeaf(leafIndex: Int): LeafNode? {
        // Indices come off the wire: out of range is "no such leaf", and the
        // check comes before leafToNode, which would overflow for large ones.
        if (leafIndex !in 0 until leafCount) return null
        val nodeIdx = BinaryTree.leafToNode(leafIndex)
        val node = getNode(nodeIdx) ?: return null
        return (node as? TreeNode.Leaf)?.leafNode
    }

    /**
     * Check that the given encryption key is not already used by another leaf (RFC 9420 §7.3).
     */
    private fun requireUniqueEncryptionKey(
        leafNode: LeafNode,
        excludeLeafIndex: Int = -1,
    ) {
        for (i in 0 until _leafCount) {
            if (i == excludeLeafIndex) continue
            val existing = getLeaf(i) ?: continue
            require(!existing.encryptionKey.contentEquals(leafNode.encryptionKey)) {
                "Duplicate encryption key: leaf $i already uses this key"
            }
        }
    }

    /**
     * Add a new leaf to the tree. Returns the leaf index.
     * First tries to reuse a blank leaf slot, otherwise appends.
     *
     * RFC 9420 §7.7: every non-blank intermediate node on the new leaf's direct path records the leaf in its
     * `unmerged_leaves`; the path is NOT blanked (that is what a removal does, §7.8). Blanking it gives a different tree
     * hash than other implementations whenever such a parent is not also on the committer's UpdatePath — e.g. an
     * add-only commit without a path (ts-mls sends those) into a group whose parents are populated — and every receiver
     * then fails the commit with "Confirmation tag verification failed". Path encryption and decryption already exclude
     * the leaves added in the same commit from copath resolutions, as the RFC requires.
     */
    public fun addLeaf(leafNode: LeafNode): Int {
        requireUniqueEncryptionKey(leafNode)
        // the leftmost blank leaf, else extend the tree by one leaf
        val leafIndex =
            (0 until _leafCount).firstOrNull { getLeaf(it) == null } ?: run {
                val appended = _leafCount
                _leafCount++
                val newNodeCount = BinaryTree.nodeCount(_leafCount)
                while (nodes.size < newNodeCount) {
                    nodes.add(null)
                }
                appended
            }
        setLeaf(leafIndex, leafNode)
        for (nodeIdx in BinaryTree.directPath(leafIndex, _leafCount)) {
            val parent = (getNode(nodeIdx) as? TreeNode.Parent)?.parentNode ?: continue
            setParent(nodeIdx, parent.copy(unmergedLeaves = parent.unmergedLeaves + leafIndex))
        }
        return leafIndex
    }

    /**
     * Apply an Update proposal (RFC 9420 §12.1.2): replace the sender's LeafNode AND blank the intermediate nodes on its
     * direct path. Replacing only the leaf keeps the sender's old path keys where the RFC (and the tree-operations test
     * vectors) have blanks — a different tree hash whenever those nodes are not overwritten by the committer's UpdatePath.
     */
    public fun updateLeaf(
        leafIndex: Int,
        leafNode: LeafNode,
    ) {
        setLeaf(leafIndex, leafNode)
        for (nodeIdx in BinaryTree.directPath(leafIndex, _leafCount)) {
            if (nodeIdx < nodes.size) {
                put(nodeIdx, null)
            }
        }
    }

    /**
     * Remove a member by blanking their leaf and all parent nodes on the direct path.
     *
     * RFC 9420 §7.8: trailing blank leaves MUST be trimmed so every participant
     * agrees on `leaf_count` (and therefore on `direct_path` lengths). Openmls
     * does this after every leaf blank; without the trim, a committer that had
     * the removed leaf at the far right end of the tree sends an UpdatePath one
     * entry longer than the receiver's tree layout accepts, and the receiver
     * errors out with `UpdatePathError(PathLengthMismatch)`.
     */
    public fun removeLeaf(leafIndex: Int) {
        setLeaf(leafIndex, null)
        val directPath = BinaryTree.directPath(leafIndex, _leafCount)
        for (nodeIdx in directPath) {
            if (nodeIdx < nodes.size) {
                put(nodeIdx, null)
            }
        }
        // Shrink leafCount past any trailing blanks. Parent nodes that become
        // orphaned by the shrink are dropped from the `nodes` list so
        // treeHash() / resolution() / direct_path() agree with openmls on the
        // new tree shape.
        while (_leafCount > 0 && getLeaf(_leafCount - 1) == null) {
            _leafCount--
        }
        val effectiveNodeCount = if (_leafCount > 0) BinaryTree.nodeCount(_leafCount) else 0
        while (nodes.size > effectiveNodeCount) {
            dropLast()
        }
    }

    /**
     * Snapshot the mutable tree state so callers can roll back after a
     * failed commit application. `TreeNode`, `LeafNode`, and `ParentNode`
     * are all immutable data classes — copying the `nodes` list is enough
     * to isolate future edits.
     */
    public fun snapshot(): Snapshot = Snapshot(nodes.toList(), _leafCount, HashMap(hashes), hashesSuite, hashesMaxLevel)

    /** Restore the mutable tree state produced by an earlier [snapshot]. */
    public fun restoreFrom(snapshot: Snapshot) {
        nodes.clear()
        nodes.addAll(snapshot.nodes)
        _leafCount = snapshot.leafCount
        // The hashes cached when the snapshot was taken are those of exactly these nodes.
        hashes = HashMap(snapshot.hashes)
        hashesSuite = snapshot.hashesSuite
        hashesMaxLevel = snapshot.hashesMaxLevel
    }

    /** Opaque capture of the ratchet tree's mutable state. */
    public class Snapshot internal constructor(
        internal val nodes: List<TreeNode?>,
        internal val leafCount: Int,
        internal val hashes: Map<Int, ByteArray> = emptyMap(),
        internal val hashesSuite: MlsCipherSuite? = null,
        internal val hashesMaxLevel: Int = -1,
    )

    @Deprecated(
        "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
        ReplaceWith("treeHash(suite = MlsCipherSuite.DEFAULT)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
    )
    public fun treeHash(): ByteArray = treeHash(MlsCipherSuite.DEFAULT)

    /**
     * Compute the tree hash for this ratchet tree (RFC 9420 Section 7.9).
     * Used in GroupContext to bind the group state to the tree.
     */
    public fun treeHash(suite: MlsCipherSuite): ByteArray {
        val rootIdx = BinaryTree.root(_leafCount)
        return treeHashNode(rootIdx, suite).copyOf()
    }

    @Deprecated(
        "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
        ReplaceWith("treeHashWithLeafCount(logicalLeafCount, suite = MlsCipherSuite.DEFAULT)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
    )
    public fun treeHashWithLeafCount(logicalLeafCount: Int): ByteArray = treeHashWithLeafCount(logicalLeafCount, MlsCipherSuite.DEFAULT)

    /**
     * Compute tree hash using a specific logical leaf count.
     * Used when the serialized tree has more nodes than the logical tree.
     */
    public fun treeHashWithLeafCount(
        logicalLeafCount: Int,
        suite: MlsCipherSuite,
    ): ByteArray {
        val rootIdx = BinaryTree.root(logicalLeafCount)
        return treeHashNode(rootIdx, suite).copyOf()
    }

    /**
     * Recursive tree hash computation per RFC 9420 Section 7.9.
     *
     * Leaf:   H(uint8(1) || uint32(leaf_index) || optional<LeafNode>)
     * Parent: H(uint8(2) || optional<ParentNode> || opaque left_hash<V> || opaque right_hash<V>)
     *
     * The uint8 type discriminant (1=leaf, 2=parent) is part of the hash input.
     *
     * Cached per node until the subtree changes; the array returned is shared, so callers must
     * not change it.
     */
    internal fun treeHashNode(
        nodeIndex: Int,
        suite: MlsCipherSuite = MlsCipherSuite.DEFAULT,
    ): ByteArray {
        if (hashesSuite !== suite) {
            hashes.clear()
            hashesSuite = suite
            hashesMaxLevel = -1
        }
        hashes[nodeIndex]?.let { return it }
        return computeTreeHashNode(nodeIndex, suite).also {
            hashes[nodeIndex] = it
            hashesMaxLevel = maxOf(hashesMaxLevel, BinaryTree.level(nodeIndex))
        }
    }

    /** [treeHashNode] of [nodeIndex] itself, its children's hashes from the cache. */
    private fun computeTreeHashNode(
        nodeIndex: Int,
        suite: MlsCipherSuite,
    ): ByteArray {
        if (BinaryTree.isLeaf(nodeIndex)) {
            val leafIndex = BinaryTree.nodeToLeaf(nodeIndex)
            val writer = TlsWriter()
            writer.putUint8(1) // TreeHashInput::Leaf discriminant
            writer.putUint32(leafIndex.toLong())
            val leaf = getNode(nodeIndex)
            if (leaf != null) {
                writer.putUint8(1) // present
                (leaf as TreeNode.Leaf).leafNode.encodeTls(writer)
            } else {
                writer.putUint8(0) // blank
            }
            return suite.hash(writer.toByteArray())
        }

        val leftHash = treeHashNode(BinaryTree.left(nodeIndex), suite)
        val rightHash = treeHashNode(BinaryTree.right(nodeIndex), suite)

        val writer = TlsWriter()
        writer.putUint8(2) // TreeHashInput::Parent discriminant
        val parent = getNode(nodeIndex)
        if (parent != null) {
            writer.putUint8(1) // present
            (parent as TreeNode.Parent).parentNode.encodeTls(writer)
        } else {
            writer.putUint8(0) // blank
        }
        writer.putOpaqueVarInt(leftHash)
        writer.putOpaqueVarInt(rightHash)

        return suite.hash(writer.toByteArray())
    }

    /**
     * RFC 9420 §7.9.2 `original_sibling_tree_hash`: the tree hash of the
     * subtree rooted at [nodeIndex] computed as if every leaf in
     * [excludedLeaves] were blank.
     *
     * This is what makes a stored `parent_hash` verifiable LATER. The plain
     * tree hash of a sibling subtree changes every time a leaf is added to it,
     * so re-deriving a parent_hash from the current tree disagrees with the
     * value its author computed — even though nothing about that author's
     * commit was wrong. Excluding the parent's `unmerged_leaves` removes
     * exactly the leaves added since the parent was last set, which is the set
     * that moved.
     */
    internal fun originalTreeHash(
        nodeIndex: Int,
        excludedLeaves: Set<Int>,
        suite: MlsCipherSuite = MlsCipherSuite.DEFAULT,
    ): ByteArray {
        // Nothing to exclude in this subtree: the plain, cached tree hash.
        if (!subtreeMentions(nodeIndex, excludedLeaves)) return treeHashNode(nodeIndex, suite).copyOf()
        if (BinaryTree.isLeaf(nodeIndex)) {
            val leafIndex = BinaryTree.nodeToLeaf(nodeIndex)
            val writer = TlsWriter()
            writer.putUint8(1)
            writer.putUint32(leafIndex.toLong())
            val leaf = getNode(nodeIndex).takeIf { leafIndex !in excludedLeaves }
            if (leaf != null) {
                writer.putUint8(1)
                (leaf as TreeNode.Leaf).leafNode.encodeTls(writer)
            } else {
                writer.putUint8(0)
            }
            return suite.hash(writer.toByteArray())
        }

        val leftHash = originalTreeHash(BinaryTree.left(nodeIndex), excludedLeaves, suite)
        val rightHash = originalTreeHash(BinaryTree.right(nodeIndex), excludedLeaves, suite)

        val writer = TlsWriter()
        writer.putUint8(2)
        val parent = getNode(nodeIndex)
        if (parent != null) {
            writer.putUint8(1)
            // The excluded leaves are removed from this node's own
            // unmerged_leaves too: they are the leaves whose addition this
            // hash is meant to be blind to.
            val node = (parent as TreeNode.Parent).parentNode
            node.copy(unmergedLeaves = node.unmergedLeaves.filterNot { it in excludedLeaves }).encodeTls(writer)
        } else {
            writer.putUint8(0)
        }
        writer.putOpaqueVarInt(leftHash)
        writer.putOpaqueVarInt(rightHash)

        return suite.hash(writer.toByteArray())
    }

    /**
     * Whether [originalTreeHash] of [nodeIndex] can differ from its tree hash: a leaf of the
     * subtree is in [leaves], or a parent of it lists one among its `unmerged_leaves`.
     */
    private fun subtreeMentions(
        nodeIndex: Int,
        leaves: Set<Int>,
    ): Boolean {
        if (leaves.isEmpty()) return false
        val span = (1 shl BinaryTree.level(nodeIndex)) - 1
        for (i in maxOf(nodeIndex - span, 0)..minOf(nodeIndex + span, nodes.size - 1)) {
            when (val node = nodes[i]) {
                is TreeNode.Leaf -> {
                    if (BinaryTree.nodeToLeaf(i) in leaves) return true
                }

                is TreeNode.Parent -> {
                    if (node.parentNode.unmergedLeaves.any { it in leaves }) return true
                }

                null -> {}
            }
        }
        return false
    }

    /**
     * Resolution of [nodeIndex] with [excludedLeaves] treated as blank.
     *
     * Parent-hash validation has to reconstruct the tree as it stood when the
     * parent was populated, and the leaves added since are exactly the ones in
     * that parent's `unmerged_leaves`.
     */
    public fun resolutionExcluding(
        nodeIndex: Int,
        excludedLeaves: Set<Int>,
    ): List<Int> {
        val node = getNode(nodeIndex)
        if (BinaryTree.isLeaf(nodeIndex)) {
            val leafIndex = BinaryTree.nodeToLeaf(nodeIndex)
            return if (node == null || leafIndex in excludedLeaves) emptyList() else listOf(nodeIndex)
        }
        if (node != null) {
            val result = mutableListOf(nodeIndex)
            if (node is TreeNode.Parent) {
                for (leaf in node.parentNode.unmergedLeaves) {
                    if (leaf !in excludedLeaves) result.add(BinaryTree.leafToNode(leaf))
                }
            }
            return result
        }
        return resolutionExcluding(BinaryTree.left(nodeIndex), excludedLeaves) +
            resolutionExcluding(BinaryTree.right(nodeIndex), excludedLeaves)
    }

    /** The `parent_hash` field a node carries, or null when it has none. */
    internal fun parentHashOf(nodeIndex: Int): ByteArray? =
        when (val node = getNode(nodeIndex)) {
            is TreeNode.Parent -> node.parentNode.parentHash
            is TreeNode.Leaf -> node.leafNode.parentHash
            else -> null
        }

    /** The encryption key of the parent node at [nodeIndex], if it is one. */
    internal fun parentEncryptionKeyOf(nodeIndex: Int): ByteArray? = (getNode(nodeIndex) as? TreeNode.Parent)?.parentNode?.encryptionKey

    /** Node indices of every non-blank parent node, root-inclusive. */
    internal fun parentNodeIndices(): List<Int> =
        (0 until BinaryTree.nodeCount(_leafCount))
            .filter { !BinaryTree.isLeaf(it) && getNode(it) is TreeNode.Parent }

    /** Unmerged leaves recorded on the parent node at [nodeIndex], if any. */
    internal fun unmergedLeavesOf(nodeIndex: Int): Set<Int> =
        (getNode(nodeIndex) as? TreeNode.Parent)
            ?.parentNode
            ?.unmergedLeaves
            ?.toSet()
            .orEmpty()

    /**
     * RFC 9420 §4.1.2 "filtered direct path":
     *   the direct path of a leaf node L, with any parent node removed whose
     *   child on the copath of L has an empty resolution (unmerged_leaves
     *   count toward the resolution).
     *
     * Returns parallel lists (filteredDirectPath, filteredCopath). This is
     * what openmls / whitenoise-rs use for `UpdatePath.nodes` generation
     * and application — omitting a parent whose copath subtree is entirely
     * blank is spec-required because encrypting to that parent's key pair
     * is equivalent to encrypting to its only non-blank child (which is
     * already on the direct path). Relevant in, e.g., a 3-member group
     * where the committer removes the middle leaf: the sibling subtree at
     * the level above the committer becomes fully blank, and the parent at
     * that level is dropped from the UpdatePath.
     */
    public fun filteredDirectPath(leafIndex: Int): Pair<List<Int>, List<Int>> {
        val directPath = BinaryTree.directPath(leafIndex, _leafCount)
        val copath = BinaryTree.copath(leafIndex, _leafCount)
        val filteredDp = mutableListOf<Int>()
        val filteredCp = mutableListOf<Int>()
        for (i in directPath.indices) {
            if (resolution(copath[i]).isNotEmpty()) {
                filteredDp.add(directPath[i])
                filteredCp.add(copath[i])
            }
        }
        return filteredDp to filteredCp
    }

    /**
     * Find the resolution of a node (RFC 9420 Section 7.7).
     *
     * The resolution of a node is the set of non-blank leaf and parent nodes
     * that need to receive an encrypted path secret for this tree position.
     * Used to determine who gets HPKE-encrypted copies of path secrets.
     */
    public fun resolution(nodeIndex: Int): List<Int> {
        val node = getNode(nodeIndex)
        if (node != null) {
            val result = mutableListOf(nodeIndex)
            // Add unmerged leaves for parent nodes
            if (node is TreeNode.Parent) {
                for (leaf in node.parentNode.unmergedLeaves) {
                    result.add(BinaryTree.leafToNode(leaf))
                }
            }
            return result
        }

        // Node is blank
        if (BinaryTree.isLeaf(nodeIndex)) {
            return emptyList()
        }

        // For blank parent: resolution is union of children's resolutions
        return resolution(BinaryTree.left(nodeIndex)) +
            resolution(BinaryTree.right(nodeIndex))
    }

    /**
     * Encode the full ratchet tree as a TLS-serialized optional vector.
     * Used in GroupInfo for Welcome messages.
     */
    public fun encodeTls(writer: TlsWriter) {
        val totalNodes = if (_leafCount > 0) BinaryTree.nodeCount(_leafCount) else 0

        // Find rightmost non-blank node to trim trailing blanks (RFC 9420 Section 7.8)
        var lastPresent = totalNodes - 1
        while (lastPresent >= 0 && getNode(lastPresent) == null) {
            lastPresent--
        }
        val serializeCount = lastPresent + 1

        val inner = TlsWriter()
        for (i in 0 until serializeCount) {
            val node = getNode(i)
            if (node != null) {
                inner.putUint8(1)
                node.encodeTls(inner)
            } else {
                inner.putUint8(0)
            }
        }
        writer.putOpaqueVarInt(inner.toByteArray())
    }

    private fun ensureCapacity(nodeIndex: Int) {
        while (nodes.size <= nodeIndex) {
            nodes.add(null)
        }
    }

    public companion object {
        public fun decodeTls(reader: TlsReader): RatchetTree {
            val treeBytes = reader.readOpaqueVarInt()
            val treeReader = TlsReader(treeBytes)
            val nodesList = mutableListOf<TreeNode?>()

            while (treeReader.hasRemaining) {
                val nodeIndex = nodesList.size
                when (val present = treeReader.readUint8()) {
                    0 -> {
                        nodesList.add(null)
                    }

                    1 -> {
                        val node = TreeNode.decodeTls(treeReader)
                        // RFC 9420 §7.1: leaves sit at even node indices, parents at odd ones.
                        require((node is TreeNode.Leaf) == BinaryTree.isLeaf(nodeIndex)) {
                            "ratchet_tree node $nodeIndex has the wrong node type for its position"
                        }
                        nodesList.add(node)
                    }

                    else -> {
                        throw IllegalArgumentException("Invalid optional<Node> presence flag: $present")
                    }
                }
            }
            require(nodesList.isEmpty() || nodesList.size % 2 == 1) {
                "ratchet_tree has an even node count (${nodesList.size}); it must end on a leaf"
            }

            val tree = RatchetTree()
            tree.nodes.addAll(nodesList)
            // Leaf count must account for tree trimming: the serialized tree
            // may have trailing blank nodes removed. Count actual leaves by
            // scanning for the highest occupied leaf position.
            var maxLeafIndex = -1
            for (i in nodesList.indices) {
                if (BinaryTree.isLeaf(i) && nodesList[i] != null) {
                    maxLeafIndex = BinaryTree.nodeToLeaf(i)
                }
            }
            // Leaf count is at least maxLeafIndex + 1, but also must be at
            // least (nodesList.size + 1) / 2 since parent nodes at high indices
            // imply leaves beyond the serialized range.
            val fromNodes = (nodesList.size + 1) / 2
            tree._leafCount = maxOf(fromNodes, maxLeafIndex + 1)
            return tree
        }
    }
}

/** A node in the ratchet tree: either a Leaf or Parent */
public sealed class TreeNode : TlsSerializable {
    public data class Leaf(
        val leafNode: LeafNode,
    ) : TreeNode() {
        override fun encodeTls(writer: TlsWriter) {
            writer.putUint8(NODE_TYPE_LEAF)
            leafNode.encodeTls(writer)
        }
    }

    public data class Parent(
        val parentNode: ParentNode,
    ) : TreeNode() {
        override fun encodeTls(writer: TlsWriter) {
            writer.putUint8(NODE_TYPE_PARENT)
            parentNode.encodeTls(writer)
        }
    }

    public companion object {
        public const val NODE_TYPE_LEAF: Int = 1
        public const val NODE_TYPE_PARENT: Int = 2

        public fun decodeTls(reader: TlsReader): TreeNode {
            val nodeType = reader.readUint8()
            return when (nodeType) {
                NODE_TYPE_LEAF -> Leaf(LeafNode.decodeTls(reader))
                NODE_TYPE_PARENT -> Parent(ParentNode.decodeTls(reader))
                else -> throw IllegalArgumentException("Unknown node type: $nodeType")
            }
        }
    }
}

/** UpdatePath node: public key + encrypted path secrets for copath nodes */
public data class UpdatePathNode(
    val encryptionKey: ByteArray,
    val encryptedPathSecret: List<com.vitorpamplona.mls.crypto.HpkeCiphertext>,
) : TlsSerializable {
    override fun encodeTls(writer: TlsWriter) {
        writer.putOpaqueVarInt(encryptionKey)
        writer.putVectorVarInt(encryptedPathSecret)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is UpdatePathNode) return false
        return encryptionKey.contentEquals(other.encryptionKey) && encryptedPathSecret == other.encryptedPathSecret
    }

    override fun hashCode(): Int {
        var result = encryptionKey.contentHashCode()
        result = 31 * result + encryptedPathSecret.hashCode()
        return result
    }

    public companion object {
        public fun decodeTls(reader: TlsReader): UpdatePathNode =
            UpdatePathNode(
                encryptionKey = reader.readOpaqueVarInt(),
                encryptedPathSecret =
                    reader.readVectorVarInt {
                        com.vitorpamplona.mls.crypto.HpkeCiphertext
                            .decodeTls(it)
                    },
            )
    }
}
