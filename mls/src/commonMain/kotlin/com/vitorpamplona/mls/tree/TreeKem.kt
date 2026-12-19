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

import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.messages.UpdatePath

/**
 * TreeKEM (RFC 9420 §7.4–7.6, §7.9) over a [RatchetTree].
 *
 * Everything here walks the sender's FILTERED direct path: the parents
 * whose copath child has a non-empty resolution. One path secret is derived
 * per filtered node (§7.4), the UpdatePath carries one node per filtered
 * node (§7.6), and the parent-hash chain links filtered nodes (§7.9.2). A
 * level that is filtered out takes no part in any of the three, which is
 * what lets two implementations agree whenever a subtree is blank.
 */
public object TreeKem {
    /** Fresh key material for a committer's direct path. */
    public class GeneratedPath(
        /** The sender's filtered direct path, leaf-ward first. */
        public val filteredPath: List<Int>,
        /** path_secret[i] for filteredPath[i]. */
        public val pathSecrets: List<ByteArray>,
        /** HPKE key pairs for filteredPath[i]: (private, public). */
        public val nodeKeys: List<Pair<ByteArray, ByteArray>>,
        public val commitSecret: ByteArray,
    ) {
        public fun privateKeysByNode(): Map<Int, ByteArray> = filteredPath.zip(nodeKeys).associate { (node, kp) -> node to kp.first }

        /** The path secret a joiner at [leafIndex] needs: the one at its lowest common ancestor with the sender. */
        public fun pathSecretFor(
            tree: RatchetTree,
            senderLeafIndex: Int,
            leafIndex: Int,
        ): ByteArray? {
            val i = filteredPath.indexOfFirst { isInSubtree(copathChild(it, senderLeafIndex), BinaryTree.leafToNode(leafIndex)) }
            return if (i >= 0) pathSecrets[i] else null
        }
    }

    /** Recovered path secrets after decrypting someone else's UpdatePath. */
    public class DecryptedPath(
        /** The filtered-path nodes whose private keys we now hold, with those keys. */
        public val nodePrivateKeys: Map<Int, ByteArray>,
        public val commitSecret: ByteArray,
    )

    @Deprecated(
        "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
        ReplaceWith("nodeKeyPair(pathSecret, suite = MlsCipherSuite.DEFAULT)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
    )
    public fun nodeKeyPair(pathSecret: ByteArray): Pair<ByteArray, ByteArray> = nodeKeyPair(pathSecret, MlsCipherSuite.DEFAULT)

    public fun nodeKeyPair(
        pathSecret: ByteArray,
        suite: MlsCipherSuite,
    ): Pair<ByteArray, ByteArray> {
        val nodeSecret = suite.deriveSecret(pathSecret, "node")
        val kp = suite.deriveHpkeKeyPair(nodeSecret).also { nodeSecret.fill(0) }
        return kp.privateKey to kp.publicKey
    }

    @Deprecated(
        "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
        ReplaceWith("nextPathSecret(pathSecret, suite = MlsCipherSuite.DEFAULT)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
    )
    public fun nextPathSecret(pathSecret: ByteArray): ByteArray = nextPathSecret(pathSecret, MlsCipherSuite.DEFAULT)

    public fun nextPathSecret(
        pathSecret: ByteArray,
        suite: MlsCipherSuite,
    ): ByteArray = suite.deriveSecret(pathSecret, "path")

    /** The child of [parentNode] that does NOT contain [leafIndex]: the copath node at that level. */
    public fun copathChild(
        parentNode: Int,
        leafIndex: Int,
    ): Int = if (BinaryTree.leafToNode(leafIndex) < parentNode) BinaryTree.right(parentNode) else BinaryTree.left(parentNode)

    /** Whether [nodeIndex] is [subtreeRoot] or one of its descendants. */
    public fun isInSubtree(
        subtreeRoot: Int,
        nodeIndex: Int,
    ): Boolean {
        val span = (1 shl BinaryTree.level(subtreeRoot)) - 1
        return nodeIndex in (subtreeRoot - span)..(subtreeRoot + span)
    }

    @Deprecated(
        "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
        ReplaceWith("generate(tree, senderLeafIndex, firstPathSecret, suite = MlsCipherSuite.DEFAULT)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
    )
    public fun generate(
        tree: RatchetTree,
        senderLeafIndex: Int,
        firstPathSecret: ByteArray = MlsCipherSuite.DEFAULT.randomBytes(MlsCipherSuite.DEFAULT.hashLength),
    ): GeneratedPath = generate(tree, senderLeafIndex, firstPathSecret, MlsCipherSuite.DEFAULT)

    /**
     * Derive the path secrets and node keys for [senderLeafIndex]'s filtered
     * direct path from `path_secret[0]` (RFC 9420 §7.4): [firstPathSecret],
     * or `Nh` random bytes when null.
     *
     * With an empty filtered path (the sender is alone) the commit secret is
     * the starting secret itself, which is what openmls derives.
     */
    public fun generate(
        tree: RatchetTree,
        senderLeafIndex: Int,
        firstPathSecret: ByteArray? = null,
        suite: MlsCipherSuite,
    ): GeneratedPath {
        val first = firstPathSecret ?: suite.randomBytes(suite.hashLength)
        val (filtered, _) = tree.filteredDirectPath(senderLeafIndex)
        val secrets = mutableListOf<ByteArray>()
        var secret = first
        for (i in filtered.indices) {
            if (i > 0) secret = nextPathSecret(secret, suite)
            secrets.add(secret)
        }
        val commitSecret = if (secrets.isEmpty()) first else nextPathSecret(secrets.last(), suite)
        return GeneratedPath(filtered, secrets, secrets.map { nodeKeyPair(it, suite) }, commitSecret)
    }

    @Deprecated(
        "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
        ReplaceWith("mergePathKeys(tree, senderLeafIndex, publicKeys, suite = MlsCipherSuite.DEFAULT)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
    )
    public fun mergePathKeys(
        tree: RatchetTree,
        senderLeafIndex: Int,
        publicKeys: List<ByteArray>,
    ): ByteArray = mergePathKeys(tree, senderLeafIndex, publicKeys, MlsCipherSuite.DEFAULT)

    /**
     * Merge a sender's new path public keys into the tree (RFC 9420 §7.5):
     * blank the sender's whole direct path, then set each filtered node's
     * key with no unmerged leaves, and compute the parent-hash chain.
     *
     * Leaves the sender's leaf as it is: the caller sets it, because the
     * sender signs its new leaf over the parent hash this returns.
     *
     * @return the parent_hash the sender's leaf must carry.
     */
    public fun mergePathKeys(
        tree: RatchetTree,
        senderLeafIndex: Int,
        publicKeys: List<ByteArray>,
        suite: MlsCipherSuite,
    ): ByteArray {
        val (filtered, _) = tree.filteredDirectPath(senderLeafIndex)
        require(publicKeys.size == filtered.size) {
            "UpdatePath node count (${publicKeys.size}) doesn't match filtered direct path length (${filtered.size})"
        }
        for (node in BinaryTree.directPath(senderLeafIndex, tree.leafCount)) tree.setParent(node, null)
        for ((i, node) in filtered.withIndex()) {
            tree.setParent(node, ParentNode(publicKeys[i], ByteArray(0), emptyList()))
        }
        // Root-ward first: each node's parent_hash covers the node above it.
        var aboveHash = ByteArray(0)
        for (i in filtered.indices.reversed()) {
            val node = filtered[i]
            val parent = (tree.getNode(node) as TreeNode.Parent).parentNode
            tree.setParent(node, parent.copy(parentHash = aboveHash))
            aboveHash = parentHashOf(tree, node, senderLeafIndex, suite)
        }
        return aboveHash
    }

    /**
     * ParentHash(P) as seen from the child on [senderLeafIndex]'s side:
     * Hash(ParentHashInput(P.encryption_key, P.parent_hash, tree_hash(sibling))).
     * The sibling is untouched by the path, so its current hash is the original one.
     */
    private fun parentHashOf(
        tree: RatchetTree,
        parentNode: Int,
        senderLeafIndex: Int,
        suite: MlsCipherSuite,
    ): ByteArray {
        val parent = (tree.getNode(parentNode) as TreeNode.Parent).parentNode
        val siblingHash = tree.treeHashNode(copathChild(parentNode, senderLeafIndex), suite)
        return suite.hash(encodeParentHashInput(parent.encryptionKey, parent.parentHash, siblingHash))
    }

    public fun encodeParentHashInput(
        encryptionKey: ByteArray,
        parentHash: ByteArray,
        originalSiblingTreeHash: ByteArray,
    ): ByteArray {
        val w =
            com.vitorpamplona.mls.codec
                .TlsWriter()
        w.putOpaqueVarInt(encryptionKey)
        w.putOpaqueVarInt(parentHash)
        w.putOpaqueVarInt(originalSiblingTreeHash)
        return w.toByteArray()
    }

    /**
     * The copath resolution each UpdatePath node is encrypted to, with the
     * leaves added by the same commit removed (RFC 9420 §7.5).
     */
    public fun copathResolutions(
        tree: RatchetTree,
        senderLeafIndex: Int,
        excludedLeaves: Set<Int>,
    ): List<List<Int>> {
        val (_, filteredCopath) = tree.filteredDirectPath(senderLeafIndex)
        return filteredCopath.map { copath ->
            tree.resolution(copath).filterNot { BinaryTree.isLeaf(it) && BinaryTree.nodeToLeaf(it) in excludedLeaves }
        }
    }

    @Deprecated(
        "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
        ReplaceWith("encryptPathSecrets(tree, senderLeafIndex, generated, excludedLeaves, groupContext, suite = MlsCipherSuite.DEFAULT)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
    )
    public fun encryptPathSecrets(
        tree: RatchetTree,
        senderLeafIndex: Int,
        generated: GeneratedPath,
        excludedLeaves: Set<Int>,
        groupContext: ByteArray,
    ): List<UpdatePathNode> = encryptPathSecrets(tree, senderLeafIndex, generated, excludedLeaves, groupContext, MlsCipherSuite.DEFAULT)

    /** HPKE-encrypt each path secret to its copath resolution under [groupContext] (§7.6). */
    public fun encryptPathSecrets(
        tree: RatchetTree,
        senderLeafIndex: Int,
        generated: GeneratedPath,
        excludedLeaves: Set<Int>,
        groupContext: ByteArray,
        suite: MlsCipherSuite,
    ): List<UpdatePathNode> {
        val resolutions = copathResolutions(tree, senderLeafIndex, excludedLeaves)
        return generated.filteredPath.indices.map { i ->
            UpdatePathNode(
                encryptionKey = generated.nodeKeys[i].second,
                encryptedPathSecret =
                    resolutions[i].map { resNode ->
                        suite.encryptWithLabel(nodePublicKey(tree, resNode), "UpdatePathNode", groupContext, generated.pathSecrets[i])
                    },
            )
        }
    }

    private fun nodePublicKey(
        tree: RatchetTree,
        nodeIndex: Int,
    ): ByteArray =
        when (val node = requireNotNull(tree.getNode(nodeIndex)) { "resolution node $nodeIndex is blank" }) {
            is TreeNode.Leaf -> node.leafNode.encryptionKey
            is TreeNode.Parent -> node.parentNode.encryptionKey
        }

    @Deprecated(
        "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
        ReplaceWith("decryptPathSecrets(tree, senderLeafIndex, myLeafIndex, updatePath, excludedLeaves, groupContext, MlsCipherSuite.DEFAULT, privateKeyFor)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
    )
    public fun decryptPathSecrets(
        tree: RatchetTree,
        senderLeafIndex: Int,
        myLeafIndex: Int,
        updatePath: UpdatePath,
        excludedLeaves: Set<Int>,
        groupContext: ByteArray,
        privateKeyFor: (Int) -> ByteArray?,
    ): DecryptedPath = decryptPathSecrets(tree, senderLeafIndex, myLeafIndex, updatePath, excludedLeaves, groupContext, MlsCipherSuite.DEFAULT, privateKeyFor)

    /**
     * Decrypt the path secret addressed to [myLeafIndex] in [updatePath] and
     * derive the rest of the chain (RFC 9420 §7.5, "decrypts the path secrets").
     *
     * Call on the tree AFTER [mergePathKeys]; [privateKeyFor] returns our private
     * key for a node in the resolution, or null when we hold none. Verifies that
     * every public key derived from the recovered secrets equals the one the
     * sender published (step 6), so a sender cannot hand different members
     * secrets that disagree with the tree.
     */
    public fun decryptPathSecrets(
        tree: RatchetTree,
        senderLeafIndex: Int,
        myLeafIndex: Int,
        updatePath: UpdatePath,
        excludedLeaves: Set<Int>,
        groupContext: ByteArray,
        suite: MlsCipherSuite,
        privateKeyFor: (Int) -> ByteArray?,
    ): DecryptedPath {
        val (filtered, _) = tree.filteredDirectPath(senderLeafIndex)
        val resolutions = copathResolutions(tree, senderLeafIndex, excludedLeaves)
        require(updatePath.nodes.size == filtered.size) {
            "UpdatePath node count (${updatePath.nodes.size}) doesn't match filtered direct path length (${filtered.size})"
        }
        for (i in filtered.indices) {
            require(updatePath.nodes[i].encryptedPathSecret.size == resolutions[i].size) {
                "UpdatePath node $i carries ${updatePath.nodes[i].encryptedPathSecret.size} ciphertexts for a resolution of ${resolutions[i].size}"
            }
        }

        val myNode = BinaryTree.leafToNode(myLeafIndex)
        val ancestor = filtered.indexOfFirst { isInSubtree(copathChild(it, senderLeafIndex), myNode) }
        check(ancestor >= 0) { "No node of the sender's filtered direct path covers leaf $myLeafIndex" }

        val slot = resolutions[ancestor].indexOfFirst { privateKeyFor(it) != null }
        check(slot >= 0) {
            "UpdatePath at common ancestor ${filtered[ancestor]} carries no ciphertext for a key we hold " +
                "(my_leaf=$myLeafIndex, resolution=${resolutions[ancestor]})"
        }
        val ct = updatePath.nodes[ancestor].encryptedPathSecret[slot]
        var secret =
            suite.decryptWithLabel(
                privateKeyFor(resolutions[ancestor][slot])!!,
                "UpdatePathNode",
                groupContext,
                ct.kemOutput,
                ct.ciphertext,
            )

        val keys = mutableMapOf<Int, ByteArray>()
        try {
            for (i in ancestor until filtered.size) {
                if (i > ancestor) secret = nextPathSecret(secret, suite).also { secret.fill(0) }
                val (priv, pub) = nodeKeyPair(secret, suite)
                require(pub.contentEquals(updatePath.nodes[i].encryptionKey)) {
                    "UpdatePath public key at node ${filtered[i]} does not match the key derived from its path secret"
                }
                keys[filtered[i]] = priv
            }
            return DecryptedPath(keys, nextPathSecret(secret, suite))
        } finally {
            // Path secrets are spent once their keys exist (RFC 9420 §16.6).
            secret.fill(0)
        }
    }

    @Deprecated(
        "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
        ReplaceWith("keysFromWelcomePathSecret(tree, senderLeafIndex, myLeafIndex, pathSecret, suite = MlsCipherSuite.DEFAULT)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
    )
    public fun keysFromWelcomePathSecret(
        tree: RatchetTree,
        senderLeafIndex: Int,
        myLeafIndex: Int,
        pathSecret: ByteArray,
    ): Map<Int, ByteArray> = keysFromWelcomePathSecret(tree, senderLeafIndex, myLeafIndex, pathSecret, MlsCipherSuite.DEFAULT)

    /**
     * Derive our keys from a path secret handed over in a Welcome: [pathSecret]
     * belongs to the lowest common ancestor of our leaf and [senderLeafIndex]'s,
     * and ratchets up the sender's filtered path. Each derived public key must
     * match the tree (RFC 9420 §12.4.3.1).
     */
    public fun keysFromWelcomePathSecret(
        tree: RatchetTree,
        senderLeafIndex: Int,
        myLeafIndex: Int,
        pathSecret: ByteArray,
        suite: MlsCipherSuite,
    ): Map<Int, ByteArray> {
        val (filtered, _) = tree.filteredDirectPath(senderLeafIndex)
        val myNode = BinaryTree.leafToNode(myLeafIndex)
        val ancestor = filtered.indexOfFirst { isInSubtree(copathChild(it, senderLeafIndex), myNode) }
        require(ancestor >= 0) { "The Welcome's path_secret has no common ancestor on the committer's filtered path" }
        var secret = pathSecret
        val keys = mutableMapOf<Int, ByteArray>()
        for (i in ancestor until filtered.size) {
            if (i > ancestor) secret = nextPathSecret(secret, suite).also { if (secret !== pathSecret) secret.fill(0) }
            val (priv, pub) = nodeKeyPair(secret, suite)
            val treeKey = (tree.getNode(filtered[i]) as? TreeNode.Parent)?.parentNode?.encryptionKey
            require(treeKey != null && treeKey.contentEquals(pub)) {
                "Welcome path_secret derives a key that is not the tree's at node ${filtered[i]}"
            }
            keys[filtered[i]] = priv
        }
        if (secret !== pathSecret) secret.fill(0)
        return keys
    }

    @Deprecated(
        "Pass the group's MlsCipherSuite: this overload is 0x0001's whatever the group's suite.",
        ReplaceWith("holdsKeyFor(tree, nodeIndex, privateKey, suite = MlsCipherSuite.DEFAULT)", "com.vitorpamplona.mls.crypto.MlsCipherSuite"),
    )
    public fun holdsKeyFor(
        tree: RatchetTree,
        nodeIndex: Int,
        privateKey: ByteArray,
    ): Boolean = holdsKeyFor(tree, nodeIndex, privateKey, MlsCipherSuite.DEFAULT)

    /** Whether [privateKey] is the private half of the key currently at [nodeIndex]. */
    public fun holdsKeyFor(
        tree: RatchetTree,
        nodeIndex: Int,
        privateKey: ByteArray,
        suite: MlsCipherSuite,
    ): Boolean {
        val pub = (tree.getNode(nodeIndex) as? TreeNode.Parent)?.parentNode?.encryptionKey ?: return false
        if (privateKey.size != suite.kemPrivateKeyLength) return false
        return suite.hpkePublicKey(privateKey).contentEquals(pub)
    }
}
