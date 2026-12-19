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
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.toHexKey
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * [RatchetTree] caches each node's tree hash and drops it when the subtree changes. After every
 * one of a long run of random tree operations, each node's cached hash, the root hash and
 * [RatchetTree.originalTreeHash] must equal the hash computed from scratch, by a plain RFC 9420
 * §7.9 recursion here and by a fresh copy of the tree that has cached nothing.
 */
class TreeHashCacheTest {
    private val suites = listOf(MlsCipherSuite.DEFAULT, MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44)

    private fun leaf(random: Random): LeafNode =
        LeafNode(
            encryptionKey = random.nextBytes(32),
            signatureKey = random.nextBytes(32),
            credential = Credential.Basic(random.nextBytes(8)),
            capabilities = Capabilities(),
            leafNodeSource = LeafNodeSource.COMMIT,
            lifetime = null,
            parentHash = random.nextBytes(32),
            extensions = emptyList(),
            signature = random.nextBytes(64),
        )

    /** Some of the leaves under [node] (sometimes one outside it, as a hostile tree might list). */
    private fun unmerged(
        random: Random,
        tree: RatchetTree,
        node: Int,
    ): List<Int> {
        val span = (1 shl BinaryTree.level(node)) - 1
        val under = ((node - span)..(node + span) step 2).map { it / 2 }.filter { it < tree.leafCount }
        val picked = under.filter { random.nextInt(4) == 0 }
        return if (random.nextInt(10) == 0 && tree.leafCount > 0) picked + random.nextInt(tree.leafCount) else picked
    }

    /** RFC 9420 §7.9 tree hash with [excluded] leaves blank, computed with no cache at all. */
    private fun referenceHash(
        tree: RatchetTree,
        node: Int,
        suite: MlsCipherSuite,
        excluded: Set<Int> = emptySet(),
    ): ByteArray {
        val w = TlsWriter()
        if (BinaryTree.isLeaf(node)) {
            w.putUint8(1)
            w.putUint32((node / 2).toLong())
            val leaf = (tree.getNode(node) as TreeNode.Leaf?)?.takeIf { node / 2 !in excluded }
            if (leaf == null) {
                w.putUint8(0)
            } else {
                w.putUint8(1)
                leaf.leafNode.encodeTls(w)
            }
        } else {
            w.putUint8(2)
            val parent = (tree.getNode(node) as TreeNode.Parent?)?.parentNode
            if (parent == null) {
                w.putUint8(0)
            } else {
                w.putUint8(1)
                parent.copy(unmergedLeaves = parent.unmergedLeaves.filterNot { it in excluded }).encodeTls(w)
            }
            w.putOpaqueVarInt(referenceHash(tree, BinaryTree.left(node), suite, excluded))
            w.putOpaqueVarInt(referenceHash(tree, BinaryTree.right(node), suite, excluded))
        }
        return suite.hash(w.toByteArray())
    }

    private fun freshCopy(tree: RatchetTree): RatchetTree {
        val w = TlsWriter()
        tree.encodeTls(w)
        return RatchetTree.decodeTls(TlsReader(w.toByteArray()))
    }

    private fun check(
        tree: RatchetTree,
        random: Random,
        at: String,
    ) {
        if (tree.leafCount == 0) return
        val copy = freshCopy(tree)
        for (suite in suites.shuffled(random)) {
            assertEquals(referenceHash(tree, BinaryTree.root(tree.leafCount), suite).toHexKey(), tree.treeHash(suite).toHexKey(), "$at: root, ${suite.id}")
            assertEquals(copy.treeHashWithLeafCount(tree.leafCount, suite).toHexKey(), tree.treeHash(suite).toHexKey(), "$at: root vs a fresh copy, ${suite.id}")
            for (node in 0 until BinaryTree.nodeCount(tree.leafCount)) {
                if (random.nextInt(3) != 0) continue
                assertEquals(referenceHash(tree, node, suite).toHexKey(), tree.treeHashNode(node, suite).toHexKey(), "$at: node $node, ${suite.id}")
                val excluded = (0 until tree.leafCount).filter { random.nextInt(5) == 0 }.toSet()
                assertEquals(referenceHash(tree, node, suite, excluded).toHexKey(), tree.originalTreeHash(node, excluded, suite).toHexKey(), "$at: original hash of node $node without $excluded, ${suite.id}")
            }
        }
    }

    @Test
    fun cachedHashesMatchFromScratchAfterRandomOperations() {
        for (seed in 0 until 6) {
            val random = Random(seed)
            val tree = RatchetTree()
            var snapshot: RatchetTree.Snapshot? = null
            repeat(400) { step ->
                val leafCount = tree.leafCount
                val op = if (leafCount < 2) 0 else random.nextInt(9)
                val at = "seed $seed step $step op $op"
                when (op) {
                    0 -> {
                        tree.addLeaf(leaf(random))
                    }

                    1 -> {
                        (0 until leafCount).filter { tree.getLeaf(it) != null }.randomOrNull(random)?.let { tree.removeLeaf(it) }
                    }

                    2 -> {
                        (0 until leafCount).filter { tree.getLeaf(it) != null }.randomOrNull(random)?.let { tree.updateLeaf(it, leaf(random)) }
                    }

                    3 -> {
                        // A parent set, re-set (unmerged leaves change) or blanked.
                        val parents = (0 until BinaryTree.nodeCount(leafCount)).filter { BinaryTree.isParent(it) }
                        if (parents.isNotEmpty()) {
                            val p = parents.random(random)
                            tree.setParent(p, if (random.nextInt(4) == 0) null else ParentNode(random.nextBytes(32), random.nextBytes(32), unmerged(random, tree, p)))
                        }
                    }

                    4 -> {
                        // A committer's path: blank its direct path, set its filtered one, chain the parent hashes.
                        val committer = (0 until leafCount).filter { tree.getLeaf(it) != null }.randomOrNull(random)
                        if (committer != null) {
                            val suite = suites.random(random)
                            val keys = tree.filteredDirectPath(committer).first.map { random.nextBytes(32) }
                            val parentHash = TreeKem.mergePathKeys(tree, committer, keys, suite)
                            tree.setLeaf(committer, leaf(random).copy(parentHash = parentHash))
                        }
                    }

                    5 -> {
                        // A leaf set or blanked in place, without the parent changes of an add or remove.
                        val i = random.nextInt(leafCount + 1)
                        tree.setLeaf(i, if (random.nextInt(3) == 0) null else leaf(random))
                    }

                    6 -> {
                        snapshot = tree.snapshot()
                    }

                    7 -> {
                        snapshot?.let { tree.restoreFrom(it) }
                    }

                    8 -> {
                        // Many additions in a row, so the tree grows a level.
                        repeat(random.nextInt(1, 5)) { tree.addLeaf(leaf(random)) }
                    }
                }
                check(tree, random, at)
            }
        }
    }
}
