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

import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.messages.CommitResult
import com.vitorpamplona.mls.tree.BinaryTree
import com.vitorpamplona.mls.tree.RatchetTree
import com.vitorpamplona.mls.tree.TreeKem
import com.vitorpamplona.mls.tree.TreeNode
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue

/**
 * The direct-path private keys a member keeps (RFC 9420 §7.5: replaced key material is
 * deleted) are exactly the ones whose public half the tree holds, through commits, removals,
 * additions, signing-key rotations and restores, on both suites. The group remembers each key's
 * public half in memory to prune without re-deriving it; a restore starts without them.
 */
class PathKeyPruningTest {
    private fun checkKeys(
        group: MlsGroup,
        suite: MlsCipherSuite,
        at: String,
    ) {
        val state = group.saveState()
        val tree = RatchetTree.decodeTls(TlsReader(state.treeBytes))
        for ((node, key) in state.pathPrivateKeys) {
            assertTrue(TreeKem.holdsKeyFor(tree, node, key, suite), "$at: leaf ${group.leafIndex} keeps a stale key for node $node")
        }
        // Every populated parent above us that does not list us as unmerged was set by a commit
        // we processed (or joined at), so we hold its key.
        for (node in BinaryTree.directPath(group.leafIndex, group.view().leafCount)) {
            val parent = (tree.getNode(node) as? TreeNode.Parent)?.parentNode ?: continue
            if (group.leafIndex in parent.unmergedLeaves) continue
            assertTrue(node in state.pathPrivateKeys, "$at: leaf ${group.leafIndex} lost its key for node $node")
        }
    }

    private fun run(
        suite: MlsCipherSuite,
        seed: Int,
    ) {
        val random = Random(seed)
        var counter = 0

        fun kp() = MlsGroup.createKeyPackage("m${counter++}".encodeToByteArray(), suite)
        val creator = MlsGroup.create("creator".encodeToByteArray(), cipherSuite = suite)
        val bundles = (0 until 5).map { kp() }
        val add = creator.addMembers(bundles.map { it.keyPackage.toTlsBytes() })
        val members = (listOf(creator) + bundles.map { MlsGroup.processWelcome(add.welcomeBytes!!, it) }).toMutableList()

        fun deliver(
            from: MlsGroup,
            result: CommitResult,
        ) {
            for (m in members) if (m !== from) m.processFramedCommit(result.framedCommitBytes)
        }

        repeat(30) { step ->
            val committer = members.random(random)
            when (random.nextInt(5)) {
                0 -> {
                    deliver(committer, committer.commit())
                }

                1 -> {
                    if (members.size > 3) {
                        val target = members.filter { it !== committer }.random(random)
                        deliver(committer, committer.removeMember(target.leafIndex))
                        members.remove(target)
                    }
                }

                2 -> {
                    val bundle = kp()
                    val result = committer.addMembers(listOf(bundle.keyPackage.toTlsBytes()))
                    deliver(committer, result)
                    members.add(MlsGroup.processWelcome(result.welcomeBytes!!, bundle))
                }

                3 -> {
                    val rotating = members.filter { it !== committer }.random(random)
                    val message = rotating.proposalMessage(rotating.proposeSigningKeyRotation(), WireFormat.PRIVATE_MESSAGE)
                    for (m in members) m.processMessage(message)
                    deliver(committer, committer.commit())
                }

                4 -> {
                    // A restored member starts with no public halves remembered; someone else's
                    // commit then prunes the keys it still holds below the committer's path.
                    val restored = members.filter { it !== committer }.random(random)
                    members[members.indexOf(restored)] = MlsGroup.restore(MlsGroupState.decodeTls(restored.saveState().encodeTls()))
                    deliver(committer, committer.commit())
                }
            }
            for (m in members) {
                assertContentEquals(members.first().epochAuthenticator, m.epochAuthenticator, "suite ${suite.id} seed $seed step $step: epochs diverged")
                checkKeys(m, suite, "suite ${suite.id} seed $seed step $step")
            }
        }
    }

    @Test
    fun keptPathKeysAreExactlyTheTreesOnBothSuites() {
        for (suite in listOf(MlsCipherSuite.DEFAULT, MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44)) {
            for (seed in 0 until 2) run(suite, seed)
        }
    }
}
