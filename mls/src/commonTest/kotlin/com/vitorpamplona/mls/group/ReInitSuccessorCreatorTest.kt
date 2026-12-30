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

import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.messages.Proposal
import com.vitorpamplona.mls.tree.Capabilities
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.mls.tree.LeafNodeSource
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * What a binding needs to run a ReInit whose new group's creator is named before the ReInit is
 * committed (Marmot's `0x8010`): a ReInit commit with no UpdatePath, a successor creator leaf of
 * the binding's choosing and a first commit without a path, a look at the successor before
 * joining it, and a signature with the member's own leaf key.
 */
class ReInitSuccessorCreatorTest {
    private val pq = MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44

    private fun pair(): Pair<MlsGroup, MlsGroup> {
        val alice = MlsGroup.create("alice".encodeToByteArray())
        val b0 = MlsGroup.createKeyPackage("bob".encodeToByteArray())
        val bob = MlsGroup.processWelcome(alice.addMember(b0.keyPackage.toTlsBytes()).welcomeBytes!!, b0)
        return alice to bob
    }

    @Test
    fun aReInitCommitCanGoWithoutAPath() {
        val (alice, bob) = pair()
        val aliceKeyBefore =
            bob
                .members()
                .first { it.first == alice.leafIndex }
                .second.encryptionKey
        alice.proposeReInit(newCipherSuite = pq)
        val commit = alice.commit(pathWhenOptional = false)
        bob.processFramedCommit(commit.framedCommitBytes)
        assertEquals(alice.epoch, bob.epoch)
        assertContentEquals(alice.epochAuthenticator, bob.epochAuthenticator)
        // No UpdatePath: the committer's leaf kept its encryption key.
        assertContentEquals(
            aliceKeyBefore,
            bob
                .members()
                .first { it.first == alice.leafIndex }
                .second.encryptionKey,
        )
        assertTrue(bob.reInitPending != null)
    }

    @Test
    fun aCommitThatNeedsAPathStillSendsOne() {
        val (alice, bob) = pair()
        val aliceKeyBefore =
            bob
                .members()
                .first { it.first == alice.leafIndex }
                .second.encryptionKey
        alice.proposeRemove(bob.leafIndex)
        alice.commit(pathWhenOptional = false)
        assertFalse(
            aliceKeyBefore.contentEquals(
                alice
                    .members()
                    .first { it.first == alice.leafIndex }
                    .second.encryptionKey,
            ),
        )
    }

    @Test
    fun theSuccessorCreatorIsTheOneTheCallerNamed() {
        val (alice, bob) = pair()
        val creatorKeys = pq.generateSignatureKeyPair()
        val marker = Extension(0xff01, "creator".encodeToByteArray())
        alice.proposeReInit(newCipherSuite = pq)
        alice.commit(pathWhenOptional = false).also { bob.processFramedCommit(it.framedCommitBytes) }

        val b1 = MlsGroup.createKeyPackage("bob".encodeToByteArray(), pq)
        val creator = MlsGroup.SuccessorCreator(creatorKeys, listOf(marker), Capabilities(ciphersuites = listOf(1, pq.id), extensions = listOf(0xff01)), pathWhenOptional = false)
        val successor = alice.reinit(listOf(b1.keyPackage.toTlsBytes()), includeRatchetTreeInWelcome = true, creator = creator)

        val staged = MlsGroup.stageSuccessorWelcome(successor.commit.welcomeBytes!!, b1, predecessor = bob)
        val creatorLeaf = staged.welcomer
        assertContentEquals(creatorKeys.publicKey, creatorLeaf.signatureKey)
        assertEquals(listOf(marker), creatorLeaf.extensions)
        // No path in the first commit either: the creator's leaf is still the one it was created with.
        assertEquals(LeafNodeSource.KEY_PACKAGE, creatorLeaf.leafNodeSource)
        assertEquals(2, staged.members().size)

        val bobNext = staged.join()
        assertEquals(successor.group.epoch, bobNext.epoch)
        assertContentEquals(successor.group.epochAuthenticator, bobNext.epochAuthenticator)
        val text = "after the upgrade"
        assertEquals(
            text,
            successor.group
                .decrypt(bobNext.encrypt(text.encodeToByteArray()))
                .content
                .decodeToString(),
        )
    }

    @Test
    fun aCreatorKeyOfTheWrongSuiteIsRefused() {
        val (alice, bob) = pair()
        alice.proposeReInit(newCipherSuite = pq)
        alice.commit().also { bob.processFramedCommit(it.framedCommitBytes) }
        val b1 = MlsGroup.createKeyPackage("bob".encodeToByteArray(), pq)
        val wrong = MlsGroup.SuccessorCreator(MlsCipherSuite.DEFAULT.generateSignatureKeyPair(), emptyList(), Capabilities(ciphersuites = listOf(1, pq.id)))
        assertFailsWith<IllegalArgumentException> { alice.reinit(listOf(b1.keyPackage.toTlsBytes()), true, wrong) }
    }

    @Test
    fun aLeafKeySignatureVerifiesUnderTheLeafsKey() {
        val (alice, bob) = pair()
        val content = "bound to my leaf".encodeToByteArray()
        val signature = bob.signWithOwnLeafKey("MarmotReInitLeafV1", content)
        val bobLeafKey =
            alice
                .members()
                .first { it.first == bob.leafIndex }
                .second.signatureKey
        assertTrue(MlsCipherSuite.DEFAULT.verifyWithLabel(bobLeafKey, "MarmotReInitLeafV1", content, signature))
        assertFalse(MlsCipherSuite.DEFAULT.verifyWithLabel(bobLeafKey, "OtherLabel", content, signature))
    }

    /** A policy that refuses a ReInit commit carrying an UpdatePath, as Marmot's does. */
    private object NoPathReInits : MlsGroupPolicy {
        override fun authorizeCommit(
            group: GroupView,
            proposals: List<PendingProposal>,
            committerLeafIndex: Int,
            hasUpdatePath: Boolean,
        ) {
            check(!(hasUpdatePath && proposals.any { it.proposal is Proposal.ReInit })) { "a ReInit commit carries no path" }
        }
    }

    @Test
    fun thePolicySeesWhetherACommitCarriesAPath() {
        val alice = MlsGroup.create("alice".encodeToByteArray(), policy = NoPathReInits)
        val b0 = MlsGroup.createKeyPackage("bob".encodeToByteArray())
        val bob = MlsGroup.processWelcome(alice.addMember(b0.keyPackage.toTlsBytes()).welcomeBytes!!, b0, policy = NoPathReInits)

        alice.proposeReInit(newCipherSuite = pq)
        // Locally, a ReInit commit with a path is refused before anything is sent.
        assertFailsWith<IllegalStateException> { alice.commit() }
        // A pathless one passes, here and at the receiver.
        bob.processFramedCommit(alice.commit(pathWhenOptional = false).framedCommitBytes)
        assertTrue(bob.reInitPending != null)
    }

    private class SeenViews : MlsGroupPolicy {
        val seen = mutableListOf<Pair<ByteArray, Long>>()

        override fun authorizeCommit(
            group: GroupView,
            proposals: List<PendingProposal>,
            committerLeafIndex: Int,
        ) {
            seen.add(group.groupId to group.epoch)
        }
    }

    @Test
    fun thePolicySeesTheGroupIdAndTheEpochBeforeTheCommit() {
        val policy = SeenViews()
        val alice = MlsGroup.create("alice".encodeToByteArray(), policy = policy)
        val b0 = MlsGroup.createKeyPackage("bob".encodeToByteArray())
        alice.addMember(b0.keyPackage.toTlsBytes())
        alice.commit()
        assertEquals(2, policy.seen.size)
        assertTrue(policy.seen.all { it.first.contentEquals(alice.groupId) })
        assertEquals(listOf(0L, 1L), policy.seen.map { it.second })
    }
}
