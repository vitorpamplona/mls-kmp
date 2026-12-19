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
import com.vitorpamplona.mls.framing.Framing
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.messages.Proposal
import com.vitorpamplona.mls.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * A pending proposal hashes its ProposalRef once per suite: the group looks pending proposals up
 * by reference for every proposal a commit names, which re-hashed every pending proposal per
 * lookup on suites other than `0x0001`.
 */
class ProposalRefCacheTest {
    private val suites = listOf(MlsCipherSuite.DEFAULT, MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44)

    @Test
    fun refIsTheSuitesHashAndCallersGetCopies() {
        val content = ByteArray(300) { it.toByte() }
        val pending = PendingProposal(Proposal.Remove(1), 0, content)
        for (suite in suites + suites) {
            val ref = pending.proposalRef(suite)!!
            assertContentEquals(Framing.proposalRef(content, suite), ref, "suite ${suite.id}")
            assertEquals(suite.hashLength, ref.size)
            ref.fill(0)
            assertContentEquals(Framing.proposalRef(content, suite), pending.proposalRef(suite), "a caller's change to the copy stays out of the cache")
        }
        assertNull(PendingProposal(Proposal.Remove(1), 0).proposalRef(suites[1]))
    }

    @Test
    fun manyProposalsByReferenceOnBothSuites() {
        for (suite in suites) {
            val alice = MlsGroup.create("alice".encodeToByteArray(), cipherSuite = suite)
            val b = MlsGroup.createKeyPackage("bob".encodeToByteArray(), suite)
            val bob = MlsGroup.processWelcome(alice.addMember(b.keyPackage.toTlsBytes()).welcomeBytes!!, b)
            val joiners = (0 until 12).map { MlsGroup.createKeyPackage("j$it".encodeToByteArray(), suite) }
            val refs =
                joiners.mapIndexed { i, kp ->
                    val public = i % 2 == 0
                    val message = bob.proposalMessage(bob.proposeAdd(kp.keyPackage.toTlsBytes()), if (public) WireFormat.PUBLIC_MESSAGE else WireFormat.PRIVATE_MESSAGE)
                    val staged = alice.processMessage(message) as ProcessedMessage.StagedProposal
                    assertEquals(suite.hashLength, staged.proposalRef.size)
                    if (public) {
                        // Delivered twice, it stages once under the same reference.
                        val again = alice.processMessage(message) as ProcessedMessage.StagedProposal
                        assertContentEquals(staged.proposalRef, again.proposalRef)
                    }
                    staged.proposalRef.toHexKey()
                }
            assertEquals(refs.size, refs.toSet().size)
            assertEquals(joiners.size, alice.pendingProposalsSnapshot().size)
            val commit = alice.commit()
            bob.processFramedCommit(commit.framedCommitBytes)
            assertEquals(alice.epoch, bob.epoch)
            assertContentEquals(alice.epochAuthenticator, bob.epochAuthenticator)
            assertEquals(14, alice.currentMemberIdentities().size)
            val carol = MlsGroup.processWelcome(commit.welcomeBytes!!, joiners[5])
            assertEquals("hi", carol.decrypt(bob.encrypt("hi".encodeToByteArray())).content.decodeToString())
        }
    }
}
