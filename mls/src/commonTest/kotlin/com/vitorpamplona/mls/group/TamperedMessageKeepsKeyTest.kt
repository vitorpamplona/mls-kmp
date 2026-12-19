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
import com.vitorpamplona.mls.framing.WireFormat
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertNull

/**
 * A PrivateMessage that fails to open, a copy tampered with in transit, must not use up the
 * generation key of the genuine message: the reader still opens the real one afterwards.
 */
class TamperedMessageKeepsKeyTest {
    private val suites =
        listOf(
            MlsCipherSuite.DEFAULT,
            MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        )

    private fun pair(suite: MlsCipherSuite): Pair<MlsGroup, MlsGroup> {
        val alice = MlsGroup.create("alice".encodeToByteArray(), cipherSuite = suite)
        val b = MlsGroup.createKeyPackage("bob".encodeToByteArray(), suite)
        val add = alice.addMembers(listOf(b.keyPackage.toTlsBytes()))
        return alice to MlsGroup.processWelcome(add.welcomeBytes!!, b)
    }

    private fun ByteArray.flip(at: Int) = copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }

    @Test
    fun aTamperedApplicationMessageLeavesTheGenuineOneReadable() {
        for (suite in suites) {
            val (alice, bob) = pair(suite)
            val honest = alice.encrypt("hello".encodeToByteArray())
            for (at in listOf(honest.size - 1, honest.size - 20)) {
                assertNull(bob.decryptOrNull(honest.flip(at)), "suite ${suite.id}: a flipped byte at $at")
            }
            assertEquals("hello", bob.decrypt(honest).content.decodeToString(), "suite ${suite.id}: the genuine message")
            assertFails("suite ${suite.id}: and only once") { bob.decrypt(honest) }
        }
    }

    @Test
    fun aTamperedMessageDoesNotEatSkippedKeys() {
        for (suite in suites) {
            val (alice, bob) = pair(suite)
            val first = alice.encrypt("first".encodeToByteArray())
            val second = alice.encrypt("second".encodeToByteArray())
            // The tampered later generation would have fast-forwarded past the first one.
            assertNull(bob.decryptOrNull(second.flip(second.size - 1)))
            assertEquals("first", bob.decrypt(first).content.decodeToString(), "suite ${suite.id}")
            assertEquals("second", bob.decrypt(second).content.decodeToString(), "suite ${suite.id}")
        }
    }

    @Test
    fun aTamperedOwnEchoLeavesTheSentKey() {
        for (suite in suites) {
            val (alice, _) = pair(suite)
            val sent = alice.encrypt("mine".encodeToByteArray())
            assertNull(alice.decryptOrNull(sent.flip(sent.size - 1)), "suite ${suite.id}")
            assertEquals("mine", alice.decrypt(sent).content.decodeToString(), "suite ${suite.id}")
        }
    }

    @Test
    fun aTamperedProposalLeavesTheHandshakeKey() {
        for (suite in suites) {
            val (alice, bob) = pair(suite)
            val proposal = alice.proposalMessage(alice.proposeSigningKeyRotation(), WireFormat.PRIVATE_MESSAGE)
            assertFails("suite ${suite.id}: tampered") { bob.processMessage(proposal.flip(proposal.size - 1)) }
            assertIs<ProcessedMessage.StagedProposal>(bob.processMessage(proposal), "suite ${suite.id}")
        }
    }
}
