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
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** [MlsGroup.wipeResumptionPsks]: a retired predecessor keeps no resumption secret, saved or live. */
class WipeResumptionPsksTest {
    private val pq = MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44

    /** Alice and Bob after a few epochs and a committed ReInit, so every kind of resumption PSK is held. */
    private fun reinitialized(): Pair<MlsGroup, MlsGroup> {
        val alice = MlsGroup.create("alice".encodeToByteArray())
        val b0 = MlsGroup.createKeyPackage("bob".encodeToByteArray())
        val bob = MlsGroup.processWelcome(alice.addMember(b0.keyPackage.toTlsBytes()).welcomeBytes!!, b0)
        repeat(2) { bob.processFramedCommit(alice.commit().framedCommitBytes) }
        alice.proposeReInit(newCipherSuite = pq)
        bob.processFramedCommit(alice.commit().framedCommitBytes)
        return alice to bob
    }

    private fun contains(
        haystack: ByteArray,
        needle: ByteArray,
    ): Boolean = (0..haystack.size - needle.size).any { i -> needle.indices.all { haystack[i + it] == needle[it] } }

    @Test
    fun theSecretsAreGoneAndTheStateRoundTrips() {
        val (_, bob) = reinitialized()
        val before = bob.saveState()
        val current = bob.resumptionPsk
        val former = before.resumptionPsks.values.map { it.copyOf() }
        val retained = before.retainedEpochs.map { it.resumptionPsk.copyOf() }
        assertTrue(former.isNotEmpty(), "former epochs hold resumption PSKs")
        assertTrue(retained.isNotEmpty(), "retained epochs hold resumption PSKs")
        val heldBefore = before.encodeTls()
        assertTrue(contains(heldBefore, current))

        bob.wipeResumptionPsks()

        assertTrue(bob.resumptionPskWiped)
        assertEquals(0, bob.resumptionPsk.size)
        val after = bob.saveState()
        assertEquals(0, after.epochSecrets.resumptionPsk.size)
        assertTrue(after.resumptionPsks.isEmpty())
        assertTrue(after.retainedEpochs.all { it.resumptionPsk.isEmpty() })
        // The arrays the saved state shared with the group were zeroed in place, not just dropped.
        assertTrue(before.epochSecrets.resumptionPsk.all { it == 0.toByte() })
        assertTrue(before.resumptionPsks.values.all { psk -> psk.all { it == 0.toByte() } })

        val bytes = after.encodeTls()
        for (secret in listOf(current) + former + retained) assertFalse(contains(bytes, secret), "a resumption PSK is still in the saved state")

        // Same layout, nothing in it: it loads, stays wiped, and saves to the same bytes.
        val restored = MlsGroup.restore(MlsGroupState.decodeTls(bytes))
        assertTrue(restored.resumptionPskWiped)
        assertEquals(bob.epoch, restored.epoch)
        assertContentEquals(bob.epochAuthenticator, restored.epochAuthenticator)
        assertTrue(restored.reInitPending != null)
        assertContentEquals(bytes, restored.saveState().encodeTls())
    }

    @Test
    fun aWipedPredecessorFoundsAndJoinsNoSuccessor() {
        val (alice, bob) = reinitialized()
        val b1 = MlsGroup.createKeyPackage("bob".encodeToByteArray(), pq)
        val successor = alice.reinit(listOf(b1.keyPackage.toTlsBytes()))

        bob.wipeResumptionPsks()
        assertFailsWith<IllegalStateException> { MlsGroup.joinSuccessor(successor.commit.welcomeBytes!!, b1, predecessor = bob) }

        alice.wipeResumptionPsks()
        val b2 = MlsGroup.createKeyPackage("bob".encodeToByteArray(), pq)
        assertFailsWith<IllegalStateException> { alice.reinit(listOf(b2.keyPackage.toTlsBytes())) }
    }

    @Test
    fun aStagedCommitsCopiesAreWipedToo() {
        val alice = MlsGroup.create("alice".encodeToByteArray())
        val b0 = MlsGroup.createKeyPackage("bob".encodeToByteArray())
        alice.addMember(b0.keyPackage.toTlsBytes())
        alice.proposeReInit(newCipherSuite = pq)
        alice.stageCommit()
        alice.wipeResumptionPsks()
        val saved = alice.saveState()
        assertTrue(saved.pendingCommit != null)
        val restored = MlsGroup.restore(MlsGroupState.decodeTls(saved.encodeTls()))
        alice.mergePendingCommit()
        restored.mergePendingCommit()
        for (g in listOf(alice, restored)) {
            assertTrue(g.reInitPending != null)
            assertTrue(g.resumptionPskWiped)
            assertTrue(g.saveState().resumptionPsks.isEmpty())
        }
    }
}
