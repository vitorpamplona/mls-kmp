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
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Nothing the engine does on its own moves a group off its ciphersuite: the
 * defaults that name a suite are the group's, not `0x0001`.
 */
class SuiteDowngradeTest {
    private val pq = MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44

    private fun pqPair(): Pair<MlsGroup, MlsGroup> {
        val alice = MlsGroup.create("alice".encodeToByteArray(), cipherSuite = pq)
        val b = MlsGroup.createKeyPackage("bob".encodeToByteArray(), pq)
        return alice to MlsGroup.processWelcome(alice.addMember(b.keyPackage.toTlsBytes()).welcomeBytes!!, b)
    }

    @Test
    fun proposeReInitKeepsTheGroupsSuite() {
        val (alice, bob) = pqPair()
        assertEquals(pq.id, alice.proposeReInit().cipherSuite)
        alice.commit().also { bob.processFramedCommit(it.framedCommitBytes) }
        assertEquals(pq.id, bob.reInitPending!!.cipherSuite)
    }

    @Test
    fun proposeReInitToAnotherSuiteIsAskedForByName() {
        val (alice, _) = pqPair()
        assertEquals(MlsCipherSuite.DEFAULT.id, alice.proposeReInit(newCipherSuite = MlsCipherSuite.DEFAULT).cipherSuite)
    }

    @Test
    fun proposeReInitToAVersionThisEngineLacksFailsUpFront() {
        val (alice, _) = pqPair()
        val error = assertFailsWith<IllegalArgumentException> { alice.proposeReInit(newVersion = 2) }
        assertContains(error.message.orEmpty(), "does not implement")
        assertEquals(0, alice.pendingProposalsSnapshot().size)
    }

    @Test
    fun theInstanceKeyPackageIsInTheGroupsSuite() {
        val (alice, _) = pqPair()
        val carol = alice.createKeyPackage("carol".encodeToByteArray(), ByteArray(0))
        assertEquals(pq.id, carol.keyPackage.cipherSuite)
        assertEquals(pq.signaturePublicKeyLength, carol.keyPackage.leafNode.signatureKey.size)
        alice.addMember(carol.keyPackage.toTlsBytes())

        val leafKey = pq.generateSignatureKeyPair()
        val dave = alice.createKeyPackage("dave".encodeToByteArray(), ByteArray(0), leafSignatureKeyPair = leafKey)
        assertEquals(pq.id, dave.keyPackage.cipherSuite)
        kotlin.test.assertContentEquals(leafKey.publicKey, dave.keyPackage.leafNode.signatureKey)

        // A key of another suite's scheme is refused, not wrapped in a 0x0001 KeyPackage.
        assertFailsWith<IllegalArgumentException> {
            alice.createKeyPackage("erin".encodeToByteArray(), ByteArray(0), leafSignatureKeyPair = MlsCipherSuite.DEFAULT.generateSignatureKeyPair())
        }
    }

    @Test
    fun theInstanceKeyPackageOfAClassicGroupIsClassic() {
        val alice = MlsGroup.create("alice".encodeToByteArray())
        assertEquals(MlsCipherSuite.DEFAULT.id, alice.createKeyPackage("bob".encodeToByteArray(), ByteArray(0)).keyPackage.cipherSuite)
    }
}
