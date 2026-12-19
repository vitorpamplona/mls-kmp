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
package com.vitorpamplona.mls.crypto

import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.group.MlsGroupState
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotSame
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * A group's prepared signing key, its seed expanded once, signs as the plain suite functions do.
 */
class SignatureKeyCacheTest {
    private val suites = listOf(MlsCipherSuite.DEFAULT, MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44)
    private val content = "content".encodeToByteArray()

    @Test
    fun preparedSignerSignsAsTheSuiteDoes() {
        for (suite in suites) {
            val kp = suite.generateSignatureKeyPair()
            val signer = suite.prepareSigningKey(kp.privateKey)
            assertContentEquals(kp.publicKey, signer.publicKey, "suite ${suite.id}")
            val sig = signer.signWithLabel("LeafNodeTBS", content)
            assertTrue(suite.verifyWithLabel(kp.publicKey, "LeafNodeTBS", content, sig))
            assertFalse(suite.verifyWithLabel(kp.publicKey, "KeyPackageTBS", content, sig), "the label is signed")
        }
    }

    @Test
    fun signerFollowsTheKeyArray() {
        val suite = suites[1]
        val cache = SignatureKeyCache()
        val a = suite.generateSignatureKeyPair()
        val b = suite.generateSignatureKeyPair()
        val first = cache.signer(suite, a.privateKey)
        assertSame(first, cache.signer(suite, a.privateKey))
        val second = cache.signer(suite, b.privateKey)
        assertNotSame(first, second)
        assertContentEquals(b.publicKey, second.publicKey)
        // The same seed in a fresh array (a restore) is prepared again, and signs for the same key.
        val again = cache.signer(suite, a.privateKey.copyOf())
        assertTrue(suite.verifyWithLabel(a.publicKey, "GroupInfoTBS", content, again.signWithLabel("GroupInfoTBS", content)))
    }

    @Test
    fun groupSignsAndVerifiesThroughRotationAndRestore() {
        for (suite in suites) {
            val alice = MlsGroup.create("alice".encodeToByteArray(), cipherSuite = suite)
            val b = MlsGroup.createKeyPackage("bob".encodeToByteArray(), suite)
            var bob = MlsGroup.processWelcome(alice.addMember(b.keyPackage.toTlsBytes()).welcomeBytes!!, b)
            repeat(3) { assertEquals("a$it", bob.decrypt(alice.encrypt("a$it".encodeToByteArray())).content.decodeToString()) }
            // Alice's own rotation rides her next commit's path.
            alice.proposeSigningKeyRotation()
            alice.commit().also { bob.processFramedCommit(it.framedCommitBytes) }
            assertEquals("rotated", bob.decrypt(alice.encrypt("rotated".encodeToByteArray())).content.decodeToString())
            bob = MlsGroup.restore(MlsGroupState.decodeTls(bob.saveState().encodeTls()))
            bob.commit().also { alice.processFramedCommit(it.framedCommitBytes) }
            assertEquals("restored", alice.decrypt(bob.encrypt("restored".encodeToByteArray())).content.decodeToString())
            assertContentEquals(alice.epochAuthenticator, bob.epochAuthenticator)
        }
    }
}
