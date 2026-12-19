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

import com.vitorpamplona.crypto.curve25519.Ed25519
import com.vitorpamplona.mls.group.MlsGroup
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** The suite-generic signature key API every binding builds leaf keys with. */
class CipherSuiteKeysTest {
    private val pq = MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44
    private val classic = MlsCipherSuite.DEFAULT

    @Test
    fun privateKeyLengths() {
        assertEquals(64, classic.signaturePrivateKeyLength)
        assertEquals(32, pq.signaturePrivateKeyLength)
        for (suite in MlsCipherSuite.SUPPORTED) {
            val kp = suite.generateSignatureKeyPair()
            assertEquals(suite.signaturePrivateKeyLength, kp.privateKey.size, "$suite")
            assertEquals(suite.signaturePublicKeyLength, kp.publicKey.size, "$suite")
            assertContentEquals(kp.publicKey, suite.signaturePublicKey(kp.privateKey), "$suite")
        }
    }

    @Test
    fun keyPairsFromASeed() {
        val seed = ByteArray(32) { (it * 7).toByte() }
        for (suite in MlsCipherSuite.SUPPORTED) {
            val kp = suite.signatureKeyPairFromSeed(seed)
            assertContentEquals(kp.publicKey, suite.signatureKeyPairFromSeed(seed).publicKey, "$suite: deterministic")
            assertEquals(suite.signaturePrivateKeyLength, kp.privateKey.size, "$suite")
            assertContentEquals(kp.publicKey, suite.signaturePublicKey(kp.privateKey), "$suite: the private key is the public key's half")
            val signature = suite.signWithLabel(kp.privateKey, "LeafNodeTBS", seed)
            assertTrue(suite.verifyWithLabel(kp.publicKey, "LeafNodeTBS", seed, signature), "$suite")
            assertFailsWith<IllegalArgumentException>("$suite: a seed is 32 bytes") { suite.signatureKeyPairFromSeed(ByteArray(31)) }
        }
        // 0x0001 is Ed25519's RFC 8032 key; 0x0020 keeps the FIPS 204 seed itself, as OpenMLS does.
        assertContentEquals(Ed25519.keyPairFromSeed(seed).privateKey, classic.signatureKeyPairFromSeed(seed).privateKey)
        assertContentEquals(seed, pq.signatureKeyPairFromSeed(seed).privateKey)
        // The caller's seed is not the key: wiping it leaves the key pair whole.
        val mine = seed.copyOf()
        val kp = pq.signatureKeyPairFromSeed(mine)
        mine.fill(0)
        assertContentEquals(seed, kp.privateKey)
    }

    @Test
    fun createKeyPackageRefusesAKeyPairThatDoesNotMatch() {
        for (suite in MlsCipherSuite.SUPPORTED) {
            val a = suite.generateSignatureKeyPair()
            val b = suite.generateSignatureKeyPair()
            assertFailsWith<IllegalArgumentException>("$suite: another key's private half") {
                MlsGroup.createKeyPackage("bob".encodeToByteArray(), suite, leafSignatureKeyPair = SignatureKeyPair(b.privateKey, a.publicKey))
            }
            assertFailsWith<IllegalArgumentException>("$suite: a private key of the wrong size") {
                MlsGroup.createKeyPackage("bob".encodeToByteArray(), suite, leafSignatureKeyPair = SignatureKeyPair(a.privateKey.copyOf(a.privateKey.size - 1), a.publicKey))
            }
            val kp = MlsGroup.createKeyPackage("bob".encodeToByteArray(), suite, leafSignatureKeyPair = a).keyPackage
            assertContentEquals(a.publicKey, kp.leafNode.signatureKey)
        }
    }

    @Test
    fun theSupportedListIsBuiltOnce() {
        assertSame(MlsCipherSuite.SUPPORTED, MlsCipherSuite.SUPPORTED)
        assertSame(MlsCipherSuite.SUPPORTED_IDS, MlsCipherSuite.SUPPORTED_IDS)
        assertEquals(listOf(0x0001, 0x0020), MlsCipherSuite.SUPPORTED_IDS.sorted())
    }
}
