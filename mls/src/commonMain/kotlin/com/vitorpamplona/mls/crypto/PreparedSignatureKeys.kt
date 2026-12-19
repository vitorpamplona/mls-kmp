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

/**
 * A signature private key made ready to sign many times (RFC 9420 §5.1.2 SignWithLabel).
 *
 * The base form signs with the key bytes as [MlsCipherSuite.signWithLabel] does. ML-DSA-44
 * keeps the 32-byte seed as its private key, and expanding that seed costs more than half a
 * signature, so its form expands the seed once ([MlsCipherSuite.prepareSigningKey]). In memory
 * only, never persisted; [wipe] once it is replaced.
 */
internal open class PreparedSigningKey(
    /** The suite's own encoding of the key: the array this was made from, compared by identity. */
    val privateKey: ByteArray,
    val suite: MlsCipherSuite,
) {
    /** The public half, in the suite's encoding. */
    open val publicKey: ByteArray by lazy { suite.signaturePublicKey(privateKey) }

    open fun signWithLabel(
        label: String,
        content: ByteArray,
    ): ByteArray = suite.signWithLabel(privateKey, label, content)

    /** Zeroes whatever this made from the key; the key bytes themselves belong to the caller. */
    open fun wipe() {}
}

/**
 * A group's prepared signature keys: its own signing key, ready to sign. In memory only, never
 * persisted, and remade on first use after a restore.
 *
 * Not thread-safe, like the [com.vitorpamplona.mls.group.MlsGroup] that owns it: a group is used
 * from one thread at a time.
 */
internal class SignatureKeyCache {
    private var signer: PreparedSigningKey? = null

    /** [privateKey] prepared for [suite]; the prepared form of the previous key is wiped. */
    fun signer(
        suite: MlsCipherSuite,
        privateKey: ByteArray,
    ): PreparedSigningKey {
        signer?.let { if (it.privateKey === privateKey && it.suite === suite) return it }
        signer?.wipe()
        signer = null
        return suite.prepareSigningKey(privateKey).also { signer = it }
    }
}
