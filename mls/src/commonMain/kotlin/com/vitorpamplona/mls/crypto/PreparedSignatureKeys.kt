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

/** A verification key parsed once, for a suite whose verify otherwise parses it on every call. */
internal fun interface PreparedVerificationKey {
    /** RFC 9420 §5.1.2 VerifyWithLabel: false for a bad or malformed signature, never throws. */
    fun verifyWithLabel(
        label: String,
        content: ByteArray,
        signature: ByteArray,
    ): Boolean
}

/**
 * A group's prepared signature keys: its own signing key, ready to sign, and up to [capacity]
 * parsed verification keys of the members it hears from, by their bytes, least recently used
 * dropped first. In memory only, never persisted, and remade on first use after a restore.
 *
 * Not thread-safe, like the [com.vitorpamplona.mls.group.MlsGroup] that owns it: a group is used
 * from one thread at a time.
 */
internal class SignatureKeyCache(
    private val capacity: Int = DEFAULT_CAPACITY,
) {
    private var signer: PreparedSigningKey? = null

    /** Verification keys, oldest use first. */
    private val verifiers = LinkedHashMap<PublicKeyBytes, Verifier>()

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

    /** [MlsCipherSuite.verifyWithLabel], with [publicKey] parsed once where [suite] needs parsing. */
    fun verifyWithLabel(
        suite: MlsCipherSuite,
        publicKey: ByteArray,
        label: String,
        content: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (!suite.preparesVerificationKeys) return suite.verifyWithLabel(publicKey, label, content, signature)
        val verifier =
            verifiers.remove(PublicKeyBytes(suite, publicKey))
                ?: suite.prepareVerificationKey(publicKey)?.let { Verifier(PublicKeyBytes(suite, publicKey.copyOf()), it) }
                ?: return suite.verifyWithLabel(publicKey, label, content, signature)
        // Most recently used last. The key holds its own copy, so a caller's later change to its
        // array cannot make an entry answer for other bytes.
        verifiers[verifier.key] = verifier
        if (verifiers.size > capacity) verifiers.remove(verifiers.keys.first())
        return verifier.prepared.verifyWithLabel(label, content, signature)
    }

    private class Verifier(
        val key: PublicKeyBytes,
        val prepared: PreparedVerificationKey,
    )

    /** Public key bytes as a map key (public data: equality is not constant time). */
    private class PublicKeyBytes(
        val suite: MlsCipherSuite,
        val bytes: ByteArray,
    ) {
        private val hash = 31 * suite.id + bytes.contentHashCode()

        override fun hashCode(): Int = hash

        override fun equals(other: Any?): Boolean = other is PublicKeyBytes && other.suite === suite && other.bytes.contentEquals(bytes)
    }

    companion object {
        /** About 21 KiB per ML-DSA-44 key once it has verified a signature. */
        const val DEFAULT_CAPACITY: Int = 128
    }
}
