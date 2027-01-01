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

import com.vitorpamplona.crypto.aes.AESGCM
import com.vitorpamplona.crypto.chacha.ChaCha20Poly1305
import com.vitorpamplona.crypto.curve25519.Ed25519
import com.vitorpamplona.crypto.hpke.HpkeAead
import com.vitorpamplona.crypto.hpke.HpkeKdf
import com.vitorpamplona.crypto.hpke.HpkeKem
import com.vitorpamplona.crypto.hybrid.MlKem1024P384
import com.vitorpamplona.crypto.kdf.Hkdf
import com.vitorpamplona.crypto.mac.MacInstance
import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mlkem.MlKem1024
import com.vitorpamplona.crypto.mlkem.MlKem768
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.sha2.sha384
import com.vitorpamplona.crypto.xwing.XWing
import com.vitorpamplona.mls.DelicateMlsApi
import com.vitorpamplona.mls.codec.TlsWriter
import kotlin.concurrent.Volatile
import com.vitorpamplona.crypto.hpke.Hpke as GenericHpke

/** A signature key pair in a ciphersuite's own encoding (RFC 9420 §5.1). */
public class SignatureKeyPair(
    public val privateKey: ByteArray,
    public val publicKey: ByteArray,
) {
    override fun toString(): String = "SignatureKeyPair(publicKey=<${publicKey.size} bytes>, privateKey=<secret>)"
}

/** An HPKE key pair (RFC 9180) in a ciphersuite's KEM encoding. */
public class HpkeKeyPair(
    public val privateKey: ByteArray,
    public val publicKey: ByteArray,
) {
    override fun toString(): String = "HpkeKeyPair(publicKey=<${publicKey.size} bytes>, privateKey=<secret>)"
}

/**
 * An MLS ciphersuite (RFC 9420 §5.1): the hash, KDF, AEAD, HPKE KEM and signature scheme a
 * group runs on, and the MLS derivations over them (ExpandWithLabel, DeriveSecret, RefHash,
 * SignWithLabel, EncryptWithLabel). A group's suite is its `GroupContext.cipher_suite`; the
 * engine looks it up with [forId] and runs every derivation through it.
 *
 * Supported:
 * - [MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519] (`0x0001`), the default. Its operations are
 *   [MlsCryptoProvider] and [Hpke] unchanged, so a `0x0001` group's bytes are what they always were.
 * - [MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44] (`0x0020`,
 *   draft-ietf-mls-pq-ciphersuites): X-Wing (HPKE KEM `0x647a`), HKDF-SHA384 (`Nh` = 48),
 *   ChaCha20-Poly1305, and ML-DSA-44 (signature scheme `0x0904`, pure, empty context). Its
 *   signature private key is the 32-byte ML-DSA seed, and its HPKE private key the 32-byte X-Wing
 *   seed, as OpenMLS keeps them.
 */
public abstract class MlsCipherSuite internal constructor(
    /** The IANA ciphersuite id. */
    public val id: Int,
    /** The IANA name. */
    public val name: String,
) {
    /** `KDF.Nh`, which for every suite here is also the hash's output size. */
    public abstract val hashLength: Int

    /** `AEAD.Nk`. */
    public abstract val aeadKeyLength: Int

    /** `AEAD.Nn`. */
    public abstract val aeadNonceLength: Int

    /** Size of an HPKE public key (`init_key`, `encryption_key`, `external_pub`). */
    public abstract val kemPublicKeyLength: Int

    /** Size of an HPKE private key as this engine stores it. */
    public abstract val kemPrivateKeyLength: Int

    /** Size of a signature public key. */
    public abstract val signaturePublicKeyLength: Int

    /**
     * Size of a signature private key as this engine stores it (a KeyPackageBundle's or a group's
     * signing key): 64 bytes for Ed25519 (the seed then the public key, crypto-kmp's form), the
     * 32-byte FIPS 204 seed for ML-DSA-44 (OpenMLS's and MDK's form).
     */
    public abstract val signaturePrivateKeyLength: Int

    /** Whether the suite's KEM and signature resist a quantum adversary. */
    public abstract val isPostQuantum: Boolean

    // --- Hash and KDF ---

    public abstract fun hash(data: ByteArray): ByteArray

    /** KDF.Extract (RFC 9420 §5.1). */
    @DelicateMlsApi
    public abstract fun hkdfExtract(
        salt: ByteArray,
        ikm: ByteArray,
    ): ByteArray

    internal abstract fun hkdfExpand(
        prk: ByteArray,
        info: ByteArray,
        length: Int,
    ): ByteArray

    /** The suite's MAC: HMAC over its hash (membership and confirmation tags, RFC 9420 §5.1). */
    internal abstract fun mac(
        key: ByteArray,
        data: ByteArray,
    ): ByteArray

    /** RFC 9420 §8 ExpandWithLabel, with `"MLS 1.0 "` prepended to [label]. */
    public open fun expandWithLabel(
        secret: ByteArray,
        label: String,
        context: ByteArray,
        length: Int,
    ): ByteArray = expandWithLabelRaw(secret, label.encodeToByteArray(), context, length)

    /** [expandWithLabel] for a raw byte label. */
    public open fun expandWithLabelRaw(
        secret: ByteArray,
        label: ByteArray,
        context: ByteArray,
        length: Int,
    ): ByteArray {
        val fullLabel = MLS_PREFIX + label
        val hkdfLabel = TlsWriter(4 + fullLabel.size + context.size)
        hkdfLabel.putUint16(length)
        hkdfLabel.putOpaqueVarInt(fullLabel)
        hkdfLabel.putOpaqueVarInt(context)
        return hkdfExpand(secret, hkdfLabel.toByteArray(), length)
    }

    /** RFC 9420 §8 DeriveSecret: `ExpandWithLabel(Secret, Label, "", Nh)`. */
    public open fun deriveSecret(
        secret: ByteArray,
        label: String,
    ): ByteArray = expandWithLabel(secret, label, ByteArray(0), hashLength)

    /** RFC 9420 §5.2 RefHash: `Hash(RefHashInput{label, value})`. */
    public open fun refHash(
        label: String,
        value: ByteArray,
    ): ByteArray {
        val labelBytes = label.encodeToByteArray()
        val writer = TlsWriter(2 + labelBytes.size + value.size)
        writer.putOpaqueVarInt(labelBytes)
        writer.putOpaqueVarInt(value)
        return hash(writer.toByteArray())
    }

    // --- AEAD ---

    @DelicateMlsApi
    public abstract fun aeadEncrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray

    /** Throws when authentication fails. */
    @DelicateMlsApi
    public abstract fun aeadDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray

    internal fun randomBytes(length: Int): ByteArray = RandomInstance.bytes(length)

    // --- Signatures ---

    public abstract fun generateSignatureKeyPair(): SignatureKeyPair

    /** The public half of a signature private key in this suite's encoding. */
    public abstract fun signaturePublicKey(privateKey: ByteArray): ByteArray

    public fun signatureKeyPair(privateKey: ByteArray): SignatureKeyPair = SignatureKeyPair(privateKey, signaturePublicKey(privateKey))

    /**
     * The signature key pair a 32-byte [seed] expands to, in this suite's encoding, the same for
     * every suite here: Ed25519's RFC 8032 secret key, ML-DSA-44's FIPS 204 `ξ`. A binding that
     * derives a leaf key from a secret of its own calls this, not a scheme of its choosing.
     */
    public abstract fun signatureKeyPairFromSeed(seed: ByteArray): SignatureKeyPair

    /** Raw signing, with no MLS label: only [signWithLabel] is the engine's (RFC 9420 §5.1.2). */
    internal abstract fun sign(
        privateKey: ByteArray,
        message: ByteArray,
    ): ByteArray

    /** False for a bad signature or a malformed key or signature; never throws. */
    internal abstract fun verify(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean

    /** RFC 9420 §5.1.2 SignWithLabel. */
    public open fun signWithLabel(
        signatureKey: ByteArray,
        label: String,
        content: ByteArray,
    ): ByteArray = sign(signatureKey, signContent(label, content))

    /** RFC 9420 §5.1.2 VerifyWithLabel. */
    public open fun verifyWithLabel(
        verificationKey: ByteArray,
        label: String,
        content: ByteArray,
        signature: ByteArray,
    ): Boolean = verify(verificationKey, signContent(label, content), signature)

    /** [privateKey] made ready to sign many times: see [PreparedSigningKey]. */
    internal open fun prepareSigningKey(privateKey: ByteArray): PreparedSigningKey = PreparedSigningKey(privateKey, this)

    /** Whether [prepareVerificationKey] parses anything; false where verify takes the bytes as they are. */
    internal open val preparesVerificationKeys: Boolean get() = false

    /** [publicKey] parsed once for many [verifyWithLabel]s; null where nothing is parsed, or the key is malformed. */
    internal open fun prepareVerificationKey(publicKey: ByteArray): PreparedVerificationKey? = null

    // --- HPKE ---

    /**
     * Whether [publicKey] is an HPKE public key of this suite that encapsulation accepts: the
     * KEM's size, and for X25519 not a point of small order, whose Diffie-Hellman output is all
     * zeros (RFC 7748 §6.1, which RFC 9180 §7.1.4 makes the sender abort on); for X-Wing, an
     * ML-KEM-768 half that passes the FIPS 203 §7.2 modulus check and an X25519 half that is not
     * of small order. The engine refuses any other key where it enters a group (a KeyPackage's
     * `init_key`, a leaf's `encryption_key`, an UpdatePath's node keys, a joined tree's nodes,
     * `external_pub`): once admitted, every commit that encrypts to it would fail, for every
     * member, until it was removed.
     */
    public abstract fun isValidHpkePublicKey(publicKey: ByteArray): Boolean

    public abstract fun generateHpkeKeyPair(): HpkeKeyPair

    /** The KEM's DeriveKeyPair (RFC 9180 §7.1.3, or draft-ietf-hpke-pq for X-Wing). */
    public abstract fun deriveHpkeKeyPair(ikm: ByteArray): HpkeKeyPair

    public abstract fun hpkePublicKey(privateKey: ByteArray): ByteArray

    /** Single-shot HPKE SealBase. */
    internal abstract fun hpkeSeal(
        publicKey: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): HpkeCiphertext

    /** Single-shot HPKE OpenBase; throws when authentication fails. */
    internal abstract fun hpkeOpen(
        privateKey: ByteArray,
        kemOutput: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray

    /**
     * SetupBaseS(publicKey, info), then `context.export(exporterContext, length)`: the external
     * joiner's half of RFC 9420 §8.3. Returns (kem_output, exported secret).
     */
    internal abstract fun hpkeExportSender(
        publicKey: ByteArray,
        info: ByteArray,
        exporterContext: ByteArray,
        length: Int,
    ): Pair<ByteArray, ByteArray>

    /** SetupBaseR(kemOutput, privateKey, info), then export: the members' half of RFC 9420 §8.3. */
    internal abstract fun hpkeExportReceiver(
        kemOutput: ByteArray,
        privateKey: ByteArray,
        info: ByteArray,
        exporterContext: ByteArray,
        length: Int,
    ): ByteArray

    /** RFC 9420 §5.1.3 EncryptWithLabel. */
    public open fun encryptWithLabel(
        publicKey: ByteArray,
        label: String,
        context: ByteArray,
        plaintext: ByteArray,
    ): HpkeCiphertext = hpkeSeal(publicKey, encryptContext(label, context), ByteArray(0), plaintext)

    /** RFC 9420 §5.1.3 DecryptWithLabel. */
    public open fun decryptWithLabel(
        privateKey: ByteArray,
        label: String,
        context: ByteArray,
        kemOutput: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray = hpkeOpen(privateKey, kemOutput, encryptContext(label, context), ByteArray(0), ciphertext)

    override fun toString(): String = "MlsCipherSuite(0x${id.toString(16).padStart(4, '0')} $name)"

    public companion object {
        internal val MLS_PREFIX = "MLS 1.0 ".encodeToByteArray()

        /** `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, the default. */
        public val MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519: MlsCipherSuite get() = Suite0001

        /** `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`, draft-ietf-mls-pq-ciphersuites. */
        public val MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44: MlsCipherSuite get() = Suite0020

        /** The suite a group or KeyPackage gets when none is named. */
        public val DEFAULT: MlsCipherSuite get() = Suite0001

        // Lazy, not initialized with the companion: the suites are subclasses, and building
        // them while MlsCipherSuite's own class is still initializing would read them as null.

        /** Every suite this engine can run a group on, in no order. */
        public val SUPPORTED: List<MlsCipherSuite> by lazy { listOf(Suite0001, Suite0020) }

        /** Every supported suite id. */
        public val SUPPORTED_IDS: List<Int> by lazy { SUPPORTED.map { it.id } }

        /** The suite with [id], or null when this engine does not implement it. */
        public fun forIdOrNull(id: Int): MlsCipherSuite? =
            when (id) {
                Suite0001.id -> Suite0001
                Suite0020.id -> Suite0020
                Suite0003.id -> if (testOnlySuitesAccepted) Suite0003 else null
                else -> null
            }

        /**
         * Lets [forIdOrNull] hand out the test-only `0x0003` too, so this
         * module's tests can run the RFC 9420 group vectors of that suite
         * through the whole engine. Off everywhere else; tests turn it back
         * off when done.
         */
        @Volatile
        internal var testOnlySuitesAccepted: Boolean = false

        /** The suite with [id]; throws [IllegalArgumentException] when this engine does not implement it. */
        public fun forId(id: Int): MlsCipherSuite = forIdOrNull(id) ?: throw IllegalArgumentException("Unsupported ciphersuite: $id (0x${id.toString(16).padStart(4, '0')})")

        /**
         * `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (`0x0003`), built from the same
         * parts as `0x0020` apart from its KEM, hash and signature. Not a suite groups run on:
         * the RFC 9420 vectors check the engine's suite plumbing through it.
         */
        internal val TEST_ONLY_X25519_CHACHA20POLY1305_SHA256_ED25519: MlsCipherSuite get() = Suite0003

        /**
         * The hash, KDF and AEAD of `0x0007` (SHA-384, AES-256-GCM) with no KEM or signature: the
         * RFC 9420 key-schedule, secret-tree and PSK vectors check `Nh` = 48 through it.
         */
        internal val TEST_ONLY_SHA384_AES256GCM_NO_KEM: MlsCipherSuite get() = Suite0007HashOnly

        internal fun signContent(
            label: String,
            content: ByteArray,
        ): ByteArray {
            val fullLabel = "MLS 1.0 $label".encodeToByteArray()
            val writer = TlsWriter(2 + fullLabel.size + 4 + content.size)
            writer.putOpaqueVarInt(fullLabel)
            writer.putOpaqueVarInt(content)
            return writer.toByteArray()
        }

        private fun encryptContext(
            label: String,
            context: ByteArray,
        ): ByteArray {
            val fullLabel = "MLS 1.0 $label".encodeToByteArray()
            val info = TlsWriter()
            info.putOpaqueVarInt(fullLabel)
            info.putOpaqueVarInt(context)
            return info.toByteArray()
        }
    }
}

/**
 * `0x0001`: every operation is [MlsCryptoProvider]'s or [Hpke]'s, so a `0x0001` group derives
 * exactly the bytes it did before the engine took a suite.
 */
private object Suite0001 : MlsCipherSuite(0x0001, "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519") {
    override val hashLength: Int = MlsCryptoProvider.HASH_OUTPUT_LENGTH
    override val aeadKeyLength: Int = MlsCryptoProvider.AEAD_KEY_LENGTH
    override val aeadNonceLength: Int = MlsCryptoProvider.AEAD_NONCE_LENGTH
    override val kemPublicKeyLength: Int = MlsCryptoProvider.KEM_PUBLIC_KEY_LENGTH
    override val kemPrivateKeyLength: Int = MlsCryptoProvider.KEM_SECRET_KEY_LENGTH
    override val signaturePublicKeyLength: Int = MlsCryptoProvider.SIGNATURE_PUBLIC_KEY_LENGTH
    override val signaturePrivateKeyLength: Int = 64
    override val isPostQuantum: Boolean = false

    override fun hash(data: ByteArray): ByteArray = MlsCryptoProvider.hash(data)

    override fun hkdfExtract(
        salt: ByteArray,
        ikm: ByteArray,
    ): ByteArray = MlsCryptoProvider.hkdfExtract(salt, ikm)

    override fun hkdfExpand(
        prk: ByteArray,
        info: ByteArray,
        length: Int,
    ): ByteArray = MlsCryptoProvider.hkdfExpand(prk, info, length)

    override fun mac(
        key: ByteArray,
        data: ByteArray,
    ): ByteArray {
        val mac = MacInstance("HmacSHA256", key)
        mac.update(data)
        return mac.doFinal()
    }

    override fun expandWithLabel(
        secret: ByteArray,
        label: String,
        context: ByteArray,
        length: Int,
    ): ByteArray = MlsCryptoProvider.expandWithLabel(secret, label, context, length)

    override fun expandWithLabelRaw(
        secret: ByteArray,
        label: ByteArray,
        context: ByteArray,
        length: Int,
    ): ByteArray = MlsCryptoProvider.expandWithLabelRaw(secret, label, context, length)

    override fun deriveSecret(
        secret: ByteArray,
        label: String,
    ): ByteArray = MlsCryptoProvider.deriveSecret(secret, label)

    override fun refHash(
        label: String,
        value: ByteArray,
    ): ByteArray = MlsCryptoProvider.refHash(label, value)

    override fun aeadEncrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray = MlsCryptoProvider.aeadEncrypt(key, nonce, aad, plaintext)

    override fun aeadDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray = MlsCryptoProvider.aeadDecrypt(key, nonce, aad, ciphertext)

    override fun generateSignatureKeyPair(): SignatureKeyPair = Ed25519.generateKeyPair().let { SignatureKeyPair(it.privateKey, it.publicKey) }

    override fun signaturePublicKey(privateKey: ByteArray): ByteArray = Ed25519.publicFromPrivate(privateKey)

    override fun signatureKeyPairFromSeed(seed: ByteArray): SignatureKeyPair = SuiteSignature.ED25519.keyPairFromSeed(seed)

    override fun sign(
        privateKey: ByteArray,
        message: ByteArray,
    ): ByteArray = Ed25519.sign(message, privateKey)

    override fun verify(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean = Ed25519.verify(message, signature, publicKey)

    override fun signWithLabel(
        signatureKey: ByteArray,
        label: String,
        content: ByteArray,
    ): ByteArray = MlsCryptoProvider.signWithLabel(signatureKey, label, content)

    override fun verifyWithLabel(
        verificationKey: ByteArray,
        label: String,
        content: ByteArray,
        signature: ByteArray,
    ): Boolean = MlsCryptoProvider.verifyWithLabel(verificationKey, label, content, signature)

    override fun isValidHpkePublicKey(publicKey: ByteArray): Boolean = SmallOrderX25519.isValidPublicKey(publicKey)

    override fun generateHpkeKeyPair(): HpkeKeyPair =
        com.vitorpamplona.crypto.curve25519.X25519
            .generateKeyPair()
            .let { HpkeKeyPair(it.privateKey, it.publicKey) }

    override fun deriveHpkeKeyPair(ikm: ByteArray): HpkeKeyPair = Hpke.deriveKeyPair(ikm).let { HpkeKeyPair(it.privateKey, it.publicKey) }

    override fun hpkePublicKey(privateKey: ByteArray): ByteArray =
        com.vitorpamplona.crypto.curve25519.X25519
            .publicFromPrivate(privateKey)

    override fun hpkeSeal(
        publicKey: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): HpkeCiphertext = Hpke.seal(publicKey, info, aad, plaintext)

    override fun hpkeOpen(
        privateKey: ByteArray,
        kemOutput: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray = Hpke.open(privateKey, kemOutput, info, aad, ciphertext)

    override fun hpkeExportSender(
        publicKey: ByteArray,
        info: ByteArray,
        exporterContext: ByteArray,
        length: Int,
    ): Pair<ByteArray, ByteArray> {
        val (kemOutput, context) = Hpke.setupBaseSExport(publicKey, info)
        return kemOutput to context.export(exporterContext, length)
    }

    override fun hpkeExportReceiver(
        kemOutput: ByteArray,
        privateKey: ByteArray,
        info: ByteArray,
        exporterContext: ByteArray,
        length: Int,
    ): ByteArray = Hpke.setupBaseRExport(kemOutput, privateKey, info).export(exporterContext, length)

    override fun encryptWithLabel(
        publicKey: ByteArray,
        label: String,
        context: ByteArray,
        plaintext: ByteArray,
    ): HpkeCiphertext = MlsCryptoProvider.encryptWithLabel(publicKey, label, context, plaintext)

    override fun decryptWithLabel(
        privateKey: ByteArray,
        label: String,
        context: ByteArray,
        kemOutput: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray = MlsCryptoProvider.decryptWithLabel(privateKey, label, context, kemOutput, ciphertext)
}

/**
 * The X25519 public keys whose Diffie-Hellman output is all zeros for every private key: the
 * points of small order on the curve and its twist, u = 0, 1, p - 1 and the two of order 8, plus
 * the encodings of 0 and 1 at or above p (u + p for the others is at least 2^255). RFC 7748 §5
 * ignores the top bit, so it is masked before comparing. libsodium refuses the same seven.
 * crypto-kmp's [com.vitorpamplona.crypto.curve25519.X25519.dh] throws on exactly these, after a
 * scalar multiplication this table avoids.
 */
internal object SmallOrderX25519 {
    val ENCODINGS: List<ByteArray> =
        listOf(
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ).map { hex -> ByteArray(32) { i -> hex.substring(2 * i, 2 * i + 2).toInt(16).toByte() } }

    /** 32 bytes, and not one of [ENCODINGS] once the top bit is cleared. Public data: not constant time. */
    fun isValidPublicKey(publicKey: ByteArray): Boolean {
        if (publicKey.size != 32) return false
        return ENCODINGS.none { bad ->
            var same = true
            for (i in 0 until 31) if (bad[i] != publicKey[i]) same = false
            same && bad[31].toInt() == (publicKey[31].toInt() and 0x7F)
        }
    }
}

/** The hash and KDF of a composed suite. */
internal enum class SuiteHash(
    val hmac: String,
    val length: Int,
    val hpkeKdf: HpkeKdf,
) {
    SHA256("HmacSHA256", 32, HpkeKdf.HKDF_SHA256),
    SHA384("HmacSHA384", 48, HpkeKdf.HKDF_SHA384),
    ;

    fun digest(data: ByteArray): ByteArray =
        when (this) {
            SHA256 -> sha256(data)
            SHA384 -> sha384(data)
        }
}

/** The AEAD of a composed suite. */
internal enum class SuiteAead(
    val keyLength: Int,
    val hpkeAead: HpkeAead,
) {
    AES_128_GCM(16, HpkeAead.AES_128_GCM),
    AES_256_GCM(32, HpkeAead.AES_256_GCM),
    CHACHA20_POLY1305(32, HpkeAead.CHACHA20_POLY1305),
}

/** The signature scheme of a composed suite. */
internal enum class SuiteSignature(
    val publicKeyLength: Int,
    val privateKeyLength: Int,
) {
    /** The private key is crypto-kmp's 64 bytes, seed then public key. */
    ED25519(32, 64),

    /** Pure ML-DSA-44 (FIPS 204), empty context; the private key is the 32-byte seed. */
    ML_DSA_44(MlDsa44.PUBLIC_KEY_SIZE, MlDsa44.SEED_SIZE),
    ;

    fun keyPairFromSeed(seed: ByteArray): SignatureKeyPair {
        require(seed.size == SEED_SIZE) { "A signature key seed is $SEED_SIZE bytes, not ${seed.size}" }
        return when (this) {
            ED25519 -> {
                Ed25519.keyPairFromSeed(seed).let { SignatureKeyPair(it.privateKey, it.publicKey) }
            }

            ML_DSA_44 -> {
                val kp = MlDsa44.keyPairFromSeed(seed)
                kp.privateKey.fill(0)
                SignatureKeyPair(kp.seed, kp.publicKey)
            }
        }
    }

    companion object {
        const val SEED_SIZE = 32
    }
}

/**
 * A suite assembled from crypto-kmp's primitives: the hash, HKDF, AEAD and HPKE (crypto-kmp's
 * generic RFC 9180 [GenericHpke]) a suite names, and its signature scheme. [kem] and
 * [signature] are null only in a test-only suite that runs the hash-and-AEAD vectors.
 */
internal open class ComposedSuite(
    id: Int,
    name: String,
    private val suiteHash: SuiteHash,
    private val aead: SuiteAead,
    private val kem: HpkeKem?,
    private val signature: SuiteSignature?,
) : MlsCipherSuite(id, name) {
    private val hkdf = Hkdf(suiteHash.hmac)
    private val hpke: GenericHpke? = kem?.let { GenericHpke(it, suiteHash.hpkeKdf, aead.hpkeAead) }

    override val hashLength: Int = suiteHash.length
    override val aeadKeyLength: Int = aead.keyLength
    override val aeadNonceLength: Int = 12
    override val kemPublicKeyLength: Int = kem?.publicKeySize ?: 0
    override val kemPrivateKeyLength: Int = kem?.privateKeySize ?: 0
    override val signaturePublicKeyLength: Int = signature?.publicKeyLength ?: 0
    override val signaturePrivateKeyLength: Int = signature?.privateKeyLength ?: 0
    override val isPostQuantum: Boolean = kem == HpkeKem.XWING && signature == SuiteSignature.ML_DSA_44

    private fun requireHpke(): GenericHpke = hpke ?: throw UnsupportedOperationException("$name has no KEM")

    private fun requireSignature(): SuiteSignature = signature ?: throw UnsupportedOperationException("$name has no signature scheme")

    override fun prepareSigningKey(privateKey: ByteArray): PreparedSigningKey = if (requireSignature() == SuiteSignature.ML_DSA_44) MlDsa44SigningKey(privateKey, this) else super.prepareSigningKey(privateKey)

    override val preparesVerificationKeys: Boolean get() = signature == SuiteSignature.ML_DSA_44

    override fun prepareVerificationKey(publicKey: ByteArray): PreparedVerificationKey? {
        if (signature != SuiteSignature.ML_DSA_44 || publicKey.size != MlDsa44.PUBLIC_KEY_SIZE) return null
        val parsed = MlDsa44.PublicKey.fromBytes(publicKey)
        return PreparedVerificationKey { label, content, sig ->
            if (sig.size != MlDsa44.SIGNATURE_SIZE) {
                false
            } else {
                try {
                    MlDsa44.verify(parsed, signContent(label, content), sig)
                } catch (_: IllegalArgumentException) {
                    false
                }
            }
        }
    }

    override fun hash(data: ByteArray): ByteArray = suiteHash.digest(data)

    override fun hkdfExtract(
        salt: ByteArray,
        ikm: ByteArray,
    ): ByteArray = hkdf.extract(ikm, salt)

    override fun mac(
        key: ByteArray,
        data: ByteArray,
    ): ByteArray {
        val mac = MacInstance(suiteHash.hmac, key)
        mac.update(data)
        return mac.doFinal()
    }

    override fun hkdfExpand(
        prk: ByteArray,
        info: ByteArray,
        length: Int,
    ): ByteArray {
        require(length <= 255 * hashLength) { "HKDF-Expand output too long" }
        return hkdf.expand(prk, info, length)
    }

    override fun aeadEncrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray =
        when (aead) {
            SuiteAead.AES_128_GCM, SuiteAead.AES_256_GCM -> AESGCM(key, nonce).encrypt(plaintext, aad)
            SuiteAead.CHACHA20_POLY1305 -> ChaCha20Poly1305.encrypt(plaintext, aad, nonce, key)
        }

    override fun aeadDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray =
        when (aead) {
            SuiteAead.AES_128_GCM, SuiteAead.AES_256_GCM -> AESGCM(key, nonce).decrypt(ciphertext, aad)
            SuiteAead.CHACHA20_POLY1305 -> ChaCha20Poly1305.decrypt(ciphertext, aad, nonce, key)
        }

    override fun generateSignatureKeyPair(): SignatureKeyPair =
        when (requireSignature()) {
            SuiteSignature.ED25519 -> {
                Ed25519.generateKeyPair().let { SignatureKeyPair(it.privateKey, it.publicKey) }
            }

            // Through keyPairFromSeed, which wipes the expanded key, so no copy of the seed or of
            // the 2,560-byte expanded key is left behind (MlDsa44.generateKeyPair keeps both).
            SuiteSignature.ML_DSA_44 -> {
                val seed = RandomInstance.bytes(SuiteSignature.SEED_SIZE)
                try {
                    SuiteSignature.ML_DSA_44.keyPairFromSeed(seed)
                } finally {
                    seed.fill(0)
                }
            }
        }

    override fun signatureKeyPairFromSeed(seed: ByteArray): SignatureKeyPair = requireSignature().keyPairFromSeed(seed)

    override fun signaturePublicKey(privateKey: ByteArray): ByteArray =
        when (requireSignature()) {
            SuiteSignature.ED25519 -> {
                Ed25519.publicFromPrivate(privateKey)
            }

            SuiteSignature.ML_DSA_44 -> {
                val kp = MlDsa44.keyPairFromSeed(privateKey)
                kp.privateKey.fill(0)
                kp.seed.fill(0)
                kp.publicKey
            }
        }

    override fun sign(
        privateKey: ByteArray,
        message: ByteArray,
    ): ByteArray =
        when (requireSignature()) {
            SuiteSignature.ED25519 -> {
                Ed25519.sign(message, privateKey)
            }

            SuiteSignature.ML_DSA_44 -> {
                // Hedged FIPS 204 signing over the expanded key, which is wiped right after.
                val kp = MlDsa44.keyPairFromSeed(privateKey)
                try {
                    MlDsa44.sign(kp.privateKey, message)
                } finally {
                    kp.privateKey.fill(0)
                    kp.seed.fill(0)
                }
            }
        }

    override fun verify(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean =
        when (requireSignature()) {
            SuiteSignature.ED25519 -> {
                try {
                    Ed25519.verify(message, signature, publicKey)
                } catch (_: IllegalArgumentException) {
                    false
                }
            }

            SuiteSignature.ML_DSA_44 -> {
                if (publicKey.size != MlDsa44.PUBLIC_KEY_SIZE || signature.size != MlDsa44.SIGNATURE_SIZE) {
                    false
                } else {
                    try {
                        MlDsa44.verify(publicKey, message, signature)
                    } catch (_: IllegalArgumentException) {
                        false
                    }
                }
            }
        }

    override fun isValidHpkePublicKey(publicKey: ByteArray): Boolean =
        when (kem) {
            null -> {
                false
            }

            HpkeKem.DHKEM_X25519_HKDF_SHA256 -> {
                SmallOrderX25519.isValidPublicKey(publicKey)
            }

            // XWing.isValidPublicKey's verdict, with the X25519 half looked up in the small-order
            // table instead of multiplied out: 90 us a key was most of a large join's validation.
            HpkeKem.XWING -> {
                publicKey.size == kemPublicKeyLength &&
                    MlKem768.isValidEncapsulationKey(publicKey.copyOfRange(0, MlKem768.ENCAPSULATION_KEY_SIZE)) &&
                    SmallOrderX25519.isValidPublicKey(publicKey.copyOfRange(MlKem768.ENCAPSULATION_KEY_SIZE, publicKey.size))
            }

            // KEMs crypto-kmp 2.3.0 added. No suite here names them yet; a key is checked the way
            // their own validators do, so a suite that adopts one inherits the right rule.
            HpkeKem.ML_KEM_1024 -> {
                publicKey.size == MlKem1024.ENCAPSULATION_KEY_SIZE && MlKem1024.isValidEncapsulationKey(publicKey)
            }

            HpkeKem.MLKEM1024_P384 -> {
                publicKey.size == MlKem1024P384.PUBLIC_KEY_SIZE && MlKem1024P384.isValidPublicKey(publicKey)
            }
        }

    override fun generateHpkeKeyPair(): HpkeKeyPair = requireHpke().generateKeyPair().let { (sk, pk) -> HpkeKeyPair(sk, pk) }

    override fun deriveHpkeKeyPair(ikm: ByteArray): HpkeKeyPair = requireHpke().deriveKeyPair(ikm).let { (sk, pk) -> HpkeKeyPair(sk, pk) }

    override fun hpkePublicKey(privateKey: ByteArray): ByteArray = requireHpke().publicKey(privateKey)

    override fun hpkeSeal(
        publicKey: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): HpkeCiphertext = requireHpke().seal(publicKey, info, aad, plaintext).let { HpkeCiphertext(it.enc, it.ciphertext) }

    override fun hpkeOpen(
        privateKey: ByteArray,
        kemOutput: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray = requireHpke().open(kemOutput, privateKey, info, aad, ciphertext)

    override fun hpkeExportSender(
        publicKey: ByteArray,
        info: ByteArray,
        exporterContext: ByteArray,
        length: Int,
    ): Pair<ByteArray, ByteArray> {
        val (enc, context) = requireHpke().setupSender(publicKey, info)
        return enc to context.export(exporterContext, length)
    }

    override fun hpkeExportReceiver(
        kemOutput: ByteArray,
        privateKey: ByteArray,
        info: ByteArray,
        exporterContext: ByteArray,
        length: Int,
    ): ByteArray = requireHpke().setupReceiver(kemOutput, privateKey, info).export(exporterContext, length)
}

/**
 * An ML-DSA-44 seed expanded once: [MlsCipherSuite.sign] expands it on every signature, which is
 * more than half the cost of one. Holds the expanded secret (about 28 KiB once it has signed)
 * until [wipe].
 */
private class MlDsa44SigningKey(
    seed: ByteArray,
    suite: MlsCipherSuite,
) : PreparedSigningKey(seed, suite) {
    private val expanded: MlDsa44.PrivateKey
    override val publicKey: ByteArray

    init {
        val kp = MlDsa44.keyPairFromSeed(seed)
        try {
            expanded = MlDsa44.PrivateKey.fromBytes(kp.privateKey)
            publicKey = kp.publicKey
        } finally {
            kp.privateKey.fill(0)
            kp.seed.fill(0)
        }
    }

    override fun signWithLabel(
        label: String,
        content: ByteArray,
    ): ByteArray = MlDsa44.sign(expanded, MlsCipherSuite.signContent(label, content))

    override fun wipe() = expanded.wipe()
}

/** `0x0020`, draft-ietf-mls-pq-ciphersuites. */
private object Suite0020 : ComposedSuite(
    0x0020,
    "MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44",
    SuiteHash.SHA384,
    SuiteAead.CHACHA20_POLY1305,
    HpkeKem.XWING,
    SuiteSignature.ML_DSA_44,
)

/** `0x0003`, for the RFC 9420 vectors only. */
private object Suite0003 : ComposedSuite(
    0x0003,
    "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519",
    SuiteHash.SHA256,
    SuiteAead.CHACHA20_POLY1305,
    HpkeKem.DHKEM_X25519_HKDF_SHA256,
    SuiteSignature.ED25519,
)

/** The hash and AEAD of `0x0007`, for the RFC 9420 hash-only vectors. */
private object Suite0007HashOnly : ComposedSuite(
    0x0007,
    "MLS_256_DHKEMP384_AES256GCM_SHA384_P384 (hash and AEAD only)",
    SuiteHash.SHA384,
    SuiteAead.AES_256_GCM,
    null,
    null,
)
