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
package com.vitorpamplona.mls.messages

import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsSerializable
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.mls.tree.LeafNode

/**
 * MLS KeyPackage (RFC 9420 Section 10).
 *
 * Published by users who want to be added to groups. Contains:
 * - Protocol version and ciphersuite
 * - HPKE init_key (one-time use for Welcome message encryption)
 * - LeafNode (credential, encryption key, capabilities)
 * - Extensions
 * - Signature over KeyPackageTBS
 *
 * ```
 * struct {
 *     ProtocolVersion version;
 *     CipherSuite cipher_suite;
 *     HPKEPublicKey init_key;
 *     LeafNode leaf_node;
 *     Extension extensions<V>;
 *     opaque signature<V>;
 * } KeyPackage;
 * ```
 */
public data class MlsKeyPackage(
    val version: Int = 1,
    val cipherSuite: Int = 1,
    val initKey: ByteArray,
    val leafNode: LeafNode,
    val extensions: List<Extension> = emptyList(),
    val signature: ByteArray,
) : TlsSerializable {
    override fun encodeTls(writer: TlsWriter) {
        writer.putUint16(version)
        writer.putUint16(cipherSuite)
        writer.putOpaqueVarInt(initKey)
        leafNode.encodeTls(writer)
        writer.putVectorVarInt(extensions)
        writer.putOpaqueVarInt(signature)
    }

    /**
     * Compute the KeyPackage reference (RFC 9420 Section 5.2).
     * Used to identify which KeyPackage was consumed.
     */
    public fun reference(): ByteArray {
        val encoded = toTlsBytes()
        return MlsCipherSuite.forId(cipherSuite).refHash("MLS 1.0 KeyPackage Reference", encoded)
    }

    /**
     * True when this KeyPackage is marked last resort, in either carrier.
     *
     * The two profiles say it differently and a KeyPackage may be read under
     * either: the MIP-era profile sets the MLS Extensions draft extension type
     * `0x000A` directly on the KeyPackage, while the current profile carries a
     * `last_resort_key_package` component inside the KeyPackage-level
     * `app_data_dictionary` (`0x0006`).
     *
     * A last-resort KeyPackage is explicitly NOT single-use: OpenMLS skips
     * `delete_key_package` for one, and MDK — which marks every KeyPackage it
     * publishes last resort — invites from the copy cached in its directory.
     * Anything that consumes a KeyPackage has to check this before discarding
     * the bundle.
     */
    public fun isLastResort(): Boolean =
        extensions.any { it.extensionType == LAST_RESORT_EXTENSION_TYPE } ||
            AppDataDictionary.fromExtensionsOrEmpty(extensions).contains(ComponentsList.LAST_RESORT_KEY_PACKAGE_ID)

    /**
     * Encode the TBS (to-be-signed) portion for signature verification.
     */
    public fun encodeTbs(): ByteArray {
        val writer = TlsWriter()
        writer.putUint16(version)
        writer.putUint16(cipherSuite)
        writer.putOpaqueVarInt(initKey)
        leafNode.encodeTls(writer)
        writer.putVectorVarInt(extensions)
        return writer.toByteArray()
    }

    /**
     * Verify the KeyPackage signature (RFC 9420 Section 10).
     * The signature is over KeyPackageTBS using the LeafNode's signature key.
     */
    public fun verifySignature(): Boolean {
        val tbs = encodeTbs()
        val suite = MlsCipherSuite.forIdOrNull(cipherSuite) ?: return false
        return suite.verifyWithLabel(
            leafNode.signatureKey,
            "KeyPackageTBS",
            tbs,
            signature,
        )
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is MlsKeyPackage) return false
        return version == other.version &&
            cipherSuite == other.cipherSuite &&
            initKey.contentEquals(other.initKey) &&
            leafNode == other.leafNode
    }

    override fun hashCode(): Int {
        var result = version
        result = 31 * result + cipherSuite
        result = 31 * result + initKey.contentHashCode()
        return result
    }

    public companion object {
        /**
         * `last_resort` KeyPackage extension (MLS Extensions draft). Marks a
         * KeyPackage as reusable rather than single-use.
         */
        public const val LAST_RESORT_EXTENSION_TYPE: Int = 0x000A

        public fun decodeTls(reader: TlsReader): MlsKeyPackage {
            val version = reader.readUint16()
            require(version == 1) { "Unsupported MLS version: $version" }
            val cipherSuite = reader.readUint16()
            require(MlsCipherSuite.forIdOrNull(cipherSuite) != null) {
                "Unsupported ciphersuite: $cipherSuite (this engine implements ${MlsCipherSuite.SUPPORTED_IDS.joinToString { "0x" + it.toString(16).padStart(4, '0') }})"
            }
            return MlsKeyPackage(
                version = version,
                cipherSuite = cipherSuite,
                initKey = reader.readOpaqueVarInt(),
                leafNode = LeafNode.decodeTls(reader),
                extensions = reader.readVectorVarInt { Extension.decodeTls(it) },
                signature = reader.readOpaqueVarInt(),
            )
        }
    }
}

/**
 * A KeyPackage bundled with its private keys (for the owner).
 *
 * Kept locally until a Welcome for [keyPackage] arrives, which may be days
 * after it was published: [KeyPackageBundleCodec] gives the bytes to keep, and
 * they hold private keys, so store them as carefully as group state. Never sent.
 */
public data class KeyPackageBundle(
    val keyPackage: MlsKeyPackage,
    val initPrivateKey: ByteArray,
    val encryptionPrivateKey: ByteArray,
    val signaturePrivateKey: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KeyPackageBundle) return false
        return keyPackage == other.keyPackage
    }

    override fun hashCode(): Int = keyPackage.hashCode()
}
