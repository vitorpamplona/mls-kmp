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
import com.vitorpamplona.mls.crypto.HpkeCiphertext
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.tree.Extension

/**
 * MLS Welcome message (RFC 9420 Section 12.4.3.1).
 *
 * Sent to new members to bootstrap them into the group. Contains:
 * - Ciphersuite identifier
 * - Per-recipient encrypted group secrets (one per added member)
 * - Encrypted GroupInfo (shared, encrypted with welcome_secret)
 *
 * ```
 * struct {
 *     CipherSuite cipher_suite;
 *     EncryptedGroupSecrets secrets<V>;
 *     opaque encrypted_group_info<1..2^32-1>;
 * } Welcome;
 * ```
 */
public data class Welcome(
    val cipherSuite: Int,
    val secrets: List<EncryptedGroupSecrets>,
    val encryptedGroupInfo: ByteArray,
) : TlsSerializable {
    override fun encodeTls(writer: TlsWriter) {
        writer.putUint16(cipherSuite)
        writer.putVectorVarInt(secrets)
        writer.putOpaqueVarInt(encryptedGroupInfo)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Welcome) return false
        return cipherSuite == other.cipherSuite && encryptedGroupInfo.contentEquals(other.encryptedGroupInfo)
    }

    override fun hashCode(): Int = encryptedGroupInfo.contentHashCode()

    public companion object {
        public fun decodeTls(reader: TlsReader): Welcome =
            Welcome(
                cipherSuite = reader.readUint16(),
                secrets = reader.readVectorVarInt { EncryptedGroupSecrets.decodeTls(it) },
                encryptedGroupInfo = reader.readOpaqueVarInt(),
            )
    }
}

/**
 * Per-recipient encrypted group secrets in a Welcome message.
 *
 * ```
 * struct {
 *     opaque key_package_ref<V>;
 *     HPKECiphertext encrypted_group_secrets;
 * } EncryptedGroupSecrets;
 * ```
 */
public data class EncryptedGroupSecrets(
    val newMember: ByteArray,
    val encryptedGroupSecrets: HpkeCiphertext,
) : TlsSerializable {
    override fun encodeTls(writer: TlsWriter) {
        writer.putOpaqueVarInt(newMember)
        encryptedGroupSecrets.encodeTls(writer)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EncryptedGroupSecrets) return false
        return newMember.contentEquals(other.newMember)
    }

    override fun hashCode(): Int = newMember.contentHashCode()

    public companion object {
        public fun decodeTls(reader: TlsReader): EncryptedGroupSecrets =
            EncryptedGroupSecrets(
                newMember = reader.readOpaqueVarInt(),
                encryptedGroupSecrets = HpkeCiphertext.decodeTls(reader),
            )
    }
}

/**
 * MLS GroupInfo (RFC 9420 Section 12.4.3).
 *
 * Describes the group state for new members joining via Welcome.
 *
 * ```
 * struct {
 *     GroupContext group_context;
 *     Extension extensions<V>;
 *     opaque confirmation_tag<V>;
 *     uint32 signer;
 *     opaque signature<V>;
 * } GroupInfo;
 * ```
 */
public data class GroupInfo(
    val groupContext: GroupContext,
    val extensions: List<Extension>,
    val confirmationTag: ByteArray,
    val signer: Int,
    val signature: ByteArray,
) : TlsSerializable {
    override fun encodeTls(writer: TlsWriter) {
        groupContext.encodeTls(writer)
        writer.putVectorVarInt(extensions)
        writer.putOpaqueVarInt(confirmationTag)
        writer.putUint32(signer.toLong())
        writer.putOpaqueVarInt(signature)
    }

    /**
     * Encode the TBS (to-be-signed) portion for signature verification.
     * GroupInfoTBS = GroupContext || extensions || confirmationTag || signer
     */
    public fun encodeTbs(): ByteArray {
        val writer = TlsWriter()
        groupContext.encodeTls(writer)
        writer.putVectorVarInt(extensions)
        writer.putOpaqueVarInt(confirmationTag)
        writer.putUint32(signer.toLong())
        return writer.toByteArray()
    }

    /**
     * Verify the GroupInfo signature (RFC 9420 Section 12.4.3.1).
     * The signature is over GroupInfoTBS using the signer's LeafNode.signatureKey.
     *
     * @param signerSignatureKey the public signature key of the signer (from the ratchet tree)
     */
    public fun verifySignature(signerSignatureKey: ByteArray): Boolean {
        val tbs = encodeTbs()
        val suite = MlsCipherSuite.forIdOrNull(groupContext.cipherSuite) ?: return false
        return suite.verifyWithLabel(
            signerSignatureKey,
            "GroupInfoTBS",
            tbs,
            signature,
        )
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is GroupInfo) return false
        return groupContext == other.groupContext && signer == other.signer
    }

    override fun hashCode(): Int = groupContext.hashCode()

    public companion object {
        public fun decodeTls(reader: TlsReader): GroupInfo =
            GroupInfo(
                groupContext = GroupContext.decodeTls(reader),
                extensions = reader.readVectorVarInt { Extension.decodeTls(it) },
                confirmationTag = reader.readOpaqueVarInt(),
                signer = reader.readIndex(),
                signature = reader.readOpaqueVarInt(),
            )
    }
}

/**
 * MLS GroupContext (RFC 9420 Section 8.1).
 *
 * Identifies a specific group state. Included in key derivations and signatures.
 *
 * ```
 * struct {
 *     ProtocolVersion version = mls10;
 *     CipherSuite cipher_suite;
 *     opaque group_id<V>;
 *     uint64 epoch;
 *     opaque tree_hash<V>;
 *     opaque confirmed_transcript_hash<V>;
 *     Extension extensions<V>;
 * } GroupContext;
 * ```
 */
public data class GroupContext(
    val version: Int = 1,
    val cipherSuite: Int = 1,
    val groupId: ByteArray,
    val epoch: Long,
    val treeHash: ByteArray,
    val confirmedTranscriptHash: ByteArray,
    val extensions: List<Extension> = emptyList(),
) : TlsSerializable {
    override fun encodeTls(writer: TlsWriter) {
        writer.putUint16(version)
        writer.putUint16(cipherSuite)
        writer.putOpaqueVarInt(groupId)
        writer.putUint64(epoch)
        writer.putOpaqueVarInt(treeHash)
        writer.putOpaqueVarInt(confirmedTranscriptHash)
        writer.putVectorVarInt(extensions)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is GroupContext) return false
        return groupId.contentEquals(other.groupId) && epoch == other.epoch
    }

    override fun hashCode(): Int {
        var result = groupId.contentHashCode()
        result = 31 * result + epoch.hashCode()
        return result
    }

    public companion object {
        public fun decodeTls(reader: TlsReader): GroupContext =
            GroupContext(
                version = reader.readUint16(),
                cipherSuite = reader.readUint16(),
                groupId = reader.readOpaqueVarInt(),
                epoch = reader.readUint64(),
                treeHash = reader.readOpaqueVarInt(),
                confirmedTranscriptHash = reader.readOpaqueVarInt(),
                extensions = reader.readVectorVarInt { Extension.decodeTls(it) },
            )
    }
}

/**
 * RFC 9420 §12.4.3.1 GroupSecrets, HPKE-sealed to each joiner's init_key:
 *
 * ```
 * struct {
 *   opaque joiner_secret<V>;
 *   optional<PathSecret> path_secret;
 *   PreSharedKeyID psks<V>;
 * } GroupSecrets;
 * ```
 */
public data class GroupSecrets(
    val joinerSecret: ByteArray,
    val pathSecret: ByteArray?,
    val psks: List<PreSharedKeyId> = emptyList(),
) : TlsSerializable {
    override fun encodeTls(writer: TlsWriter) {
        writer.putOpaqueVarInt(joinerSecret)
        if (pathSecret != null) {
            writer.putUint8(1)
            writer.putOpaqueVarInt(pathSecret)
        } else {
            writer.putUint8(0)
        }
        writer.putVectorVarInt(psks)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is GroupSecrets) return false
        return joinerSecret.contentEquals(other.joinerSecret)
    }

    override fun hashCode(): Int = joinerSecret.contentHashCode()

    public companion object {
        public fun decodeTls(reader: TlsReader): GroupSecrets {
            val joinerSecret = reader.readOpaqueVarInt()
            val pathSecret = reader.readOptional { it.readOpaqueVarInt() }
            val psks = reader.readVectorVarInt { PreSharedKeyId.decodeTls(it) }
            return GroupSecrets(joinerSecret, pathSecret, psks)
        }
    }
}
