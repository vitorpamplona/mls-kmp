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
package com.vitorpamplona.mls.interop

import com.vitorpamplona.mls.JsonMapper
import com.vitorpamplona.mls.TestResourceLoader
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.framing.ContentType
import com.vitorpamplona.mls.framing.FramedContent
import com.vitorpamplona.mls.framing.Framing
import com.vitorpamplona.mls.framing.MlsMessage
import com.vitorpamplona.mls.framing.PrivateMessage
import com.vitorpamplona.mls.framing.PrivateMessageCodec
import com.vitorpamplona.mls.framing.PublicMessage
import com.vitorpamplona.mls.framing.Sender
import com.vitorpamplona.mls.framing.SenderType
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.framing.framedContent
import com.vitorpamplona.mls.group.GroupValidation
import com.vitorpamplona.mls.group.MlsGroupPolicy
import com.vitorpamplona.mls.hexToByteArray
import com.vitorpamplona.mls.messages.GroupContext
import com.vitorpamplona.mls.messages.PreSharedKeyId
import com.vitorpamplona.mls.messages.UpdatePath
import com.vitorpamplona.mls.schedule.KeySchedule
import com.vitorpamplona.mls.schedule.SecretTree
import com.vitorpamplona.mls.toHexKey
import com.vitorpamplona.mls.tree.BinaryTree
import com.vitorpamplona.mls.tree.RatchetTree
import com.vitorpamplona.mls.tree.TreeKem
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The RFC 9420 vectors of github.com/mlswg/mls-implementations for suites
 * other than `0x0001`, run through the same suite-parameterized engine that
 * `0x0020` uses. No public vector set covers a whole `0x0020` group yet, so
 * these check the plumbing every non-default suite goes through:
 *
 * - `0x0003` (X25519, ChaCha20-Poly1305, SHA-256, Ed25519): every vector,
 *   passive clients included, end to end through [com.vitorpamplona.mls.group.MlsGroup].
 *   ChaCha20-Poly1305 is the AEAD `0x0020` uses.
 * - `0x0007`'s SHA-384 and AES-256-GCM (its P-384 parts are not implemented):
 *   the vectors that need only the hash, KDF and AEAD, checking `Nh` = 48,
 *   the hash `0x0020` uses.
 */
class OtherSuitesInteropTest {
    private val suite3 = MlsCipherSuite.TEST_ONLY_X25519_CHACHA20POLY1305_SHA256_ED25519
    private val suite7 = MlsCipherSuite.TEST_ONLY_SHA384_AES256GCM_NO_KEM
    private val hashSuites = listOf(suite3, suite7)

    private inline fun <reified T> load(name: String): List<T> = JsonMapper.jsonInstance.decodeFromString<List<T>>(TestResourceLoader().loadString("mls/$name.json"))

    private fun <T> withTestSuites(block: () -> T): T {
        MlsCipherSuite.testOnlySuitesAccepted = true
        try {
            return block()
        } finally {
            MlsCipherSuite.testOnlySuitesAccepted = false
        }
    }

    private fun uint32(v: Long) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    @Test
    fun cryptoBasicsHashParts() {
        val all = load<CryptoBasicsVector>("crypto-basics")
        for (suite in hashSuites) {
            val v = all.single { it.cipherSuite == suite.id }
            assertEquals(v.refHash.out, suite.refHash(v.refHash.label, v.refHash.value.hexToByteArray()).toHexKey(), "$suite RefHash")
            val e = v.expandWithLabel
            assertEquals(e.out, suite.expandWithLabel(e.secret.hexToByteArray(), e.label, e.context.hexToByteArray(), e.length).toHexKey(), "$suite ExpandWithLabel")
            assertEquals(v.deriveSecret.out, suite.deriveSecret(v.deriveSecret.secret.hexToByteArray(), v.deriveSecret.label).toHexKey(), "$suite DeriveSecret")
            val t = v.deriveTreeSecret
            assertEquals(t.out, suite.expandWithLabel(t.secret.hexToByteArray(), t.label, uint32(t.generation), t.length).toHexKey(), "$suite DeriveTreeSecret")
        }
    }

    @Test
    fun cryptoBasicsSignAndEncryptSuite3() {
        val v = load<CryptoBasicsVector>("crypto-basics").single { it.cipherSuite == 3 }
        val s = v.signWithLabel
        assertTrue(suite3.verifyWithLabel(s.pub.hexToByteArray(), s.label, s.content.hexToByteArray(), s.signature.hexToByteArray()), "SignWithLabel verifies")
        // Ed25519 is deterministic: the vector's own signature comes back.
        // Ed25519 private keys go in as seed || public key, as the passive-client vectors do.
        val priv = s.priv.hexToByteArray() + s.pub.hexToByteArray()
        assertEquals(s.signature, suite3.signWithLabel(priv, s.label, s.content.hexToByteArray()).toHexKey(), "SignWithLabel")
        assertEquals(s.pub, suite3.signaturePublicKey(priv).toHexKey(), "signature public key")

        val e = v.encryptWithLabel
        val opened = suite3.decryptWithLabel(e.priv.hexToByteArray(), e.label, e.context.hexToByteArray(), e.kemOutput.hexToByteArray(), e.ciphertext.hexToByteArray())
        assertEquals(e.plaintext, opened.toHexKey(), "DecryptWithLabel of the vector")
        val ct = suite3.encryptWithLabel(e.pub.hexToByteArray(), e.label, e.context.hexToByteArray(), e.plaintext.hexToByteArray())
        assertEquals(e.plaintext, suite3.decryptWithLabel(e.priv.hexToByteArray(), e.label, e.context.hexToByteArray(), ct.kemOutput, ct.ciphertext).toHexKey(), "EncryptWithLabel round trip")
    }

    @Test
    fun keySchedule() {
        val all = load<KeyScheduleVector>("key-schedule")
        for (suite in hashSuites) {
            val v = all.single { it.cipherSuite == suite.id }
            var initSecret = v.initialInitSecret.hexToByteArray()
            for ((i, epoch) in v.epochs.withIndex()) {
                val s = KeySchedule(epoch.groupContext.hexToByteArray(), suite).deriveEpochSecrets(epoch.commitSecret.hexToByteArray(), initSecret, epoch.pskSecret.hexToByteArray())
                val at = "$suite epoch $i"
                assertEquals(epoch.joinerSecret, s.joinerSecret.toHexKey(), "$at joiner_secret")
                assertEquals(epoch.welcomeSecret, s.welcomeSecret.toHexKey(), "$at welcome_secret")
                assertEquals(epoch.senderDataSecret, s.senderDataSecret.toHexKey(), "$at sender_data_secret")
                assertEquals(epoch.encryptionSecret, s.encryptionSecret.toHexKey(), "$at encryption_secret")
                assertEquals(epoch.exporterSecret, s.exporterSecret.toHexKey(), "$at exporter_secret")
                assertEquals(epoch.epochAuthenticator, s.epochAuthenticator.toHexKey(), "$at epoch_authenticator")
                assertEquals(epoch.externalSecret, s.externalSecret.toHexKey(), "$at external_secret")
                assertEquals(epoch.confirmationKey, s.confirmationKey.toHexKey(), "$at confirmation_key")
                assertEquals(epoch.membershipKey, s.membershipKey.toHexKey(), "$at membership_key")
                assertEquals(epoch.resumptionPsk, s.resumptionPsk.toHexKey(), "$at resumption_psk")
                assertEquals(epoch.initSecret, s.initSecret.toHexKey(), "$at init_secret")
                if (suite === suite3) assertEquals(epoch.externalPub, suite.deriveHpkeKeyPair(s.externalSecret).publicKey.toHexKey(), "$at external_pub")
                val exported = KeySchedule.mlsExporter(s.exporterSecret, epoch.exporter.label, epoch.exporter.context.hexToByteArray(), epoch.exporter.length, suite)
                assertEquals(epoch.exporter.secret, exported.toHexKey(), "$at MLS-Exporter")
                initSecret = s.initSecret
            }
        }
    }

    @Test
    fun secretTree() {
        val all = load<SecretTreeVector>("secret-tree")
        for (suite in hashSuites) {
            val vectors = all.filter { it.cipherSuite == suite.id }
            assertTrue(vectors.isNotEmpty())
            for ((idx, v) in vectors.withIndex()) {
                // RFC 9420 §6.3.2: sender data key and nonce from the first Nh bytes of the ciphertext.
                val sd = v.senderData
                val sample = sd.ciphertext.hexToByteArray().copyOfRange(0, suite.hashLength)
                assertEquals(sd.key, suite.expandWithLabel(sd.senderDataSecret.hexToByteArray(), "key", sample, suite.aeadKeyLength).toHexKey(), "$suite vector $idx sender data key")
                assertEquals(sd.nonce, suite.expandWithLabel(sd.senderDataSecret.hexToByteArray(), "nonce", sample, suite.aeadNonceLength).toHexKey(), "$suite vector $idx sender data nonce")

                val app = SecretTree(v.encryptionSecret.hexToByteArray(), v.leaves.size, suite = suite)
                val hs = SecretTree(v.encryptionSecret.hexToByteArray(), v.leaves.size, suite = suite)
                for ((leaf, gens) in v.leaves.withIndex()) {
                    for (g in gens) {
                        val a = app.applicationKeyNonceForGeneration(leaf, g.generation)
                        assertEquals(g.applicationKey, a.key.toHexKey(), "$suite vector $idx leaf $leaf gen ${g.generation} application key")
                        assertEquals(g.applicationNonce, a.nonce.toHexKey(), "$suite vector $idx leaf $leaf gen ${g.generation} application nonce")
                        val h = hs.handshakeKeyNonceForGeneration(leaf, g.generation)
                        assertEquals(g.handshakeKey, h.key.toHexKey(), "$suite vector $idx leaf $leaf gen ${g.generation} handshake key")
                        assertEquals(g.handshakeNonce, h.nonce.toHexKey(), "$suite vector $idx leaf $leaf gen ${g.generation} handshake nonce")
                    }
                }
            }
        }
    }

    @Test
    fun pskSecret() {
        val all = load<PskSecretVector>("psk-secret")
        for (suite in hashSuites) {
            val vectors = all.filter { it.cipherSuite == suite.id }
            assertTrue(vectors.isNotEmpty())
            for ((idx, v) in vectors.withIndex()) {
                val psks = v.psks.map { PreSharedKeyId.External(it.pskId.hexToByteArray(), it.pskNonce.hexToByteArray()) to it.psk.hexToByteArray() }
                assertEquals(v.pskSecret, KeySchedule.pskSecret(psks, suite).toHexKey(), "$suite vector $idx (${v.psks.size} PSKs)")
            }
        }
    }

    @Test
    fun transcriptHashes() {
        val all = load<TranscriptHashVector>("transcript-hashes")
        for (suite in hashSuites) {
            val v = all.single { it.cipherSuite == suite.id }
            val content = v.authenticatedContent.hexToByteArray()
            val tagSize = 1 + suite.hashLength
            val confirmed = suite.hash(v.interimTranscriptHashBefore.hexToByteArray() + content.copyOfRange(0, content.size - tagSize))
            assertEquals(v.confirmedTranscriptHashAfter, confirmed.toHexKey(), "$suite confirmed_transcript_hash")
            val interim = suite.hash(confirmed + content.copyOfRange(content.size - tagSize, content.size))
            assertEquals(v.interimTranscriptHashAfter, interim.toHexKey(), "$suite interim_transcript_hash")

            // The confirmation tag is MAC(confirmation_key, confirmed_transcript_hash).
            val tag = content.copyOfRange(content.size - suite.hashLength, content.size)
            assertEquals(tag.toHexKey(), suite.mac(v.confirmationKey.hexToByteArray(), confirmed).toHexKey(), "$suite confirmation_tag")
        }
    }

    // --- 0x0003 only: everything that needs a KEM or a signature ---

    private fun context(v: MessageProtectionVector) =
        GroupContext(
            cipherSuite = 3,
            groupId = v.groupId.hexToByteArray(),
            epoch = v.epoch,
            treeHash = v.treeHash.hexToByteArray(),
            confirmedTranscriptHash = v.confirmedTranscriptHash.hexToByteArray(),
        ).toTlsBytes()

    @Test
    fun messageProtectionSuite3() {
        val v = load<MessageProtectionVector>("message-protection").single { it.cipherSuite == 3 }
        val pubKey = v.signaturePub.hexToByteArray()
        val signingKey = v.signaturePriv.hexToByteArray() + pubKey
        val sender = Sender(SenderType.MEMBER, 1)

        fun openPublic(bytes: ByteArray): ByteArray {
            val pub = PublicMessage.decodeTls(TlsReader(MlsMessage.decodeTls(TlsReader(bytes)).payload))
            val content = pub.framedContent()
            assertContentEquals(Framing.membershipTag(v.membershipKey.hexToByteArray(), content, context(v), pub.signature, pub.confirmationTag, suite3), pub.membershipTag, "membership_tag")
            assertTrue(Framing.verify(pubKey, WireFormat.PUBLIC_MESSAGE, content, context(v), pub.signature, suite3), "PublicMessage signature")
            return pub.content
        }

        fun openPrivate(bytes: ByteArray): ByteArray {
            val msg = MlsMessage.decodeTls(TlsReader(bytes))
            assertEquals(WireFormat.PRIVATE_MESSAGE, msg.wireFormat)
            val priv = PrivateMessage.decodeTls(TlsReader(msg.payload))
            val tree = SecretTree(v.encryptionSecret.hexToByteArray(), 2, suite = suite3)
            val sd = PrivateMessageCodec.openSenderData(priv, v.senderDataSecret.hexToByteArray(), suite3)
            assertEquals(1, sd.leafIndex)
            val keyNonce = if (priv.contentType == ContentType.APPLICATION) tree.applicationKeyNonceForGeneration(1, sd.generation) else tree.handshakeKeyNonceForGeneration(1, sd.generation)
            val opened = PrivateMessageCodec.openContent(priv, sd, keyNonce, suite3)
            assertTrue(Framing.verify(pubKey, WireFormat.PRIVATE_MESSAGE, opened.content, context(v), opened.signature, suite3), "PrivateMessage signature")
            return opened.content.body
        }

        fun sealPrivate(
            type: ContentType,
            raw: ByteArray,
        ): ByteArray {
            val content = FramedContent(v.groupId.hexToByteArray(), v.epoch, sender, ByteArray(0), type, raw)
            val signature = Framing.sign(signingKey, WireFormat.PRIVATE_MESSAGE, content, context(v), suite3)
            val tag = if (type == ContentType.COMMIT) ByteArray(suite3.hashLength) { 7 } else null
            val tree = SecretTree(v.encryptionSecret.hexToByteArray(), 2, suite = suite3)
            val keyNonce = if (type == ContentType.APPLICATION) tree.nextApplicationKeyNonce(1) else tree.nextHandshakeKeyNonce(1)
            return MlsMessage.fromPrivateMessage(PrivateMessageCodec.seal(content, signature, tag, keyNonce, v.senderDataSecret.hexToByteArray(), paddingLength = 13, suite = suite3)).toTlsBytes()
        }

        val cases =
            listOf(
                Triple(ContentType.PROPOSAL, v.proposal, v.proposalPub to v.proposalPriv),
                Triple(ContentType.COMMIT, v.commit, v.commitPub to v.commitPriv),
                Triple(ContentType.APPLICATION, v.application, null to v.applicationPriv),
            )
        for ((type, raw, messages) in cases) {
            messages.first?.let { assertEquals(raw, openPublic(it.hexToByteArray()).toHexKey(), "$type PublicMessage") }
            assertEquals(raw, openPrivate(messages.second.hexToByteArray()).toHexKey(), "$type PrivateMessage")
            assertEquals(raw, openPrivate(sealPrivate(type, raw.hexToByteArray())).toHexKey(), "$type own PrivateMessage")
        }
    }

    @Test
    fun treeKemSuite3() {
        val vectors = load<TreeKemVector>("treekem").filter { it.cipherSuite == 3 }
        assertTrue(vectors.isNotEmpty())
        var decrypted = 0
        for ((idx, v) in vectors.withIndex()) {
            fun keysOf(leaf: TreeKemLeafPrivate): Map<Int, ByteArray> =
                leaf.pathSecrets.associate { it.node to TreeKem.nodeKeyPair(it.pathSecret.hexToByteArray(), suite3).first } +
                    (BinaryTree.leafToNode(leaf.index) to leaf.encryptionPriv.hexToByteArray())

            fun ctx(treeHash: ByteArray) = GroupContext(cipherSuite = 3, groupId = v.groupId.hexToByteArray(), epoch = v.epoch, treeHash = treeHash, confirmedTranscriptHash = v.confirmedTranscriptHash.hexToByteArray()).toTlsBytes()

            for ((p, u) in v.updatePaths.withIndex()) {
                val tree = RatchetTree.decodeTls(TlsReader(v.ratchetTree.hexToByteArray()))
                val path = UpdatePath.decodeTls(TlsReader(u.updatePath.hexToByteArray()))
                tree.setLeaf(u.sender, path.leafNode)
                val leafParentHash = TreeKem.mergePathKeys(tree, u.sender, path.nodes.map { it.encryptionKey }, suite3)
                assertEquals(path.leafNode.parentHash?.toHexKey(), leafParentHash.toHexKey(), "vector $idx path $p: leaf parent_hash")
                assertEquals(u.treeHashAfter, tree.treeHash(suite3).toHexKey(), "vector $idx path $p: tree_hash_after")
                val c = ctx(tree.treeHash(suite3))
                for (leaf in v.leavesPrivate) {
                    if (leaf.index == u.sender) continue
                    val keys = keysOf(leaf)
                    val r = TreeKem.decryptPathSecrets(tree, u.sender, leaf.index, path, emptySet(), c, suite3) { keys[it] }
                    assertEquals(u.commitSecret, r.commitSecret.toHexKey(), "vector $idx path $p leaf ${leaf.index}: commit_secret")
                    decrypted++
                }
            }

            for (sender in v.leavesPrivate) {
                val tree = RatchetTree.decodeTls(TlsReader(v.ratchetTree.hexToByteArray()))
                val generated = TreeKem.generate(tree, sender.index, suite = suite3)
                TreeKem.mergePathKeys(tree, sender.index, generated.nodeKeys.map { it.second }, suite3)
                val c = ctx(tree.treeHash(suite3))
                val path = UpdatePath(tree.getLeaf(sender.index)!!, TreeKem.encryptPathSecrets(tree, sender.index, generated, emptySet(), c, suite3))
                for (receiver in v.leavesPrivate) {
                    if (receiver.index == sender.index) continue
                    val keys = keysOf(receiver)
                    val r = TreeKem.decryptPathSecrets(tree, sender.index, receiver.index, path, emptySet(), c, suite3) { keys[it] }
                    assertEquals(generated.commitSecret.toHexKey(), r.commitSecret.toHexKey(), "vector $idx: leaf ${receiver.index} decrypting ${sender.index}'s path")
                }
            }
        }
        assertTrue(decrypted > 0)
    }

    @Test
    fun treeValidationSuite3() =
        withTestSuites {
            val vectors = load<TreeValidationVector>("tree-validation").filter { it.cipherSuite == 3 }
            assertTrue(vectors.isNotEmpty())
            for ((idx, v) in vectors.withIndex()) {
                val tree = RatchetTree.decodeTls(TlsReader(v.tree.hexToByteArray()))
                val leaves = (v.treeHashes.size + 1) / 2
                assertEquals(v.treeHashes[BinaryTree.root(leaves)], tree.treeHashWithLeafCount(leaves, suite3).toHexKey(), "vector $idx root tree hash")
                val context = GroupContext(cipherSuite = 3, groupId = v.groupId.hexToByteArray(), epoch = 0, treeHash = tree.treeHash(suite3), confirmedTranscriptHash = ByteArray(0))
                try {
                    GroupValidation.validateTree(tree, context, MlsGroupPolicy.Permissive)
                } catch (e: Exception) {
                    throw AssertionError("vector $idx: ${e.message}", e)
                }
            }
        }

    private fun passive(name: String) =
        withTestSuites {
            val vectors = load<PassiveClientVector>(name).filter { it.cipherSuite == 3 }
            assertTrue(vectors.isNotEmpty(), "No cipher_suite==3 $name vectors")
            val failures = vectors.withIndex().mapNotNull { (i, v) -> PassiveClientRunner.run(v)?.let { "$name[$i]: $it" } }
            assertTrue(failures.isEmpty(), "${failures.size} of ${vectors.size} vectors failed:\n" + failures.joinToString("\n"))
        }

    @Test
    fun passiveClientWelcomeSuite3() = passive("passive-client-welcome")

    @Test
    fun passiveClientHandlingCommitSuite3() = passive("passive-client-handling-commit")

    /** Outside the test switch, `0x0003` is an unsupported suite like any other. */
    @Test
    fun suite3IsNotSupportedOutsideTests() {
        assertEquals(null, MlsCipherSuite.forIdOrNull(3))
        assertEquals(listOf(1, 0x20), MlsCipherSuite.SUPPORTED_IDS)
    }
}
