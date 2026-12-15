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

import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.mls.JsonMapper
import com.vitorpamplona.mls.TestResourceLoader
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.hexToByteArray
import com.vitorpamplona.mls.interop.KeyScheduleVector
import com.vitorpamplona.mls.messages.MlsKeyPackage
import com.vitorpamplona.mls.schedule.KeySchedule
import com.vitorpamplona.mls.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` (`0x0020`,
 * draft-ietf-mls-pq-ciphersuites-08): X-Wing, HKDF-SHA384, ChaCha20-Poly1305,
 * SHA-384, ML-DSA-44.
 *
 * Independent vectors here: OpenMLS's `key-schedule-pq.json` entry for
 * `0x0020` (openmls rev d8f4c85cd43e8ee62723e4ba1d28ec618dd90562,
 * `openmls/test_vectors/key-schedule-pq.json`, sha256
 * 6f153f3446db3caf9198821abd470dfcdef7f15e2a094cf710d68645dff5c291; only that
 * entry is copied, its hex lowercased), which
 * also pins `external_pub`, an X-Wing DeriveKeyPair; and MDK's
 * `pq_provider_kats.rs` X-Wing DeriveKeyPair KAT. The rest are whole-group
 * flows, which the mlswg interop runner checks against OpenMLS.
 */
class PostQuantumSuiteTest {
    private val pq = MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44

    @Test
    fun parameters() {
        assertEquals(0x0020, pq.id)
        assertEquals(48, pq.hashLength)
        assertEquals(32, pq.aeadKeyLength)
        assertEquals(12, pq.aeadNonceLength)
        assertEquals(1216, pq.kemPublicKeyLength)
        assertEquals(32, pq.kemPrivateKeyLength)
        assertEquals(1312, pq.signaturePublicKeyLength)
        assertTrue(pq.isPostQuantum)
        assertFalse(MlsCipherSuite.DEFAULT.isPostQuantum)
        assertEquals(pq, MlsCipherSuite.forId(0x0020))
        assertEquals(null, MlsCipherSuite.forIdOrNull(0x0021))
    }

    @Test
    fun openMlsKeyScheduleVector() {
        val v =
            JsonMapper.jsonInstance
                .decodeFromString<List<KeyScheduleVector>>(TestResourceLoader().loadString("mls/openmls-key-schedule-pq-0x0020.json"))
                .single { it.cipherSuite == 0x0020 }
        var initSecret = v.initialInitSecret.hexToByteArray()
        for ((i, epoch) in v.epochs.withIndex()) {
            val s = KeySchedule(epoch.groupContext.hexToByteArray(), pq).deriveEpochSecrets(epoch.commitSecret.hexToByteArray(), initSecret, epoch.pskSecret.hexToByteArray())
            val at = "epoch $i"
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
            assertEquals(epoch.externalPub, pq.deriveHpkeKeyPair(s.externalSecret).publicKey.toHexKey(), "$at external_pub")
            val exported = KeySchedule.mlsExporter(s.exporterSecret, epoch.exporter.label, epoch.exporter.context.hexToByteArray(), epoch.exporter.length, pq)
            assertEquals(epoch.exporter.secret, exported.toHexKey(), "$at MLS-Exporter")
            initSecret = s.initSecret
        }
    }

    /** MDK `crates/cgka-engine/tests/engine/pq_provider_kats.rs`, `HPKE_PQ_KATS[0]` (X-Wing). */
    @Test
    fun mdkXWingDeriveKeyPairKat() {
        val kp = pq.deriveHpkeKeyPair("c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0".hexToByteArray())
        assertEquals("b6bfa0299b955e85224df2e468f29eeab377ff3b96d4462b39447a22d32b91be", kp.privateKey.toHexKey())
        assertEquals("ad42b3d8669605eb351273b945e2f4bfe62986517b411e606c225d96d4de9099", sha256(kp.publicKey).toHexKey())
        assertContentEquals(kp.publicKey, pq.hpkePublicKey(kp.privateKey))
    }

    @Test
    fun signaturesAndLabeledEncryption() {
        val kp = pq.generateSignatureKeyPair()
        assertEquals(32, kp.privateKey.size, "ML-DSA-44 private keys are the FIPS 204 seed, as OpenMLS stores them")
        assertContentEquals(kp.publicKey, pq.signaturePublicKey(kp.privateKey))
        val content = "content".encodeToByteArray()
        val sig = pq.signWithLabel(kp.privateKey, "LeafNodeTBS", content)
        assertEquals(2420, sig.size)
        assertTrue(pq.verifyWithLabel(kp.publicKey, "LeafNodeTBS", content, sig))
        assertFalse(pq.verifyWithLabel(kp.publicKey, "KeyPackageTBS", content, sig))
        assertFalse(pq.verifyWithLabel(kp.publicKey, "LeafNodeTBS", "other".encodeToByteArray(), sig))
        assertFalse(pq.verifyWithLabel(kp.publicKey.copyOf(32), "LeafNodeTBS", content, sig), "a wrong-size key fails instead of throwing")

        val hpke = pq.generateHpkeKeyPair()
        val ct = pq.encryptWithLabel(hpke.publicKey, "UpdatePathNode", "ctx".encodeToByteArray(), "secret".encodeToByteArray())
        assertEquals(1120, ct.kemOutput.size)
        assertEquals("secret", pq.decryptWithLabel(hpke.privateKey, "UpdatePathNode", "ctx".encodeToByteArray(), ct.kemOutput, ct.ciphertext).decodeToString())
    }

    private fun keyPackage(name: String) = MlsGroup.createKeyPackage(name.encodeToByteArray(), pq)

    private fun assertSameEpoch(vararg groups: MlsGroup) {
        for (g in groups) {
            assertEquals(groups.first().epoch, g.epoch)
            assertContentEquals(groups.first().epochAuthenticator, g.epochAuthenticator, "epoch authenticators diverged")
        }
    }

    private fun assertTalk(
        from: MlsGroup,
        to: MlsGroup,
    ) {
        val text = "from ${from.leafIndex} to ${to.leafIndex} at ${from.epoch}"
        assertEquals(text, to.decrypt(from.encrypt(text.encodeToByteArray())).content.decodeToString())
    }

    @Test
    fun keyPackageIsOfTheSuite() {
        val b = keyPackage("bob")
        val kp = b.keyPackage
        assertEquals(0x0020, kp.cipherSuite)
        assertEquals(1216, kp.initKey.size)
        assertEquals(1312, kp.leafNode.signatureKey.size)
        assertTrue(0x0020 in kp.leafNode.capabilities.ciphersuites)
        assertEquals(48, kp.reference().size, "KeyPackageRef is Nh bytes")
        assertTrue(kp.verifySignature())
        val decoded = MlsKeyPackage.decodeTls(TlsReader(kp.toTlsBytes()))
        assertContentEquals(kp.toTlsBytes(), decoded.toTlsBytes())
    }

    @Test
    fun createAddTalkCommitRemove() {
        val alice = MlsGroup.create("alice".encodeToByteArray(), cipherSuite = pq)
        assertEquals(pq, alice.cipherSuite)
        val b = keyPackage("bob")
        val c = keyPackage("carol")
        val add = alice.addMembers(listOf(b.keyPackage.toTlsBytes(), c.keyPackage.toTlsBytes()))
        val bob = MlsGroup.processWelcome(add.welcomeBytes!!, b)
        val carol = MlsGroup.processWelcome(add.welcomeBytes, c)
        assertSameEpoch(alice, bob, carol)
        assertEquals(pq, bob.cipherSuite)
        assertTalk(alice, bob)
        assertTalk(bob, carol)
        assertTalk(carol, alice)

        // A commit with a path, from a joiner.
        bob.commit().also {
            alice.processFramedCommit(it.framedCommitBytes)
            carol.processFramedCommit(it.framedCommitBytes)
        }
        assertSameEpoch(alice, bob, carol)
        assertTalk(carol, bob)

        // A proposal by reference, then signing-key rotation.
        val rotate = carol.proposalMessage(carol.proposeSigningKeyRotation(), WireFormat.PRIVATE_MESSAGE)
        alice.processMessage(rotate)
        bob.processMessage(rotate)
        carol.processMessage(rotate)
        alice.commit().also {
            bob.processFramedCommit(it.framedCommitBytes)
            carol.processFramedCommit(it.framedCommitBytes)
        }
        assertSameEpoch(alice, bob, carol)
        assertTalk(carol, alice)

        val exporter = alice.exporterSecret("marmot", "group-event".encodeToByteArray(), 32)
        assertContentEquals(exporter, carol.exporterSecret("marmot", "group-event".encodeToByteArray(), 32))

        alice.removeMember(bob.leafIndex).also { carol.processFramedCommit(it.framedCommitBytes) }
        assertSameEpoch(alice, carol)
        assertTalk(alice, carol)
    }

    @Test
    fun externalJoinAndPsk() {
        val alice = MlsGroup.create("alice".encodeToByteArray(), cipherSuite = pq)
        val b = keyPackage("bob")
        val bob = MlsGroup.processWelcome(alice.addMember(b.keyPackage.toTlsBytes()).welcomeBytes!!, b)

        val join = MlsGroup.externalJoin(alice.groupInfoMessage(), "zara".encodeToByteArray())
        alice.processFramedCommit(join.framedCommitBytes)
        bob.processFramedCommit(join.framedCommitBytes)
        assertSameEpoch(alice, bob, join.group)
        assertTalk(join.group, bob)

        val pskId = "psk".encodeToByteArray()
        val psk = ByteArray(48) { 9 }
        for (g in listOf(alice, bob, join.group)) g.registerPsk(pskId, psk)
        alice.proposePsk(pskId)
        alice.commit().also {
            bob.processFramedCommit(it.framedCommitBytes)
            join.group.processFramedCommit(it.framedCommitBytes)
        }
        assertSameEpoch(alice, bob, join.group)
        assertTalk(bob, join.group)
    }

    @Test
    fun saveAndRestore() {
        val alice = MlsGroup.create("alice".encodeToByteArray(), cipherSuite = pq)
        val b = keyPackage("bob")
        val bob = MlsGroup.processWelcome(alice.addMember(b.keyPackage.toTlsBytes()).welcomeBytes!!, b)
        val message = alice.encrypt("before".encodeToByteArray())

        val restoredBob = MlsGroup.restore(MlsGroupState.decodeTls(bob.saveState().encodeTls()))
        assertEquals(pq, restoredBob.cipherSuite)
        assertEquals("before", restoredBob.decrypt(message).content.decodeToString())
        val restoredAlice = MlsGroup.restore(MlsGroupState.decodeTls(alice.saveState().encodeTls()))
        restoredAlice.commit().also { restoredBob.processFramedCommit(it.framedCommitBytes) }
        assertSameEpoch(restoredAlice, restoredBob)
        assertTalk(restoredBob, restoredAlice)
    }

    @Test
    fun publicGroupObservesAPqGroup() {
        val alice = MlsGroup.create("alice".encodeToByteArray(), cipherSuite = pq)
        val b = keyPackage("bob")
        alice.addMember(b.keyPackage.toTlsBytes())
        val observer = PublicGroup.fromGroupInfo(alice.groupInfoMessage())
        assertEquals(alice.epoch, observer.epoch)
    }

    @Test
    fun suitesDoNotMix() {
        val pqGroup = MlsGroup.create("alice".encodeToByteArray(), cipherSuite = pq)
        val classicKp = MlsGroup.createKeyPackage("bob".encodeToByteArray())
        assertFailsWith<IllegalArgumentException> { pqGroup.addMember(classicKp.keyPackage.toTlsBytes()) }

        val classicGroup = MlsGroup.create("alice".encodeToByteArray())
        assertFailsWith<IllegalArgumentException> { classicGroup.addMember(keyPackage("carol").keyPackage.toTlsBytes()) }

        // A leaf signature key of the wrong scheme is refused up front.
        val ed = MlsCipherSuite.DEFAULT.generateSignatureKeyPair()
        assertFailsWith<IllegalArgumentException> { MlsGroup.createKeyPackage("dave".encodeToByteArray(), pq, leafSignatureKeyPair = ed) }
    }

    /** RFC 9420 §11.2: a 0x0001 group can ReInit into 0x0020. */
    @Test
    fun reinitFromClassicToPq() {
        val alice = MlsGroup.create("alice".encodeToByteArray())
        val b0 = MlsGroup.createKeyPackage("bob".encodeToByteArray())
        val bob = MlsGroup.processWelcome(alice.addMember(b0.keyPackage.toTlsBytes()).welcomeBytes!!, b0)
        alice.proposeReInit(newCipherSuite = pq.id)
        alice.commit().also { bob.processFramedCommit(it.framedCommitBytes) }

        val b1 = keyPackage("bob")
        val successor = alice.reinit(listOf(b1.keyPackage.toTlsBytes()))
        assertEquals(pq, successor.group.cipherSuite)
        val bobNext = MlsGroup.joinSuccessor(successor.commit.welcomeBytes!!, b1, predecessor = bob)
        assertSameEpoch(successor.group, bobNext)
        assertTalk(bobNext, successor.group)
    }
}
