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

import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.framing.ContentType
import com.vitorpamplona.mls.framing.FramedContent
import com.vitorpamplona.mls.framing.Framing
import com.vitorpamplona.mls.framing.MlsMessage
import com.vitorpamplona.mls.framing.PrivateMessageCodec
import com.vitorpamplona.mls.framing.Sender
import com.vitorpamplona.mls.framing.SenderType
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.messages.Proposal
import com.vitorpamplona.mls.messages.ProposalType
import com.vitorpamplona.mls.schedule.SecretTree
import com.vitorpamplona.mls.tree.Capabilities
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/** [WireFormatPolicy]: which wire format members' proposals and commits travel in (RFC 9420 §6). */
class WireFormatPolicyTest {
    private fun policy(wire: WireFormatPolicy) =
        object : MlsGroupPolicy {
            override val wireFormatPolicy = wire
        }

    private fun wireFormatOf(bytes: ByteArray) = MlsMessage.decodeTls(TlsReader(bytes)).wireFormat

    /** alice and bob, both under [wire]. */
    private fun pair(wire: WireFormatPolicy): Pair<MlsGroup, MlsGroup> {
        val alice = MlsGroup.create("alice".encodeToByteArray(), policy = policy(wire))
        val bundle = MlsGroup.create("bob".encodeToByteArray()).createKeyPackage("bob".encodeToByteArray(), ByteArray(0))
        val add = alice.addMember(bundle.keyPackage.toTlsBytes())
        return alice to MlsGroup.processWelcome(add.welcomeBytes!!, bundle, policy(wire))
    }

    @Test
    fun theDefaultSendsPublicMessagesAndAcceptsBoth() {
        val (alice, bob) = pair(MlsGroupPolicy.Permissive.wireFormatPolicy)
        assertEquals(WireFormatPolicy.MIXED_PLAINTEXT, MlsGroupPolicy.Permissive.wireFormatPolicy)
        val public = alice.commit()
        assertEquals(WireFormat.PUBLIC_MESSAGE, wireFormatOf(public.framedCommitBytes))
        bob.processMessage(public.framedCommitBytes)
        val private = alice.commit(wireFormat = WireFormat.PRIVATE_MESSAGE)
        assertEquals(WireFormat.PRIVATE_MESSAGE, wireFormatOf(private.framedCommitBytes))
        bob.processMessage(private.framedCommitBytes)
        assertContentEquals(alice.epochAuthenticator, bob.epochAuthenticator)
    }

    @Test
    fun pureCiphertextSendsEveryHandshakeAsAPrivateMessage() {
        val (alice, bob) = pair(WireFormatPolicy.PURE_CIPHERTEXT)
        val proposal = bob.proposalMessage(bob.proposeSigningKeyRotation())
        assertEquals(WireFormat.PRIVATE_MESSAGE, wireFormatOf(proposal))
        assertIs<ProcessedMessage.StagedProposal>(alice.processMessage(proposal))
        val commit = alice.commit()
        assertEquals(WireFormat.PRIVATE_MESSAGE, wireFormatOf(commit.framedCommitBytes))
        assertIs<ProcessedMessage.AppliedCommit>(bob.processMessage(commit.framedCommitBytes))
        assertContentEquals(alice.epochAuthenticator, bob.epochAuthenticator)
    }

    @Test
    fun pureCiphertextRejectsAPublicCommitAndStaysPut() {
        val (alice, bob) = pair(WireFormatPolicy.MIXED_PLAINTEXT)
        // carol joins alice's group, but runs it as PURE_CIPHERTEXT.
        val bundle = MlsGroup.create("carol".encodeToByteArray()).createKeyPackage("carol".encodeToByteArray(), ByteArray(0))
        val add = alice.addMember(bundle.keyPackage.toTlsBytes())
        bob.processMessage(add.framedCommitBytes)
        val carol = MlsGroup.processWelcome(add.welcomeBytes!!, bundle, policy(WireFormatPolicy.PURE_CIPHERTEXT))
        val before = carol.epochAuthenticator

        val public = alice.commit()
        assertFailsWith<IllegalArgumentException> { carol.processMessage(public.framedCommitBytes) }
        assertContentEquals(before, carol.epochAuthenticator, "a refused commit leaves the group where it was")

        val proposal = bob.proposalMessage(bob.proposeSigningKeyRotation(), WireFormat.PUBLIC_MESSAGE)
        assertFailsWith<IllegalArgumentException> { carol.processMessage(proposal) }
    }

    @Test
    fun purePlaintextRejectsAPrivateProposal() {
        val (alice, bob) = pair(WireFormatPolicy.MIXED_CIPHERTEXT)
        val strict = MlsGroup.restore(bob.saveState(), policy(WireFormatPolicy.PURE_PLAINTEXT))
        val proposal = alice.proposalMessage(alice.proposeSigningKeyRotation())
        assertEquals(WireFormat.PRIVATE_MESSAGE, wireFormatOf(proposal), "MIXED_CIPHERTEXT sends PrivateMessages")
        assertFailsWith<IllegalArgumentException> { strict.processMessage(proposal) }
        assertIs<ProcessedMessage.StagedProposal>(bob.processMessage(proposal), "MIXED accepts it")
    }

    @Test
    fun anExplicitWireFormatThePolicyRefusesIsNotSent() {
        val (alice, _) = pair(WireFormatPolicy.PURE_CIPHERTEXT)
        assertFailsWith<IllegalArgumentException> { alice.commit(wireFormat = WireFormat.PUBLIC_MESSAGE) }
        assertFailsWith<IllegalArgumentException> { alice.proposalMessage(alice.proposeSigningKeyRotation(), WireFormat.PUBLIC_MESSAGE) }
        assertEquals(1L, alice.epoch, "the refused commit did not move the group")
    }

    @Test
    fun externalCommitsArePublicWhateverThePolicy() {
        val (alice, bob) = pair(WireFormatPolicy.PURE_CIPHERTEXT)
        val join = MlsGroup.externalJoin(alice.groupInfoMessage(), "zara".encodeToByteArray())
        assertEquals(WireFormat.PUBLIC_MESSAGE, wireFormatOf(join.framedCommitBytes))
        alice.processMessage(join.framedCommitBytes)
        bob.processMessage(join.framedCommitBytes)
        assertContentEquals(alice.epochAuthenticator, join.group.epochAuthenticator)
        assertContentEquals(bob.epochAuthenticator, join.group.epochAuthenticator)
    }

    /** [policy] whose leaves list SelfRemove, so a group under it can commit one. */
    private fun leavingPolicy(wire: WireFormatPolicy) =
        object : MlsGroupPolicy {
            override val wireFormatPolicy = wire
            override val defaultLeafCapabilities = Capabilities(proposals = listOf(ProposalType.SELF_REMOVE.value))
        }

    /** alice and bob, both under [wire], their leaves listing SelfRemove. */
    private fun leavingPair(wire: WireFormatPolicy): Pair<MlsGroup, MlsGroup> {
        val alice = MlsGroup.create("alice".encodeToByteArray(), policy = leavingPolicy(wire))
        val bundle = MlsGroup.createKeyPackage("bob".encodeToByteArray(), leavingPolicy(wire))
        val add = alice.addMember(bundle.keyPackage.toTlsBytes())
        return alice to MlsGroup.processWelcome(add.welcomeBytes!!, bundle, leavingPolicy(wire))
    }

    /** draft-ietf-mls-extensions-11 §6.3.1: "these proposals MUST be sent in an MLS PublicMessage". */
    @Test
    fun aSelfRemoveIsSentAsAPublicMessageWhateverThePolicy() {
        for (wire in listOf(WireFormatPolicy.PURE_CIPHERTEXT, WireFormatPolicy.MIXED_CIPHERTEXT, WireFormatPolicy.MIXED_PLAINTEXT)) {
            val (alice, bob) = leavingPair(wire)
            val (leave, _) = bob.buildSelfRemoveProposalMessage()
            assertEquals(WireFormat.PUBLIC_MESSAGE, wireFormatOf(leave), "under $wire")
            assertIs<ProcessedMessage.StagedProposal>(alice.processMessage(leave))
            val removed = assertIs<ProcessedMessage.AppliedCommit>(bob.processMessage(alice.commit().framedCommitBytes))
            assertTrue(removed.removedSelf)
            val explicit = assertFailsWith<IllegalArgumentException> { alice.proposalMessage(Proposal.SelfRemove(), WireFormat.PRIVATE_MESSAGE) }
            assertContains(explicit.message.orEmpty(), "PublicMessage")
        }
    }

    /**
     * bob's SelfRemove sealed as a PrivateMessage, the way his engine would
     * seal any other proposal, for a receiver to refuse.
     */
    private fun privateSelfRemove(bob: MlsGroup): ByteArray {
        val state = bob.saveState()
        val content = FramedContent(bob.groupId, bob.epoch, Sender(SenderType.MEMBER, bob.leafIndex), ByteArray(0), ContentType.PROPOSAL, Proposal.SelfRemove().toTlsBytes())
        val signature = Framing.sign(state.signingPrivateKey, WireFormat.PRIVATE_MESSAGE, content, state.groupContext.toTlsBytes(), bob.cipherSuite)
        val secrets = SecretTree(state.encryptionSecret, bob.members().size, suite = bob.cipherSuite).apply { importSenderStates(state.senderRatchetStates) }
        val keyNonce = secrets.nextHandshakeKeyNonce(bob.leafIndex)
        return MlsMessage.fromPrivateMessage(PrivateMessageCodec.seal(content, signature, null, keyNonce, state.epochSecrets.senderDataSecret, suite = bob.cipherSuite)).toTlsBytes()
    }

    /**
     * The receiving side of the sender's MUST in draft-ietf-mls-extensions-11
     * §6.3.1: a SelfRemove that arrives as a PrivateMessage is refused, even
     * by a policy that accepts PrivateMessages, and nothing is staged.
     */
    @Test
    fun aSelfRemoveSentAsAPrivateMessageIsRefused() {
        val (alice, bob) = leavingPair(WireFormatPolicy.MIXED_CIPHERTEXT)
        val error = assertFailsWith<IllegalArgumentException> { alice.processMessage(privateSelfRemove(bob)) }
        assertContains(error.message.orEmpty(), "PublicMessage")
        assertFalse(alice.hasPendingProposals())
    }

    @Test
    fun aPolicyMustAcceptWhatItSends() {
        assertFailsWith<IllegalArgumentException> { WireFormatPolicy(WireFormat.PUBLIC_MESSAGE, WireFormatPolicy.Incoming.PRIVATE_ONLY) }
        assertFailsWith<IllegalArgumentException> { WireFormatPolicy(WireFormat.WELCOME, WireFormatPolicy.Incoming.MIXED) }
    }

    @Test
    fun decryptOnlyOpensPrivateMessages() {
        val (alice, bob) = pair(MlsGroupPolicy.Permissive.wireFormatPolicy)
        val public = alice.stageCommit().framedCommitBytes
        for (open in listOf(bob::decrypt, bob::decryptFormerEpoch)) {
            val error = assertFailsWith<IllegalArgumentException> { open(public) }
            assertEquals("Expected PrivateMessage", error.message)
        }
    }

    /** The header's group id is checked before anything is decrypted, in this epoch and in a former one. */
    @Test
    fun aPrivateMessageForAnotherGroupIsRefusedByItsHeader() {
        val (alice, bob) = pair(MlsGroupPolicy.Permissive.wireFormatPolicy)

        fun elsewhere(bytes: ByteArray): ByteArray {
            val m = MlsMessage.decodeTls(TlsReader(bytes))
            val priv =
                com.vitorpamplona.mls.framing.PrivateMessage
                    .decodeTls(TlsReader(m.payload))
            return MlsMessage.fromPrivateMessage(priv.copy(groupId = ByteArray(32) { 3 })).toTlsBytes()
        }
        val now = elsewhere(alice.encrypt("hi".encodeToByteArray()))
        assertEquals("Message group ID doesn't match current group", assertFailsWith<IllegalArgumentException> { bob.processMessage(now) }.message)

        val old = elsewhere(alice.encrypt("hi".encodeToByteArray()))
        bob.processMessage(alice.commit().framedCommitBytes)
        assertEquals("Message group ID doesn't match current group", assertFailsWith<IllegalArgumentException> { bob.decryptFormerEpoch(old) }.message)
    }

    /**
     * Every member can derive every sender's ratchet keys, so only the
     * signature inside a PrivateMessage stops one member writing as another.
     */
    @Test
    fun aPrivateMessageSealedWithAnotherMembersKeysIsRefused() {
        val (alice, bob) = pair(MlsGroupPolicy.Permissive.wireFormatPolicy)
        val impostor =
            MlsGroup.restore(
                alice.saveState().copy(
                    signingPrivateKey =
                        com.vitorpamplona.crypto.curve25519.Ed25519
                            .generateKeyPair()
                            .privateKey,
                ),
            )
        val error = assertFailsWith<IllegalArgumentException> { bob.processMessage(impostor.encrypt("hi".encodeToByteArray())) }
        assertContains(error.message.orEmpty(), "signature")
        val proposal = impostor.proposalMessage(impostor.proposeGroupContextExtensions(emptyList()), wireFormat = WireFormat.PRIVATE_MESSAGE)
        val refused = assertFailsWith<IllegalArgumentException> { bob.processMessage(proposal) }
        assertContains(refused.message.orEmpty(), "signature verification failed on PrivateMessage proposal")
    }

    @Test
    fun aPolicyMustSendAHandshakeFormatItAccepts() {
        val welcome = assertFailsWith<IllegalArgumentException> { WireFormatPolicy(WireFormat.WELCOME, WireFormatPolicy.Incoming.MIXED) }
        assertContains(welcome.message.orEmpty(), "not WELCOME")
        val refused = assertFailsWith<IllegalArgumentException> { WireFormatPolicy(WireFormat.PUBLIC_MESSAGE, WireFormatPolicy.Incoming.PRIVATE_ONLY) }
        assertContains(refused.message.orEmpty(), "must accept it")
    }

    /** processMessage opens the current epoch only; a former one goes to decryptFormerEpoch. */
    @Test
    fun aPrivateMessageFromAFormerEpochIsRefusedByItsHeader() {
        val (alice, bob) = pair(MlsGroupPolicy.Permissive.wireFormatPolicy)
        val old = alice.encrypt("hi".encodeToByteArray())
        bob.processMessage(alice.commit().framedCommitBytes)
        val error = assertFailsWith<IllegalArgumentException> { bob.processMessage(old) }
        assertContains(error.message.orEmpty(), "doesn't match current epoch")
        assertEquals("hi", bob.decryptFormerEpoch(old).content.decodeToString())
    }
}
