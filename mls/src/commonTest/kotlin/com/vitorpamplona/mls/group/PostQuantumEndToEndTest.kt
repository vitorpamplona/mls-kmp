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

import com.vitorpamplona.crypto.mac.MacInstance
import com.vitorpamplona.crypto.sha2.sha384
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.framing.ContentType
import com.vitorpamplona.mls.framing.FramedContent
import com.vitorpamplona.mls.framing.Framing
import com.vitorpamplona.mls.framing.MlsMessage
import com.vitorpamplona.mls.framing.PublicMessage
import com.vitorpamplona.mls.framing.Sender
import com.vitorpamplona.mls.framing.SenderType
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.messages.Commit
import com.vitorpamplona.mls.messages.GroupInfo
import com.vitorpamplona.mls.messages.Proposal
import com.vitorpamplona.mls.messages.ProposalOrRef
import com.vitorpamplona.mls.messages.ProposalType
import com.vitorpamplona.mls.tree.Capabilities
import com.vitorpamplona.mls.tree.RatchetTree
import com.vitorpamplona.mls.tree.TreeNode
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * 0x0020 through the public API, past what [PostQuantumSuiteTest] covers: message
 * protection, Welcomes and external joins without the tree in-band, the transcript hashes
 * recomputed by hand with SHA-384, parent-hash verification of a joined tree, and the
 * refusals a 0x0020 member must make (bad ML-DSA signatures, keys of another suite,
 * ReInit to a suite this engine lacks).
 */
class PostQuantumEndToEndTest {
    private val pq = MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44

    private class Trio(
        val alice: MlsGroup,
        val bob: MlsGroup,
        val carol: MlsGroup,
    )

    private fun keyPackage(name: String) = MlsGroup.createKeyPackage(name.encodeToByteArray(), pq)

    private fun trio(): Trio {
        val alice = MlsGroup.create("alice".encodeToByteArray(), cipherSuite = pq)
        val b = keyPackage("bob")
        val c = keyPackage("carol")
        val add = alice.addMembers(listOf(b.keyPackage.toTlsBytes(), c.keyPackage.toTlsBytes()))
        return Trio(alice, MlsGroup.processWelcome(add.welcomeBytes!!, b), MlsGroup.processWelcome(add.welcomeBytes, c))
    }

    private fun assertSameEpoch(vararg groups: MlsGroup) {
        for (g in groups) {
            assertEquals(groups.first().epoch, g.epoch)
            assertContentEquals(groups.first().epochAuthenticator, g.epochAuthenticator, "epoch authenticators diverged")
        }
    }

    private fun refuses(
        reason: String,
        what: String = reason,
        block: () -> Unit,
    ) = assertContains(assertFails(what) { block() }.message.orEmpty(), reason, message = "$what: refused for another reason")

    // --- Message protection ---

    @Test
    fun applicationMessagesArriveOutOfOrderOnceEach() {
        val t = trio()
        val sent = (1..4).map { t.alice.encrypt("m$it".encodeToByteArray(), authenticatedData = "ad$it".encodeToByteArray()) }
        for (i in listOf(3, 0, 2, 1)) {
            val read = t.bob.decrypt(sent[i])
            assertEquals("m${i + 1}", read.content.decodeToString())
            assertEquals("ad${i + 1}", read.authenticatedData.decodeToString())
            assertEquals(t.alice.leafIndex, read.senderLeafIndex)
        }
        assertFails("a replay") { t.bob.decrypt(sent[1]) }
        // carol never read them, so her order is her own.
        assertEquals(
            "m4",
            t.carol
                .decrypt(sent[3])
                .content
                .decodeToString(),
        )
    }

    @Test
    fun paddingGrowsTheCiphertextAndIsDropped() {
        val t = trio()
        val plain = t.alice.encrypt("same".encodeToByteArray())
        val padded = t.alice.encrypt("same".encodeToByteArray(), paddingLength = 100)
        assertEquals(plain.size + 100, padded.size)
        assertEquals(
            "same",
            t.bob
                .decrypt(padded)
                .content
                .decodeToString(),
        )
        assertEquals(
            "same",
            t.bob
                .decrypt(plain)
                .content
                .decodeToString(),
        )
    }

    @Test
    fun aTamperedPrivateMessageIsRefused() {
        val t = trio()
        val honest = t.alice.encrypt("hello".encodeToByteArray())
        // The AEAD tag, then a byte of the content ciphertext: refused, and the genuine message
        // still opens afterwards (TamperedMessageKeepsKeyTest covers both suites).
        for (at in listOf(honest.size - 1, honest.size - 20)) {
            val tampered = honest.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
            assertNull(t.bob.decryptOrNull(tampered), "a flipped byte at $at")
        }
        assertEquals(
            "hello",
            t.bob
                .decrypt(honest)
                .content
                .decodeToString(),
        )
        assertEquals(
            "next",
            t.bob
                .decrypt(t.alice.encrypt("next".encodeToByteArray()))
                .content
                .decodeToString(),
            "the group goes on",
        )
    }

    @Test
    fun proposalsAndCommitsAsPrivateMessages() {
        val t = trio()
        val rotate = t.carol.proposalMessage(t.carol.proposeSigningKeyRotation(), WireFormat.PRIVATE_MESSAGE)
        for (g in listOf(t.alice, t.bob, t.carol)) assertIs<ProcessedMessage.StagedProposal>(g.processMessage(rotate))
        val commit = t.bob.commit(wireFormat = WireFormat.PRIVATE_MESSAGE, paddingLength = 32)
        assertEquals(WireFormat.PRIVATE_MESSAGE, MlsMessage.decodeTls(TlsReader(commit.framedCommitBytes)).wireFormat)
        for (g in listOf(t.alice, t.carol)) assertIs<ProcessedMessage.AppliedCommit>(g.processMessage(commit.framedCommitBytes))
        assertSameEpoch(t.alice, t.bob, t.carol)
        assertEquals(
            "after",
            t.carol
                .decrypt(t.alice.encrypt("after".encodeToByteArray()))
                .content
                .decodeToString(),
        )
    }

    /**
     * draft-ietf-mls-extensions-11 §6.3.1 on 0x0020: a joiner's external commit carries a pending
     * SelfRemove by its SHA-384 reference, and the joiner checks its ML-DSA-44 signature.
     */
    @Test
    fun anExternalCommitCarriesAPendingSelfRemoveByReference() {
        val leaving = Capabilities(proposals = listOf(ProposalType.SELF_REMOVE.value))
        val alice = MlsGroup.create("alice".encodeToByteArray(), capabilities = leaving, cipherSuite = pq)
        val b = MlsGroup.createKeyPackage("bob".encodeToByteArray(), pq, capabilities = leaving)
        val c = MlsGroup.createKeyPackage("carol".encodeToByteArray(), pq, capabilities = leaving)
        val add = alice.addMembers(listOf(b.keyPackage.toTlsBytes(), c.keyPackage.toTlsBytes()))
        val bob = MlsGroup.processWelcome(add.welcomeBytes!!, b)
        val carol = MlsGroup.processWelcome(add.welcomeBytes, c)

        val (leave, _) = carol.buildSelfRemoveProposalMessage()
        val leaveRef = assertIs<ProcessedMessage.StagedProposal>(alice.processMessage(leave)).proposalRef
        assertEquals(pq.hashLength, leaveRef.size, "a SHA-384 reference")
        bob.processMessage(leave)

        val join = MlsGroup.externalJoin(alice.groupInfoMessage(), "zara".encodeToByteArray(), capabilities = leaving, selfRemoveProposals = listOf(leave))
        val references = Commit.decodeTls(TlsReader(join.commitBytes)).proposals.filterIsInstance<ProposalOrRef.Reference>()
        assertContentEquals(leaveRef, references.single().proposalRef)

        assertIs<ProcessedMessage.AppliedCommit>(alice.processMessage(join.framedCommitBytes))
        assertIs<ProcessedMessage.AppliedCommit>(bob.processMessage(join.framedCommitBytes))
        assertTrue(assertIs<ProcessedMessage.AppliedCommit>(carol.processMessage(join.framedCommitBytes)).removedSelf)
        assertSameEpoch(alice, bob, join.group)
        assertEquals(3, alice.members().size, "carol left as zara joined")
        assertEquals("hi", bob.decrypt(join.group.encrypt("hi".encodeToByteArray())).content.decodeToString())
    }

    // --- Joining without the tree in-band ---

    @Test
    fun aWelcomeWithoutTheTreeJoinsWithTheTreeOutOfBand() {
        val t = trio()
        val d = keyPackage("dave")
        t.alice.proposeAdd(d.keyPackage.toTlsBytes())
        val add = t.alice.commit(includeRatchetTreeInWelcome = false)
        t.bob.processFramedCommit(add.framedCommitBytes)
        t.carol.processFramedCommit(add.framedCommitBytes)
        assertFails("no tree, in-band or out") { MlsGroup.processWelcome(add.welcomeBytes!!, d) }

        val tree = PublicGroup.fromGroupInfo(t.alice.groupInfoMessage()).exportTreeBytes()
        val dave = MlsGroup.processWelcome(add.welcomeBytes!!, d, ratchetTree = tree)
        assertEquals(pq, dave.cipherSuite)
        assertSameEpoch(t.alice, t.bob, t.carol, dave)
        assertEquals("hi dave", dave.decrypt(t.carol.encrypt("hi dave".encodeToByteArray())).content.decodeToString())
    }

    @Test
    fun anExternalJoinWithTheTreeOutOfBand() {
        val t = trio()
        val info = t.alice.groupInfoMessage(includeRatchetTree = false)
        val tree = PublicGroup.fromGroupInfo(t.alice.groupInfoMessage()).exportTreeBytes()
        assertFails("no tree, in-band or out") { MlsGroup.externalJoin(info, "zara".encodeToByteArray()) }

        val join = MlsGroup.externalJoin(info, "zara".encodeToByteArray(), ratchetTree = tree)
        for (g in listOf(t.alice, t.bob, t.carol)) g.processFramedCommit(join.framedCommitBytes)
        assertSameEpoch(t.alice, t.bob, t.carol, join.group)
        assertEquals(
            "hi zara",
            join.group
                .decrypt(t.bob.encrypt("hi zara".encodeToByteArray()))
                .content
                .decodeToString(),
        )

        // The observer path takes the same out-of-band tree.
        val treeNow = PublicGroup.fromGroupInfo(join.group.groupInfoMessage()).exportTreeBytes()
        val observer = PublicGroup.fromGroupInfo(join.group.groupInfoMessage(includeRatchetTree = false), ratchetTree = treeNow)
        assertEquals(join.group.epoch, observer.epoch)
        assertEquals(4, observer.members().size)
    }

    // --- Transcript hashes ---

    /**
     * RFC 9420 §8.2, recomputed with SHA-384 and HMAC-SHA384 from the framed commit and the
     * previous epoch's interim hash, and compared with what every member holds.
     */
    @Test
    fun transcriptHashesAreSha384AndMatchTheirDefinition() {
        val t = trio()
        repeat(3) { round ->
            val committer = listOf(t.alice, t.bob, t.carol)[round]
            val interimBefore = committer.saveState().interimTranscriptHash
            assertEquals(48, interimBefore.size)
            val commit = committer.commit(wireFormat = WireFormat.PUBLIC_MESSAGE)
            for (g in listOf(t.alice, t.bob, t.carol) - committer) g.processFramedCommit(commit.framedCommitBytes)

            val msg = PublicMessage.decodeTls(TlsReader(MlsMessage.decodeTls(TlsReader(commit.framedCommitBytes)).payload))
            val content = FramedContent(msg.groupId, msg.epoch, msg.sender, msg.authenticatedData, msg.contentType, msg.content)
            val confirmed = sha384(interimBefore + Framing.confirmedTranscriptHashInput(WireFormat.PUBLIC_MESSAGE, content, msg.signature))
            val state = committer.saveState()
            val tag =
                MacInstance("HmacSHA384", state.epochSecrets.confirmationKey).run {
                    update(confirmed)
                    doFinal()
                }
            assertContentEquals(tag, msg.confirmationTag, "round $round: confirmation_tag")
            assertContentEquals(tag, committer.groupInfo().confirmationTag, "round $round: the GroupInfo's confirmation_tag")
            val interim = sha384(confirmed + TlsWriter().apply { putOpaqueVarInt(tag) }.toByteArray())
            for (g in listOf(t.alice, t.bob, t.carol)) {
                val s = g.saveState()
                assertContentEquals(confirmed, s.groupContext.confirmedTranscriptHash, "round $round: confirmed_transcript_hash")
                assertContentEquals(interim, s.interimTranscriptHash, "round $round: interim_transcript_hash")
            }
        }
    }

    // --- Parent hashes of a joined tree ---

    /** alice's GroupInfo for [tree], its tree hash updated and re-signed: only a malicious member would send it. */
    private fun groupInfoFor(
        alice: MlsGroup,
        tree: RatchetTree,
    ): ByteArray {
        val honest = GroupInfo.decodeTls(TlsReader(MlsMessage.decodeTls(TlsReader(alice.groupInfoMessage(includeRatchetTree = false))).payload))
        val unsigned = honest.copy(groupContext = honest.groupContext.copy(treeHash = tree.treeHash(pq)))
        val signed = unsigned.copy(signature = pq.signWithLabel(alice.saveState().signingPrivateKey, "GroupInfoTBS", unsigned.encodeTbs()))
        return MlsMessage(wireFormat = WireFormat.GROUP_INFO, payload = signed.toTlsBytes()).toTlsBytes()
    }

    @Test
    fun aJoinedTreeWithABrokenParentHashIsRefused() {
        val t = trio()
        t.bob.commit().also { c -> for (g in listOf(t.alice, t.carol)) g.processFramedCommit(c.framedCommitBytes) }
        val treeBytes = PublicGroup.fromGroupInfo(t.alice.groupInfoMessage()).exportTreeBytes()

        // The re-signing alone changes nothing: the honest tree still passes.
        val honestTree = RatchetTree.decodeTls(TlsReader(treeBytes))
        PublicGroup.fromGroupInfo(groupInfoFor(t.alice, honestTree), ratchetTree = treeBytes)

        val tree = RatchetTree.decodeTls(TlsReader(treeBytes))
        val parent = tree.parentNodeIndices().first { (tree.getNode(it) as? TreeNode.Parent)?.parentNode?.parentHash?.isNotEmpty() == true }
        val node = (tree.getNode(parent) as TreeNode.Parent).parentNode
        assertEquals(48, node.parentHash.size, "a SHA-384 parent hash")
        tree.setParent(parent, node.copy(parentHash = ByteArray(48) { 7 }))
        val forged = groupInfoFor(t.alice, tree)
        val forgedTree = TlsWriter().also { tree.encodeTls(it) }.toByteArray()

        val observed = assertFailsWith<IllegalStateException> { PublicGroup.fromGroupInfo(forged, ratchetTree = forgedTree) }
        assertContains(observed.message.orEmpty(), "parent_hash")
        val joined = assertFails { MlsGroup.externalJoin(forged, "zara".encodeToByteArray(), ratchetTree = forgedTree) }
        assertContains(joined.message.orEmpty(), "parent")
    }

    // --- What a 0x0020 member refuses ---

    /** A proposal from [from]'s seat as a PublicMessage, signed by [sign] and tagged honestly. */
    private fun proposal(
        from: MlsGroup,
        proposal: Proposal,
        sign: (FramedContent, ByteArray) -> ByteArray = { content, ctx -> Framing.sign(from.saveState().signingPrivateKey, WireFormat.PUBLIC_MESSAGE, content, ctx, pq) },
    ): ByteArray {
        val state = from.saveState()
        val ctx = state.groupContext.toTlsBytes()
        val content = FramedContent(from.groupId, from.epoch, Sender(SenderType.MEMBER, from.leafIndex), ByteArray(0), ContentType.PROPOSAL, proposal.toTlsBytes())
        val signature = sign(content, ctx)
        val tag = Framing.membershipTag(state.epochSecrets.membershipKey, content, ctx, signature, null, pq)
        return MlsMessage.fromPublicMessage(Framing.publicMessage(content, signature, null, tag)).toTlsBytes()
    }

    @Test
    fun badMlDsaSignaturesAreRefused() {
        val t = trio()
        val remove = Proposal.Remove(t.carol.leafIndex)
        val honest = proposal(t.alice, remove)
        val flipped =
            proposal(t.alice, remove) { content, ctx ->
                Framing.sign(t.alice.saveState().signingPrivateKey, WireFormat.PUBLIC_MESSAGE, content, ctx, pq).also { it[100] = (it[100].toInt() xor 1).toByte() }
            }
        val otherKey = pq.generateSignatureKeyPair().privateKey
        val byAnother = proposal(t.alice, remove) { content, ctx -> Framing.sign(otherKey, WireFormat.PUBLIC_MESSAGE, content, ctx, pq) }
        val edSized = proposal(t.alice, remove) { _, _ -> ByteArray(64) }
        for ((what, forged) in listOf("a flipped byte" to flipped, "another member's key" to byAnother, "an Ed25519-sized signature" to edSized)) {
            refuses("Invalid FramedContentTBS signature", what) { t.bob.processMessage(forged) }
        }
        assertIs<ProcessedMessage.StagedProposal>(t.bob.processMessage(honest), "the honest proposal is taken")
    }

    @Test
    fun aGroupInfoSignedByAnotherMlDsaKeyIsRefused() {
        val t = trio()
        val honest = GroupInfo.decodeTls(TlsReader(MlsMessage.decodeTls(TlsReader(t.alice.groupInfoMessage())).payload))
        val forged = honest.copy(signature = pq.signWithLabel(pq.generateSignatureKeyPair().privateKey, "GroupInfoTBS", honest.encodeTbs()))
        val bytes = MlsMessage(wireFormat = WireFormat.GROUP_INFO, payload = forged.toTlsBytes()).toTlsBytes()
        refuses("Invalid GroupInfo signature") { PublicGroup.fromGroupInfo(bytes) }
        refuses("Invalid GroupInfo signature") { MlsGroup.externalJoin(bytes, "zara".encodeToByteArray()) }
    }

    @Test
    fun aKeyPackageWithAClassicInitKeyIsRefused() {
        val t = trio()
        val d = keyPackage("dave")
        val unsigned = d.keyPackage.copy(initKey = MlsCipherSuite.DEFAULT.generateHpkeKeyPair().publicKey)
        val resigned = unsigned.copy(signature = pq.signWithLabel(d.signaturePrivateKey, "KeyPackageTBS", unsigned.encodeTbs()))
        refuses("not a valid HPKE public key") { t.alice.addMember(resigned.toTlsBytes()) }
        assertEquals(3, t.alice.memberCount)
    }

    @Test
    fun aReInitToASuiteThisEngineLacksIsRefused() {
        val t = trio()
        for (id in listOf(0x0002, 0x0021, 0xF0F0)) {
            refuses("does not implement") { t.bob.processMessage(proposal(t.alice, Proposal.ReInit(ByteArray(32), 1, id, emptyList()))) }
        }
        // To a suite it has, it is taken.
        assertIs<ProcessedMessage.StagedProposal>(t.bob.processMessage(proposal(t.alice, Proposal.ReInit(ByteArray(32), 1, 0x0001, emptyList()))))
    }
}
