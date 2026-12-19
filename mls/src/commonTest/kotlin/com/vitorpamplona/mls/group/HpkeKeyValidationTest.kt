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

import com.vitorpamplona.crypto.curve25519.X25519
import com.vitorpamplona.crypto.xwing.XWing
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.crypto.SmallOrderX25519
import com.vitorpamplona.mls.framing.ContentType
import com.vitorpamplona.mls.framing.FramedContent
import com.vitorpamplona.mls.framing.Framing
import com.vitorpamplona.mls.framing.MlsMessage
import com.vitorpamplona.mls.framing.Sender
import com.vitorpamplona.mls.framing.SenderType
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.messages.Commit
import com.vitorpamplona.mls.messages.MlsKeyPackage
import com.vitorpamplona.mls.messages.Proposal
import com.vitorpamplona.mls.messages.ProposalOrRef
import com.vitorpamplona.mls.messages.UpdatePath
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.mls.tree.LeafNode
import com.vitorpamplona.mls.tree.LeafNodeSource
import com.vitorpamplona.mls.tree.RatchetTree
import com.vitorpamplona.mls.tree.TreeNode
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * An HPKE public key that encapsulation refuses (an X-Wing key whose ML-KEM
 * half fails the FIPS 203 §7.2 modulus check; an X25519 point of small order,
 * RFC 9180 §7.1.4) is refused where it enters a group. Admitted, it would make
 * every later commit whose path encrypts to it throw, for every member, until
 * someone removed it.
 */
class HpkeKeyValidationTest {
    private val pq = MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44
    private val classic = MlsCipherSuite.DEFAULT
    private val suites = listOf(pq, classic)

    /** A key of the suite's size that encapsulation refuses. */
    private fun badKey(suite: MlsCipherSuite): ByteArray =
        when (suite) {
            // 0xFF.. is above q = 3329 in every 12-bit coefficient of the ML-KEM half.
            pq -> ByteArray(suite.kemPublicKeyLength) { 0xFF.toByte() }

            // u = 1, a point of order 4.
            else -> ByteArray(32).also { it[0] = 1 }
        }

    @Test
    fun everySuiteChecksItsKeys() {
        for (suite in suites) {
            repeat(8) { assertTrue(suite.isValidHpkePublicKey(suite.generateHpkeKeyPair().publicKey), "$suite: a fresh key") }
            val good = suite.generateHpkeKeyPair().publicKey
            assertFalse(suite.isValidHpkePublicKey(ByteArray(0)), "$suite: empty")
            assertFalse(suite.isValidHpkePublicKey(good.copyOf(good.size - 1)), "$suite: short")
            assertFalse(suite.isValidHpkePublicKey(good + 0), "$suite: long")
            assertFalse(suite.isValidHpkePublicKey(badKey(suite)), "$suite: refused by encapsulation")
            assertFailsWith<IllegalArgumentException>("$suite: encapsulation refuses it too") { suite.hpkeSeal(badKey(suite), ByteArray(0), ByteArray(0), ByteArray(1)) }
        }
        assertFalse(pq.isValidHpkePublicKey(classic.generateHpkeKeyPair().publicKey))
        assertFalse(classic.isValidHpkePublicKey(pq.generateHpkeKeyPair().publicKey))
    }

    /** The small-order table refuses exactly what X25519 Diffie-Hellman refuses, top bit set or not. */
    @Test
    fun theSmallOrderTableMatchesDiffieHellman() {
        val probe = classic.generateHpkeKeyPair().privateKey
        for (encoding in SmallOrderX25519.ENCODINGS) {
            for (topBit in listOf(0, 0x80)) {
                val u = encoding.copyOf().also { it[31] = (it[31].toInt() or topBit).toByte() }
                assertFailsWith<IllegalArgumentException> { X25519.dh(probe, u) }
                assertFalse(classic.isValidHpkePublicKey(u))
                // The same point as X-Wing's X25519 half.
                val xwing = pq.generateHpkeKeyPair().publicKey.also { u.copyInto(it, it.size - 32) }
                assertFalse(XWing.isValidPublicKey(xwing))
                assertFalse(pq.isValidHpkePublicKey(xwing))
            }
        }
        repeat(32) {
            val u = classic.generateHpkeKeyPair().publicKey.also { it[31] = (it[31].toInt() or 0x80).toByte() }
            X25519.dh(probe, u)
            assertTrue(classic.isValidHpkePublicKey(u), "the top bit is ignored (RFC 7748 §5)")
        }
        // The only other encodings left once the top bit is masked: p - 1 to 2^255 - 1, the
        // non-canonical ones among them. Only p - 1 (order 2), p (0) and p + 1 (1) are refused.
        for (k in -1..18) {
            val u = ByteArray(32) { 0xFF.toByte() }.also { it[31] = 0x7F }
            val low = 0xED + k // p = 2^255 - 19 ends in 0xed
            u[0] = low.toByte()
            val refusedByDh = runCatching { X25519.dh(probe, u) }.isFailure
            assertEquals(refusedByDh, !classic.isValidHpkePublicKey(u), "p + $k")
            assertEquals(k in -1..1, refusedByDh, "p + $k")
        }
    }

    /** 0x0020's check gives XWing.isValidPublicKey's verdict, without its scalar multiplication. */
    @Test
    fun theXWingCheckAgreesWithCryptoKmp() {
        val keys =
            List(16) { pq.generateHpkeKeyPair().publicKey } +
                SmallOrderX25519.ENCODINGS.map { u -> pq.generateHpkeKeyPair().publicKey.also { u.copyInto(it, it.size - 32) } } +
                listOf(badKey(pq), ByteArray(1216), ByteArray(1215), ByteArray(1217))
        for (k in keys) assertEquals(XWing.isValidPublicKey(k), pq.isValidHpkePublicKey(k))
    }

    private class World(
        val suite: MlsCipherSuite,
        val alice: MlsGroup,
        val bob: MlsGroup,
        val carol: MlsGroup,
    ) {
        val all = listOf(alice, bob, carol)
    }

    private fun world(suite: MlsCipherSuite): World {
        val alice = MlsGroup.create("alice".encodeToByteArray(), cipherSuite = suite)
        val b = MlsGroup.createKeyPackage("bob".encodeToByteArray(), suite)
        val c = MlsGroup.createKeyPackage("carol".encodeToByteArray(), suite)
        val add = alice.addMembers(listOf(b.keyPackage.toTlsBytes(), c.keyPackage.toTlsBytes()))
        return World(suite, alice, MlsGroup.processWelcome(add.welcomeBytes!!, b), MlsGroup.processWelcome(add.welcomeBytes, c))
    }

    /** dave's KeyPackage with [leaf] and [edit] applied, re-signed so only the edit is wrong. */
    private fun keyPackage(
        suite: MlsCipherSuite,
        leaf: (LeafNode) -> LeafNode = { it },
        edit: (MlsKeyPackage) -> MlsKeyPackage = { it },
    ): MlsKeyPackage {
        val b = MlsGroup.createKeyPackage("dave".encodeToByteArray(), suite)
        val edited = leaf(b.keyPackage.leafNode)
        val signed = edited.copy(signature = suite.signWithLabel(b.signaturePrivateKey, "LeafNodeTBS", edited.encodeTbs()))
        val kp = edit(b.keyPackage.copy(leafNode = signed))
        return kp.copy(signature = suite.signWithLabel(b.signaturePrivateKey, "KeyPackageTBS", kp.encodeTbs()))
    }

    /** A standalone proposal from alice, signed and MACed for the current epoch. */
    private fun proposalFrom(
        w: World,
        proposal: Proposal,
    ): ByteArray {
        val state = w.alice.saveState()
        val ctx = state.groupContext.toTlsBytes()
        val content = FramedContent(w.alice.groupId, w.alice.epoch, Sender(SenderType.MEMBER, w.alice.leafIndex), ByteArray(0), ContentType.PROPOSAL, proposal.toTlsBytes())
        val signature = Framing.sign(state.signingPrivateKey, WireFormat.PUBLIC_MESSAGE, content, ctx, w.suite)
        val tag = Framing.membershipTag(state.epochSecrets.membershipKey, content, ctx, signature, null, w.suite)
        return MlsMessage.fromPublicMessage(Framing.publicMessage(content, signature, null, tag)).toTlsBytes()
    }

    /** A commit from alice carrying [path], signed and MACed for the current epoch. */
    private fun commitFrom(
        w: World,
        path: UpdatePath,
    ): ByteArray {
        val state = w.alice.saveState()
        val ctx = state.groupContext.toTlsBytes()
        val content = FramedContent(w.alice.groupId, w.alice.epoch, Sender(SenderType.MEMBER, w.alice.leafIndex), ByteArray(0), ContentType.COMMIT, Commit(emptyList<ProposalOrRef>(), path).toTlsBytes())
        val signature = Framing.sign(state.signingPrivateKey, WireFormat.PUBLIC_MESSAGE, content, ctx, w.suite)
        val confirmationTag = ByteArray(w.suite.hashLength)
        val tag = Framing.membershipTag(state.epochSecrets.membershipKey, content, ctx, signature, confirmationTag, w.suite)
        return MlsMessage.fromPublicMessage(Framing.publicMessage(content, signature, confirmationTag, tag)).toTlsBytes()
    }

    /** alice's honest UpdatePath for an empty commit, which she then drops. */
    private fun honestPath(w: World): UpdatePath {
        val staged = w.alice.stageCommit().also { w.alice.clearPendingCommit() }
        return Commit.decodeTls(TlsReader(staged.commitBytes)).updatePath!!
    }

    private fun assertRefused(
        why: String,
        block: () -> Unit,
    ) {
        val error = assertFailsWith<IllegalArgumentException>(why) { block() }
        assertContains(error.message.orEmpty(), "not a valid HPKE public key", message = "$why: refused for another reason")
    }

    /** Every member can still commit, and each commit reaches everyone. */
    private fun assertEveryoneCanCommit(w: World) {
        for (committer in w.all) {
            val commit = committer.commit()
            for (g in w.all) if (g !== committer) g.processFramedCommit(commit.framedCommitBytes)
        }
        for (g in w.all) assertContentEquals(w.alice.epochAuthenticator, g.epochAuthenticator)
    }

    /**
     * The audit's reproduction: a re-signed KeyPackage whose leaf
     * encryption_key is 1,216 bytes of 0xFF passed validation, joined the
     * group, and from then on alice's and bob's commits both threw.
     */
    @Test
    fun anInvalidEncryptionKeyCannotWedgeTheGroup() {
        for (suite in suites) {
            val w = world(suite)
            val evil = keyPackage(suite, leaf = { it.copy(encryptionKey = badKey(suite)) })
            assertRefused("$suite: committer adds it") { w.alice.addMember(evil.toTlsBytes()) }
            assertRefused("$suite: bob receives the Add") { w.bob.processMessage(proposalFrom(w, Proposal.Add(evil))) }
            assertRefused("$suite: carol receives the Add") { w.carol.processMessage(proposalFrom(w, Proposal.Add(evil))) }
            assertEveryoneCanCommit(w)
        }
    }

    @Test
    fun anInvalidInitKeyIsRefused() {
        for (suite in suites) {
            val w = world(suite)
            val evil = keyPackage(suite, edit = { it.copy(initKey = badKey(suite)) })
            assertRefused("$suite: committer adds it") { w.alice.proposeAdd(evil.toTlsBytes()) }
            assertRefused("$suite: bob receives the Add") { w.bob.processMessage(proposalFrom(w, Proposal.Add(evil))) }
            assertEveryoneCanCommit(w)
        }
    }

    @Test
    fun anUpdateWithAnInvalidEncryptionKeyIsRefused() {
        for (suite in suites) {
            val w = world(suite)
            val state = w.alice.saveState()
            val mine =
                w.alice
                    .members()
                    .first { it.first == w.alice.leafIndex }
                    .second
            val unsigned = mine.copy(leafNodeSource = LeafNodeSource.UPDATE, lifetime = null, parentHash = null, encryptionKey = badKey(suite))
            val leaf = unsigned.copy(signature = suite.signWithLabel(state.signingPrivateKey, "LeafNodeTBS", unsigned.encodeTbs(w.alice.groupId, w.alice.leafIndex)))
            assertRefused("$suite: bob receives the Update") { w.bob.processMessage(proposalFrom(w, Proposal.Update(leaf))) }
            assertEveryoneCanCommit(w)
        }
    }

    @Test
    fun anUpdatePathWithAnInvalidKeyIsRefused() {
        for (suite in suites) {
            val w = world(suite)
            val path = honestPath(w)
            val badNode = path.copy(nodes = path.nodes.mapIndexed { i, n -> if (i == 0) n.copy(encryptionKey = badKey(suite)) else n })
            assertRefused("$suite: a bad parent node key") { w.bob.processMessage(commitFrom(w, badNode)) }

            val unsigned = path.leafNode.copy(encryptionKey = badKey(suite))
            val leaf = unsigned.copy(signature = suite.signWithLabel(w.alice.saveState().signingPrivateKey, "LeafNodeTBS", unsigned.encodeTbs(w.alice.groupId, w.alice.leafIndex)))
            assertRefused("$suite: a bad leaf key") { w.carol.processMessage(commitFrom(w, path.copy(leafNode = leaf))) }
            assertEveryoneCanCommit(w)
        }
    }

    /** A joiner's tree (Welcome, GroupInfo, external join) is checked node by node. */
    @Test
    fun aTreeWithAnInvalidParentKeyIsRefused() {
        for (suite in suites) {
            val w = world(suite)
            w.bob.commit().also { c -> for (g in listOf(w.alice, w.carol)) g.processFramedCommit(c.framedCommitBytes) }
            val tree = RatchetTree.decodeTls(TlsReader(w.alice.exportTreeBytes()))
            val parent = tree.parentNodeIndices().first { tree.getNode(it) is TreeNode.Parent }
            tree.setParent(parent, (tree.getNode(parent) as TreeNode.Parent).parentNode.copy(encryptionKey = badKey(suite)))
            val context =
                w.alice
                    .saveState()
                    .groupContext
                    .copy(treeHash = tree.treeHash(suite))
            assertRefused("$suite: a bad parent key in a joined tree") { GroupValidation.validateTree(tree, context, MlsGroupPolicy.Permissive) }
        }
    }

    private fun withExternalPub(
        w: World,
        data: ByteArray,
    ): ByteArray {
        val honest = w.alice.groupInfo()
        val unsigned = honest.copy(extensions = honest.extensions.map { if (it.extensionType == 0x0004) Extension(0x0004, data) else it })
        val signed = unsigned.copy(signature = w.suite.signWithLabel(w.alice.saveState().signingPrivateKey, "GroupInfoTBS", unsigned.encodeTbs()))
        return signed.toTlsBytes()
    }

    @Test
    fun anInvalidExternalPubIsRefused() {
        for (suite in suites) {
            val w = world(suite)
            val bare = withExternalPub(w, badKey(suite))
            assertRefused("$suite: a bad bare external_pub") { MlsGroup.externalJoin(bare, "zara".encodeToByteArray()) }
            val wrapped =
                withExternalPub(
                    w,
                    TlsWriter()
                        .apply { putOpaqueVarInt(badKey(suite)) }
                        .toByteArray(),
                )
            assertRefused("$suite: a bad opaque external_pub") { MlsGroup.externalJoin(wrapped, "zara".encodeToByteArray()) }
            // The honest GroupInfo still joins.
            val joined = MlsGroup.externalJoin(w.alice.groupInfoMessage(), "zara".encodeToByteArray())
            w.alice.processFramedCommit(joined.framedCommitBytes)
            assertEquals(w.alice.epoch, joined.group.epoch)
        }
    }

    /** GroupValidation.kt's external_pub took a bare key of any supported suite's size. */
    @Test
    fun anExternalPubOfAnotherSuitesSizeIsRefused() {
        val w = world(pq)
        val classicKey = classic.generateHpkeKeyPair().publicKey
        assertFailsWith<IllegalArgumentException> { MlsGroup.externalJoin(withExternalPub(w, classicKey), "zara".encodeToByteArray()) }
        val c = world(classic)
        val pqKey = pq.generateHpkeKeyPair().publicKey
        assertFailsWith<IllegalArgumentException> { MlsGroup.externalJoin(withExternalPub(c, pqKey), "zara".encodeToByteArray()) }
    }
}
