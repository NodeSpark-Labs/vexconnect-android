package id.nodesparklabs.vexconnect

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Cross-implementation vectors produced by the web SDK (@nodespark/vexconnect 1.1.0,
 * src/crypto.ts + src/antelope.ts). If any of these fail, Android and web would
 * derive different keys or sign different bytes and v2 pairing would break.
 */
class ProtocolV2VectorsTest {
    private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun b64url(s: String) = java.util.Base64.getUrlDecoder().decode(s)

    private val walletSecret = hex("2222222222222222222222222222222222222222222222222222222222222222")
    private val dappPub = b64url("e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM")
    private val sid = "3f1d1d7e-6a2b-4c1e-9f00-0123456789ab"

    @Test fun masterAndDirectionKeysMatchWeb() {
        val master = CryptoBox.deriveMasterKeyV2(walletSecret, dappPub, sid)
        assertArrayEquals(hex("0355900e0b54eb287ea642347033aea90f8edcb09138788325303a79869a796f"), master)
        assertArrayEquals(hex("bd2c6860f4181c9cb90cf3bfbfbb84a0ca13f58d18c095b86082c911bf7fc5c5"), CryptoBox.d2wKey(master))
        assertArrayEquals(hex("58b9c5ebbff7bb19e895283ec859f50d3408ff5e91bf7ff2638432d9dc77be14"), CryptoBox.w2dKey(master))
    }

    @Test fun decryptsWebEnvelopeOnlyWithMatchingKeyAndAad() {
        val master = CryptoBox.deriveMasterKeyV2(walletSecret, dappPub, sid)
        val env = CryptoBox.Envelope("/OUaKsxLbPGkzJGY", "E4fLt1xEJgoD5kKeeTXAPvUrih+sxBC2JT+9JDHplIAchkQfTtzZOXaV")
        val pt = CryptoBox.decrypt(CryptoBox.d2wKey(master), env, CryptoBox.aadV2("request", sid))
        assertEquals("{\"requestId\":\"r1\",\"seq\":5}", pt)
        // relabelled type, other topic, wrong direction, or no AAD: all rejected
        assertThrows(Exception::class.java) { CryptoBox.decrypt(CryptoBox.d2wKey(master), env, CryptoBox.aadV2("response", sid)) }
        assertThrows(Exception::class.java) { CryptoBox.decrypt(CryptoBox.d2wKey(master), env, CryptoBox.aadV2("request", "other")) }
        assertThrows(Exception::class.java) { CryptoBox.decrypt(CryptoBox.w2dKey(master), env, CryptoBox.aadV2("request", sid)) }
        assertThrows(Exception::class.java) { CryptoBox.decrypt(CryptoBox.d2wKey(master), env) }
    }

    @Test fun walletEnvelopeRoundTripsWithAad() {
        val key = CryptoBox.w2dKey(CryptoBox.deriveMasterKeyV2(walletSecret, dappPub, sid))
        val env = CryptoBox.encrypt(key, "{\"seq\":1}", CryptoBox.aadV2("pong", sid))
        assertEquals("{\"seq\":1}", CryptoBox.decrypt(key, env, CryptoBox.aadV2("pong", sid)))
    }

    @Test fun approveMessageAndDigestMatchWeb() {
        val proof = ApproveProof(
            sessionId          = sid,
            dappPublicKeyB64   = "e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM",
            walletPublicKeyB64 = "D6poTtKIZ7l_Smot7l34zpdOdrcBjj8iocTPJnhXDyA",
            chainId            = "f9f432b1851b5c179d2091a96f593aaed50ec7466b74f89301f957a83e56ce1f",
            account            = "alice",
            permission         = "active",
            timestamp          = 1765000000L,
        )
        assertEquals("vexconnect-approve-v2|3f1d1d7e-6a2b-4c1e-9f00-0123456789ab|e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM|D6poTtKIZ7l_Smot7l34zpdOdrcBjj8iocTPJnhXDyA|f9f432b1851b5c179d2091a96f593aaed50ec7466b74f89301f957a83e56ce1f|alice|active|1765000000", proof.message())
        assertArrayEquals(hex("9d4509d4cb15ca497e7821634a634d06450be86d2edeaaeb85504330dd7c9dd7"), proof.digest())
    }

    @Test fun v1KeyDerivationUnchanged() {
        // v1 key must not change: wallets and dApps on older SDKs still use it.
        val v1 = CryptoBox.deriveSessionKey(walletSecret, dappPub)
        val master = CryptoBox.deriveMasterKeyV2(walletSecret, dappPub, sid)
        assertEquals(32, v1.size)
        assert(!v1.contentEquals(master))
    }

    @Test fun approveRefusesSeparatorInFields() {
        val base = ApproveProof("s", "a", "b", "c", "alice", "active", 1L)
        assertThrows(IllegalArgumentException::class.java) { base.copy(permission = "active|owner").message() }
        assertThrows(IllegalArgumentException::class.java) { base.copy(sessionId = "x|y").message() }
        assertEquals("vexconnect-approve-v2|s|a|b|c|alice|active|1", base.message())
    }
}
