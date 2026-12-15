package id.nodesparklabs.vexconnect

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.util.encoders.Base64
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object CryptoBox {

    data class Envelope(val iv: String, val ct: String)

    private const val ALG     = "AES/GCM/NoPadding"
    private const val TAG_LEN = 128
    private const val IV_LEN  = 12
    private val rng = SecureRandom()

    // Standard Base64 with padding (same as the web SDK's btoa). BouncyCastle's
    // encoder is plain Java, so this class also runs in JVM unit tests.

    /** [aad] is used by protocol v2 only; v1 envelopes carry none. */
    fun encrypt(key: ByteArray, plaintext: String, aad: ByteArray? = null): Envelope {
        val iv = ByteArray(IV_LEN).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance(ALG)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_LEN, iv))
        if (aad != null) cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return Envelope(iv = Base64.toBase64String(iv), ct = Base64.toBase64String(ct))
    }

    fun decrypt(key: ByteArray, env: Envelope, aad: ByteArray? = null): String {
        val iv = Base64.decode(env.iv)
        val ct = Base64.decode(env.ct)
        val cipher = Cipher.getInstance(ALG)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_LEN, iv))
        if (aad != null) cipher.updateAAD(aad)
        return String(cipher.doFinal(ct), Charsets.UTF_8)
    }

    // ── X25519 ECDH + HKDF-SHA256 key derivation ────────────────────────────

    /** Returns (privateKeyBytes, publicKeyBytes), each 32 bytes. */
    fun generateX25519KeyPair(): Pair<ByteArray, ByteArray> {
        val priv = X25519PrivateKeyParameters(rng)
        val pub  = priv.generatePublicKey()
        return priv.encoded to pub.encoded
    }

    /**
     * ECDH + HKDF-SHA256.
     * - salt: 32 zero bytes (RFC 5869 defined default)
     * - info: "vexconnect-session-key-v1"
     * Output: 32-byte AES-256-GCM key.
     */
    fun deriveSessionKey(walletPrivateKey: ByteArray, dappPublicKey: ByteArray): ByteArray {
        val agreement = X25519Agreement()
        agreement.init(X25519PrivateKeyParameters(walletPrivateKey, 0))
        val sharedSecret = ByteArray(32)
        agreement.calculateAgreement(X25519PublicKeyParameters(dappPublicKey, 0), sharedSecret, 0)

        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(
            sharedSecret,
            ByteArray(32),  // 32 zero-byte salt
            "vexconnect-session-key-v1".toByteArray(Charsets.UTF_8),
        ))
        val derived = ByteArray(32)
        hkdf.generateBytes(derived, 0, 32)
        return derived
    }

    // ── Protocol v2 ─────────────────────────────────────────────────────────
    // One master key per session (HKDF salt = session id) and one key per
    // direction derived from it, so a message cannot be reflected back to its
    // sender. Only the master key is persisted. Must match the web SDK
    // (src/crypto.ts) byte for byte.

    fun deriveMasterKeyV2(walletPrivateKey: ByteArray, dappPublicKey: ByteArray, sessionId: String): ByteArray {
        val agreement = X25519Agreement()
        agreement.init(X25519PrivateKeyParameters(walletPrivateKey, 0))
        val sharedSecret = ByteArray(32)
        agreement.calculateAgreement(X25519PublicKeyParameters(dappPublicKey, 0), sharedSecret, 0)
        return hkdf(sharedSecret, sessionId.toByteArray(Charsets.UTF_8), "vexconnect-session-key-v2")
    }

    /** dApp -> wallet key (wallet decrypts with it). */
    fun d2wKey(master: ByteArray): ByteArray = hkdf(master, ByteArray(32), "vexconnect-v2-d2w")

    /** wallet -> dApp key (wallet encrypts with it). */
    fun w2dKey(master: ByteArray): ByteArray = hkdf(master, ByteArray(32), "vexconnect-v2-w2d")

    /** AES-GCM additional data binding the clear routing fields to the ciphertext. */
    fun aadV2(type: String, topic: String): ByteArray =
        "vexconnect-v2|$type|$topic".toByteArray(Charsets.UTF_8)

    private fun hkdf(ikm: ByteArray, salt: ByteArray, info: String): ByteArray {
        val gen = HKDFBytesGenerator(SHA256Digest())
        gen.init(HKDFParameters(ikm, salt, info.toByteArray(Charsets.UTF_8)))
        val out = ByteArray(32)
        gen.generateBytes(out, 0, 32)
        return out
    }
}
