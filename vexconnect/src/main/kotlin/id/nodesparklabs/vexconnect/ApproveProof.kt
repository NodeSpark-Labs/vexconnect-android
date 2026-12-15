package id.nodesparklabs.vexconnect

import java.security.MessageDigest

/** Vexanium mainnet chain id (pass as `expectedChainId` to [VexConnect.createBridge]). */
const val VEXANIUM_CHAIN_ID = "f9f432b1851b5c179d2091a96f593aaed50ec7466b74f89301f957a83e56ce1f"

/**
 * Signs the protocol v2 pairing approval with a key of the account being
 * connected, proving to the dApp that this wallet controls the account.
 *
 * Implement it with the wallet's existing Antelope signer: sign the given
 * 32-byte SHA-256 digest directly (no extra hashing) with the private key of
 * `publicKey` and return the signature in Antelope format ("SIG_K1_...").
 */
fun interface ApproveSigner {
    fun sign(digest: ByteArray): String
}

/** Fields bound by the v2 approval signature. Must match the web SDK (src/antelope.ts) byte for byte. */
internal data class ApproveProof(
    val sessionId: String,
    /** dApp X25519 public key exactly as it appeared in the pairing URI (base64url). */
    val dappPublicKeyB64: String,
    /** Wallet X25519 public key exactly as sent with session_approve (base64url). */
    val walletPublicKeyB64: String,
    val chainId: String,
    val account: String,
    val permission: String,
    /** Unix time in seconds. */
    val timestamp: Long,
) {
    fun message(): String {
        val fields = listOf(sessionId, dappPublicKeyB64, walletPublicKeyB64, chainId, account, permission, timestamp.toString())
        // A separator inside a field would let this signature verify for a different set of fields.
        require(fields.none { '|' in it }) { "VexConnect: approval field contains '|'" }
        return (listOf("vexconnect-approve-v2") + fields).joinToString("|")
    }

    fun digest(): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(message().toByteArray(Charsets.UTF_8))
}
