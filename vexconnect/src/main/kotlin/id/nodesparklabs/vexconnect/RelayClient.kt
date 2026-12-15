package id.nodesparklabs.vexconnect

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Low-level OkHttp WebSocket wrapper for the VexConnect relay.
 *
 * All payloads are AES-256-GCM encrypted — the relay routes messages by
 * type/topic only and never reads the payload plaintext.
 *
 * Reconnects automatically with exponential backoff on unexpected drops.
 * OkHttp sends WebSocket ping frames every 30 s to keep the connection alive.
 */
internal class RelayClient(
    private val relayUrl: String,
    private val topic: String,
    /** v1: the session key (both directions). v2: the master key. */
    private val key: ByteArray,
    /** 1 = legacy protocol, 2 = direction keys + AAD + seq + encrypted ping/pong. */
    val protocol: Int = 1,
    lastRecvSeq: Long = 0,
    lastSendSeq: Long = 0,
) {
    private val recvKey: ByteArray = if (protocol == 2) CryptoBox.d2wKey(key) else key
    private val sendKey: ByteArray = if (protocol == 2) CryptoBox.w2dKey(key) else key

    private val _seqState = MutableStateFlow(SeqState(lastRecvSeq, lastSendSeq))
    /** v2 counters; the bridge exposes them so the wallet can persist them. */
    val seqState: StateFlow<SeqState> = _seqState

    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .pingInterval(30, TimeUnit.SECONDS)
        .build()

    private val _channel = Channel<Map<String, Any?>>(capacity = 64)

    val events: Flow<Map<String, Any?>> = _channel.receiveAsFlow()

    @Volatile private var webSocket: WebSocket? = null
    @Volatile private var userClosed = false
    @Volatile var isReconnecting = false
        private set
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    // Conflated: a trySend while nobody is waiting is still picked up on the next receive()
    private val reconnectTrigger = Channel<Unit>(Channel.CONFLATED)

    /** Signal an immediate reconnect attempt, skipping the current backoff delay. */
    fun reconnectNow() {
        if (!userClosed) reconnectTrigger.trySend(Unit)
    }

    fun connect() {
        val request = Request.Builder().url(relayUrl).build()
        webSocket = client.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(ws: WebSocket, response: Response) {
                isReconnecting = false
                ws.send(JSONObject().apply {
                    put("type", "subscribe")
                    put("topic", topic)
                }.toString())
            }

            override fun onMessage(ws: WebSocket, text: String) {
                if (protocol == 2) { onMessageV2(ws, text); return }
                try {
                    val json = JSONObject(text)
                    when (json.optString("type")) {
                        "subscribe" -> return
                        "ping" -> {
                            ws.send(JSONObject().apply {
                                put("type", "pong")
                                put("topic", topic)
                            }.toString())
                            return
                        }
                    }

                    // "payload" in the map handed on is always the decrypted
                    // envelope: a payload sent in the clear, or one that does
                    // not decrypt with the session key, did not come from the
                    // dApp (anyone who knows the topic can post to it), so the
                    // message is dropped.
                    val map = json.toMap().toMutableMap()
                    map.remove("payload")
                    if (json.has("payload")) {
                        val payloadObj = json.optJSONObject("payload") ?: return
                        if (!payloadObj.has("iv") || !payloadObj.has("ct")) return
                        val decrypted = CryptoBox.decrypt(
                            key,
                            CryptoBox.Envelope(payloadObj.getString("iv"), payloadObj.getString("ct")),
                        )
                        map["payload"] = JSONObject(decrypted).toMap()
                    }

                    _channel.trySend(map)
                } catch (_: Exception) { }
            }

            override fun onClosing(ws: WebSocket, code: Int, reason: String) {
                ws.close(1000, null)
                handleDrop()
            }

            override fun onClosed(ws: WebSocket, code: Int, reason: String) {
                handleDrop()
            }

            override fun onFailure(ws: WebSocket, t: Throwable, response: Response?) {
                handleDrop()
            }
        })
    }

    // Reconnect dengan exponential backoff: 3s → 6s → 12s → 24s → 48s → 60s
    // Guard isReconnecting mencegah loop ganda kalau WebSocket baru langsung drop lagi.
    // reconnectNow() bisa mempersingkat delay aktif lewat reconnectTrigger (conflated channel).
    private fun handleDrop() {
        if (userClosed) { _channel.close(); return }
        if (isReconnecting) return
        isReconnecting = true
        scope.launch {
            var delayMs = 3_000L
            repeat(6) {
                // Wait for either the backoff delay OR an external "reconnect now" signal
                withTimeoutOrNull(delayMs) { reconnectTrigger.receive() }
                if (userClosed) { isReconnecting = false; return@launch }
                try {
                    connect()
                    // isReconnecting akan di-reset ke false oleh onOpen kalau berhasil
                    return@launch
                } catch (_: Exception) { }
                delayMs = (delayMs * 2).coerceAtMost(60_000L)
            }
            isReconnecting = false
            _channel.close() // semua retry gagal → emit Disconnected ke bridge
        }
    }

    /**
     * Protocol v2: every message must be sealed by the dApp with the
     * dApp->wallet key, bound to its type and topic (AAD), and carry a seq
     * higher than the last one accepted. A bare ping gets no answer, so a
     * stranger who knows the topic cannot probe whether the wallet is online.
     */
    private fun onMessageV2(ws: WebSocket, text: String) {
        try {
            val json = JSONObject(text)
            val type = json.optString("type")
            if (type.isEmpty() || type == "subscribe") return
            if (json.optInt("v") != 2 || json.optString("topic") != topic) return
            val payloadObj = json.optJSONObject("payload") ?: return
            if (!payloadObj.has("iv") || !payloadObj.has("ct")) return
            val decrypted = CryptoBox.decrypt(
                recvKey,
                CryptoBox.Envelope(payloadObj.getString("iv"), payloadObj.getString("ct")),
                CryptoBox.aadV2(type, topic),
            )
            val payload = JSONObject(decrypted).toMap().toMutableMap()
            val seq = when (val s = payload.remove("seq")) {
                is Int -> s.toLong()
                is Long -> s
                else -> return // fractional or out-of-range numbers are not valid seq values
            }
            if (seq <= 0 || seq > MAX_SAFE_INTEGER) return
            // dApp seq values are clock based (>= its Date.now()), so anything
            // older than the window is a replay even if the stored counter was lost.
            if (seq < System.currentTimeMillis() - REPLAY_WINDOW_MS) return
            synchronized(this) {
                val s = _seqState.value
                if (seq <= s.lastRecv) return
                _seqState.value = s.copy(lastRecv = seq)
            }
            if (type == "ping") {
                val nonce = payload["nonce"] as? String ?: return
                sendMessage("pong", mapOf("nonce" to nonce))
                return
            }
            _channel.trySend(mapOf("type" to type, "topic" to topic, "payload" to payload))
        } catch (_: Exception) { }
    }

    /** Strictly increasing and clock-based, so a wallet that restarted without
     * stored counters still sends numbers above everything it sent before. */
    @Synchronized
    private fun nextSendSeq(): Long {
        val s = _seqState.value
        val next = maxOf(s.lastSend + 1, System.currentTimeMillis())
        _seqState.value = s.copy(lastSend = next)
        return next
    }

    fun sendMessage(type: String, payload: Map<String, Any?>, pub: String? = null) {
        val env = if (protocol == 2) {
            val sealed = payload.toMutableMap().apply { put("seq", nextSendSeq()) }
            CryptoBox.encrypt(sendKey, JSONObject(sealed as Map<*, *>).toString(), CryptoBox.aadV2(type, topic))
        } else {
            CryptoBox.encrypt(key, JSONObject(payload).toString())
        }
        webSocket?.send(JSONObject().apply {
            put("type", type)
            put("topic", topic)
            put("payload", JSONObject().apply {
                put("iv", env.iv)
                put("ct", env.ct)
            })
            if (pub != null) put("pub", pub)
            if (protocol == 2) put("v", 2)
        }.toString())
    }

    fun close() {
        userClosed = true
        scope.cancel()
        webSocket?.close(1000, "session ended")
        webSocket = null
        _channel.close()
    }
}

private const val REPLAY_WINDOW_MS = 10 * 60_000L
private const val MAX_SAFE_INTEGER = 9_007_199_254_740_991L

internal fun JSONObject.toMap(): Map<String, Any?> {
    val result = mutableMapOf<String, Any?>()
    for (k in keys()) {
        result[k] = when (val v = get(k)) {
            is JSONObject -> v.toMap()
            is JSONArray  -> v.toList()
            JSONObject.NULL -> null
            else -> v
        }
    }
    return result
}

internal fun JSONArray.toList(): List<Any?> = (0 until length()).map { i ->
    when (val v = get(i)) {
        is JSONObject -> v.toMap()
        is JSONArray  -> v.toList()
        JSONObject.NULL -> null
        else -> v
    }
}
