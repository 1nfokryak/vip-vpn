package com.mistmanager.vipvpn.engine

import com.mistmanager.vipvpn.core.Base64Codec
import com.mistmanager.vipvpn.core.IpLiteral
import com.mistmanager.vipvpn.core.Settings
import com.mistmanager.vipvpn.core.parseUrl
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class ClashApiClient(
    private val sslSocketFactory: SSLSocketFactory = defaultSslSocketFactory(),
    private val hostnameVerifier: HostnameVerifier = HttpsURLConnection.getDefaultHostnameVerifier(),
) {
    private val json = Json { ignoreUnknownKeys = true }

    fun probeLink(
        link: PlanLink,
        probeUrl: String,
        healthPort: Int,
        probeToken: String,
        timeoutMs: Int = DEFAULT_PROBE_TIMEOUT_MS,
        isCancelled: () -> Boolean = { false },
    ): Long {
        if (isCancelled()) {
            throw IllegalStateException("Проверка отменена.")
        }
        val parsed = parseUrl(probeUrl)
            ?: throw IllegalArgumentException("Неверный HTTPS-адрес для проверки.")
        require(parsed.scheme == "https" && parsed.host.isNotEmpty()) {
            "Нужен адрес HTTPS для проверки."
        }
        val port = parsed.portOrKnownDefault() ?: 443
        val targetHost = if (parsed.isIpv6) "[${parsed.host}]" else parsed.host
        val hostHeader = if (port == 443) targetHost else "$targetHost:$port"
        val requestPath = buildString {
            append(parsed.path.ifEmpty { "/" })
            if (!parsed.query.isNullOrEmpty()) {
                append('?')
                append(parsed.query)
            }
        }

        val authBytes = "${link.tag}:$probeToken".toByteArray(Charsets.UTF_8)
        val basicAuth = Base64Codec.encodeStandard(authBytes)
        authBytes.fill(0)

        val startNanos = System.nanoTime()
        val deadlineNanos = startNanos + timeoutMs.toLong() * 1_000_000L

        fun remainingMs(): Int {
            if (isCancelled()) throw IllegalStateException("Проверка отменена.")
            val leftNs = deadlineNanos - System.nanoTime()
            if (leftNs <= 0L) {
                throw IOException("Превышено время ожидания ответа HTTPS.")
            }
            return (leftNs / 1_000_000L).coerceIn(1L, timeoutMs.toLong()).toInt()
        }

        val activeSocket = AtomicReference<Socket?>(null)
        val cancelTask = probeCancelExecutor.scheduleAtFixedRate(
            {
                if (isCancelled()) {
                    activeSocket.get()?.let { sock -> runCatching { sock.close() } }
                }
            },
            CANCEL_POLL_MS,
            CANCEL_POLL_MS,
            TimeUnit.MILLISECONDS,
        )
        try {
            Socket().use { rawSocket ->
                activeSocket.set(rawSocket)
                rawSocket.tcpNoDelay = true
                rawSocket.connect(InetSocketAddress("127.0.0.1", healthPort), remainingMs())
                rawSocket.soTimeout = remainingMs()

                val connectReq = buildString {
                    append("CONNECT $targetHost:$port HTTP/1.1\r\n")
                    append("Host: $targetHost:$port\r\n")
                    append("Proxy-Authorization: Basic $basicAuth\r\n")
                    append("Proxy-Connection: close\r\n\r\n")
                }
                val rawOut = rawSocket.getOutputStream()
                rawOut.write(connectReq.toByteArray(Charsets.US_ASCII))
                rawOut.flush()

                // Читаем заголовки напрямую из rawSocket без BufferedInputStream,
                // чтобы не проглотить первые байты TLS ServerHello до апгрейда сокета.
                val connectHeaders = readHttpHeaderBlock(rawSocket.getInputStream(), MAX_HEADER_BYTES)
                val connectCode = parseStatusCode(connectHeaders)
                if (connectCode != 200) {
                    throw IOException("Локальный прокси проверки отклонил соединение ($connectCode).")
                }

                rawSocket.soTimeout = remainingMs()
                val sslSocket = (sslSocketFactory.createSocket(
                    rawSocket,
                    parsed.host,
                    port,
                    true,
                ) as SSLSocket)
                sslSocket.use { tls ->
                    activeSocket.set(tls)
                    configureTls(tls)
                    tls.soTimeout = remainingMs()
                    tls.startHandshake()

                    if (!hostnameVerifier.verify(parsed.host, tls.session)) {
                        throw IOException("Имя сервера проверки не совпало с сертификатом TLS.")
                    }

                    val httpGet = buildString {
                        append("GET $requestPath HTTP/1.1\r\n")
                        append("Host: $hostHeader\r\n")
                        append("User-Agent: Mozilla/5.0\r\n")
                        append("Accept: */*\r\n")
                        append("Connection: close\r\n\r\n")
                    }
                    val tlsOut = tls.getOutputStream()
                    tlsOut.write(httpGet.toByteArray(Charsets.US_ASCII))
                    tlsOut.flush()

                    tls.soTimeout = remainingMs()
                    val tlsIn = BufferedInputStream(tls.getInputStream())
                    val responseHeaders = readHttpHeaderBlock(tlsIn, MAX_HEADER_BYTES)
                    val statusCode = parseStatusCode(responseHeaders)
                    if (statusCode !in 200..299) {
                        throw IOException("Сервер проверки вернул статус $statusCode вместо 2xx.")
                    }
                }
            }
        } catch (e: IllegalStateException) {
            throw e
        } catch (_: Exception) {
            if (isCancelled()) {
                throw IllegalStateException("Проверка отменена.")
            }
            throw IllegalStateException(PROBE_FAILED_MESSAGE)
        } finally {
            cancelTask.cancel(false)
            activeSocket.set(null)
        }

        if (isCancelled()) {
            throw IllegalStateException("Проверка отменена.")
        }
        return ((System.nanoTime() - startNanos) / 1_000_000L).coerceAtLeast(0L)
    }

    fun select(apiPort: Int, secret: String, tag: String) {
        selectGroup(apiPort, secret, "vip", tag)
    }

    fun selectGroup(apiPort: Int, secret: String, group: String, tag: String) {
        val encodedGroup = URLEncoder.encode(group, "UTF-8").replace("+", "%20")
        val url = URL("http://127.0.0.1:$apiPort/proxies/$encodedGroup")
        val conn = (url.openConnection(Proxy.NO_PROXY) as HttpURLConnection)
        try {
            conn.requestMethod = "PUT"
            conn.connectTimeout = API_TIMEOUT_MS
            conn.readTimeout = API_TIMEOUT_MS
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.doOutput = true
            conn.setRequestProperty("Authorization", "Bearer $secret")
            conn.setRequestProperty("Content-Type", "application/json")

            val payload = buildJsonObject { put("name", tag) }.toString().toByteArray(Charsets.UTF_8)
            conn.outputStream.use { out ->
                out.write(payload)
                out.flush()
            }

            val code = conn.responseCode
            if (code != HttpURLConnection.HTTP_NO_CONTENT) {
                throw IllegalStateException("Ядро отклонило смену сервера.")
            }
        } catch (e: IllegalStateException) {
            throw e
        } catch (_: Exception) {
            throw IllegalStateException("Ядро не подтвердило смену маршрута.")
        } finally {
            conn.disconnect()
        }
    }

    fun selectLink(
        apiPort: Int,
        secret: String,
        plan: ConnectionPlan,
        index: Int,
        previousIndex: Int? = null,
    ) {
        val link = plan.links[index]
        if (plan.hasNestedPrimary()) {
            if (index < 2) {
                selectGroup(apiPort, secret, "vip-primary", link.tag)
                if (previousIndex == null || previousIndex >= 2) {
                    selectGroup(apiPort, secret, "vip", "vip-primary")
                }
            } else {
                selectGroup(apiPort, secret, "vip", link.tag)
            }
        } else {
            selectGroup(apiPort, secret, "vip", link.tag)
        }
    }

    fun setDnsPath(apiPort: Int, secret: String, link: PlanLink?) {
        val target = if (link != null && ConnectionPlan.isInteractive(link)) {
            "interactive-${link.tag}"
        } else {
            "vip"
        }
        selectGroup(apiPort, secret, "vip-interactive", target)
    }

    fun checkDns(apiPort: Int, secret: String, settings: Settings): Boolean {
        val host = ConfigPlanner.probeHost(settings) ?: return false
        val encodedHost = URLEncoder.encode(host, "UTF-8")
        val obj = queryApi(
            apiPort,
            secret,
            "/dns/query?name=$encodedHost&type=A&disable_cache=true",
            MAX_DNS_RESPONSE_BYTES,
            DNS_TIMEOUT_MS,
        ) ?: return false
        return hasIpv4Answer(obj)
    }

    fun ready(apiPort: Int, secret: String, connectTimeoutMs: Int = API_TIMEOUT_MS): Boolean {
        val obj = queryApi(
            apiPort = apiPort,
            secret = secret,
            path = "/version",
            maxBytes = 4096,
            timeoutMs = API_TIMEOUT_MS,
            connectTimeoutMs = connectTimeoutMs,
        ) ?: return false
        return (obj["version"] as? JsonPrimitive)?.content?.startsWith("sing-box ") == true
    }

    fun stats(apiPort: Int, secret: String): Pair<Long, Long>? {
        val obj = queryApi(apiPort, secret, "/connections", MAX_STATS_RESPONSE_BYTES) ?: return null
        val down = (obj["downloadTotal"] as? JsonPrimitive)?.longOrNull ?: return null
        val up = (obj["uploadTotal"] as? JsonPrimitive)?.longOrNull ?: return null
        return down to up
    }

    /**
     * Возвращает список активных TCP-соединений через vip или vip-primary:
     * (id, upload, download).
     */
    fun tcpVipConnections(apiPort: Int, secret: String): List<Triple<String, Long, Long>> {
        val obj = queryApi(apiPort, secret, "/connections", MAX_STATS_RESPONSE_BYTES) ?: return emptyList()
        val list = obj["connections"] as? JsonArray ?: return emptyList()
        val out = ArrayList<Triple<String, Long, Long>>(list.size)
        for (entry in list) {
            val connObj = entry as? JsonObject ?: continue
            val id = (connObj["id"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: continue
            val meta = connObj["metadata"] as? JsonObject ?: continue
            val network = (meta["network"] as? JsonPrimitive)?.contentOrNull?.lowercase(Locale.ROOT) ?: continue
            if (network != "tcp") continue
            val chains = connObj["chains"] as? JsonArray ?: continue
            val viaVip = chains.any { ch ->
                val name = (ch as? JsonPrimitive)?.takeIf { it.isString }?.content
                name == "vip" || name == "vip-primary"
            }
            if (!viaVip) continue
            val upload = (connObj["upload"] as? JsonPrimitive)?.longOrNull ?: 0L
            val download = (connObj["download"] as? JsonPrimitive)?.longOrNull ?: 0L
            out.add(Triple(id, upload, download))
        }
        return out
    }

    /**
     * Закрывает отдельное соединение через DELETE /connections/{id}.
     */
    fun closeConnection(apiPort: Int, secret: String, id: String): Boolean {
        if (!isSafeConnectionId(id)) return false
        val url = URL("http://127.0.0.1:$apiPort/connections/$id")
        val conn = (url.openConnection(Proxy.NO_PROXY) as HttpURLConnection)
        return try {
            conn.requestMethod = "DELETE"
            conn.connectTimeout = API_TIMEOUT_MS
            conn.readTimeout = API_TIMEOUT_MS
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.setRequestProperty("Authorization", "Bearer $secret")
            conn.responseCode in 200..299
        } catch (_: Exception) {
            false
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Подписывается на поток NDJSON /traffic (одна строка в секунду), предварительно
     * запрашивая базовые счётчики из /connections. Не управляет туннелем.
     */
    fun streamTraffic(
        apiPort: Int,
        secret: String,
        isCancelled: () -> Boolean,
        onSample: (Long, Long) -> Unit,
    ) {
        var down = 0L
        var up = 0L
        stats(apiPort, secret)?.let { (rx, tx) ->
            down = rx
            up = tx
            if (!isCancelled()) onSample(down, up)
        }
        if (isCancelled()) return

        val url = URL("http://127.0.0.1:$apiPort/traffic")
        val conn = (url.openConnection(Proxy.NO_PROXY) as HttpURLConnection)
        try {
            conn.requestMethod = "GET"
            conn.connectTimeout = API_TIMEOUT_MS
            conn.readTimeout = TRAFFIC_READ_TIMEOUT_MS
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.setRequestProperty("Authorization", "Bearer $secret")
            if (conn.responseCode != HttpURLConnection.HTTP_OK) return
            BufferedInputStream(conn.inputStream).use { input ->
                while (!isCancelled()) {
                    val delta = nextTrafficDelta(input) ?: break
                    down = saturateAdd(down, delta.first)
                    up = saturateAdd(up, delta.second)
                    if (!isCancelled()) onSample(down, up)
                }
            }
        } catch (_: Exception) {
            // Обрыв потока статистики обрабатывается вызывающей стороной.
        } finally {
            conn.disconnect()
        }
    }

    private fun queryApi(
        apiPort: Int,
        secret: String,
        path: String,
        maxBytes: Int,
        timeoutMs: Int = API_TIMEOUT_MS,
        connectTimeoutMs: Int = timeoutMs,
    ): JsonObject? {
        val url = URL("http://127.0.0.1:$apiPort$path")
        val conn = (url.openConnection(Proxy.NO_PROXY) as HttpURLConnection)
        return try {
            conn.requestMethod = "GET"
            conn.connectTimeout = connectTimeoutMs
            conn.readTimeout = timeoutMs
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.setRequestProperty("Authorization", "Bearer $secret")
            if (conn.responseCode != HttpURLConnection.HTTP_OK) return null
            val bytes = readBounded(conn.inputStream, maxBytes)
            json.parseToJsonElement(String(bytes, Charsets.UTF_8)).jsonObject
        } catch (_: Exception) {
            null
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Проверяем другие пути только после отказа. Активный не переключается
     * до успешного HTTPS-ответа от кандидата. Никогда не падает на direct.
     */
    fun choose(
        plan: ConnectionPlan,
        settings: Settings,
        ports: EnginePorts,
        preferred: Int,
        skipCurrent: Boolean,
        isCancelled: () -> Boolean = { false },
        skipIndices: Set<Int> = emptySet(),
    ): Pair<Int, Long> {
        val order = ArrayList<Int>(plan.links.size)
        if (!skipCurrent && preferred in plan.links.indices && preferred !in skipIndices) {
            order.add(preferred)
        }
        for (i in plan.links.indices) {
            if (i != preferred && i !in skipIndices) order.add(i)
        }

        for (index in order) {
            if (isCancelled()) throw IllegalStateException("Проверка отменена.")
            val link = plan.links[index]
            val ms = try {
                probeLink(
                    link = link,
                    probeUrl = settings.probe,
                    healthPort = ports.healthPort,
                    probeToken = ports.probeToken,
                    timeoutMs = DEFAULT_PROBE_TIMEOUT_MS,
                    isCancelled = isCancelled,
                )
            } catch (_: Exception) {
                null
            }
            if (ms != null) {
                if (isCancelled()) throw IllegalStateException("Проверка отменена.")
                selectLink(ports.apiPort, ports.apiSecret, plan, index, previousIndex = null)
                return index to ms
            }
        }
        throw IllegalStateException(ALL_FAILED_MESSAGE)
    }

    private fun configureTls(socket: SSLSocket) {
        val supported = socket.supportedProtocols.toSet()
        val allowed = listOf("TLSv1.3", "TLSv1.2").filter { it in supported }
        if (allowed.isNotEmpty()) {
            socket.enabledProtocols = allowed.toTypedArray()
        }
        try {
            val params = socket.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            socket.sslParameters = params
        } catch (_: Exception) {
            // HostnameVerifier runs explicitly immediately after handshake.
        }
    }

    companion object {
        const val DEFAULT_PROBE_TIMEOUT_MS = 10_000
        const val FAST_GRPC_TIMEOUT_MS = 4_000
        const val API_TIMEOUT_MS = 2_000
        const val TRAFFIC_READ_TIMEOUT_MS = 3_000
        const val DNS_TIMEOUT_MS = 4_000
        private const val MAX_HEADER_BYTES = 16 * 1024
        private const val MAX_DNS_RESPONSE_BYTES = 64 * 1024
        private const val MAX_STATS_RESPONSE_BYTES = 8 * 1024 * 1024
        private const val MAX_TRAFFIC_LINE_BYTES = 256
        private const val CANCEL_POLL_MS = 75L
        private val trafficJson = Json { ignoreUnknownKeys = true }
        private val probeCancelExecutor = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "vip-probe-cancel").apply { isDaemon = true }
        }

        internal fun isSafeConnectionId(id: String): Boolean =
            id.isNotEmpty() && id.length <= 128 && id.all { ch ->
                ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9' || ch == '-' || ch == '_'
            }

        const val PROBE_FAILED_MESSAGE =
            "Через сервер не прошёл запрос HTTPS. Проверьте ключ, доступность сервера и адрес проверки."
        const val ALL_FAILED_MESSAGE =
            "Нет ответа HTTPS через VPN. Проверьте сервер, DNS и адрес проверки. Прямое подключение вместо VPN не использовалось."

        private fun defaultSslSocketFactory(): SSLSocketFactory =
            HttpsURLConnection.getDefaultSSLSocketFactory()

        internal fun hasIpv4Answer(answer: JsonObject): Boolean {
            val status = (answer["Status"] as? JsonPrimitive)?.intOrNull ?: return false
            if (status != 0) return false
            if ((answer["TC"] as? JsonPrimitive)?.booleanOrNull == true) return false
            val records = answer["Answer"] as? JsonArray ?: return false
            return records.any { entry ->
                val rec = entry as? JsonObject ?: return@any false
                val type = (rec["type"] as? JsonPrimitive)?.intOrNull ?: return@any false
                if (type != 1) return@any false
                val data = (rec["data"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
                    ?: return@any false
                val ip = IpLiteral.parseV4(data) ?: return@any false
                val isBroadcast = ip.bytes.all { (it.toInt() and 0xFF) == 255 }
                !ip.isUnspecified && !ip.isMulticast && !isBroadcast
            }
        }

        internal fun nextTrafficDelta(input: InputStream): Pair<Long, Long>? {
            val out = ByteArrayOutputStream(64)
            var endedWithNewline = false
            while (out.size() < MAX_TRAFFIC_LINE_BYTES) {
                val b = input.read()
                if (b == -1) break
                out.write(b)
                if (b == '\n'.code) {
                    endedWithNewline = true
                    break
                }
            }
            if (!endedWithNewline) return null
            val obj = try {
                trafficJson.parseToJsonElement(String(out.toByteArray(), Charsets.UTF_8)).jsonObject
            } catch (_: Exception) {
                return null
            }
            val downPrim = obj["down"] as? JsonPrimitive ?: return null
            val upPrim = obj["up"] as? JsonPrimitive ?: return null
            if (downPrim.isString || upPrim.isString) return null
            val down = downPrim.longOrNull?.takeIf { it >= 0L } ?: return null
            val up = upPrim.longOrNull?.takeIf { it >= 0L } ?: return null
            return down to up
        }

        private fun saturateAdd(a: Long, b: Long): Long =
            if (Long.MAX_VALUE - a < b) Long.MAX_VALUE else a + b

        internal fun readHttpHeaderBlock(input: InputStream, maxBytes: Int): String {
            val out = ByteArrayOutputStream(256)
            var lineLength = 0
            while (out.size() < maxBytes) {
                val b = input.read()
                if (b == -1) break
                out.write(b)
                when (b) {
                    '\r'.code -> Unit
                    '\n'.code -> {
                        if (lineLength == 0) {
                            return String(out.toByteArray(), Charsets.ISO_8859_1)
                        }
                        lineLength = 0
                    }
                    else -> lineLength++
                }
            }
            if (out.size() >= maxBytes) {
                throw IOException("Слишком большой заголовок ответа HTTP.")
            }
            val raw = String(out.toByteArray(), Charsets.ISO_8859_1)
            if (raw.isEmpty()) throw IOException("Пустой ответ HTTP.")
            return raw
        }

        internal fun parseStatusCode(headers: String): Int {
            val firstLine = headers.lineSequence().firstOrNull()?.trim().orEmpty()
            val parts = firstLine.split(' ')
            if (parts.size < 2 || !parts[0].startsWith("HTTP/")) {
                throw IOException("Неверный заголовок ответа HTTP.")
            }
            return parts[1].toIntOrNull()
                ?: throw IOException("Неверный код ответа HTTP.")
        }

        private fun readBounded(stream: InputStream, maxBytes: Int): ByteArray {
            stream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                var total = 0
                while (true) {
                    val read = input.read(buf)
                    if (read == -1) break
                    total += read
                    if (total > maxBytes) {
                        throw IOException("Слишком большой ответ API ядра.")
                    }
                    out.write(buf, 0, read)
                }
                return out.toByteArray()
            }
        }
    }
}
