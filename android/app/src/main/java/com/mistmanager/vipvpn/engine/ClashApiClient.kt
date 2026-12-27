package com.mistmanager.vipvpn.engine

import com.mistmanager.vipvpn.core.Settings
import com.mistmanager.vipvpn.core.parseUrl
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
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
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.util.Base64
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
        val basicAuth = Base64.getEncoder().encodeToString(authBytes)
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

        try {
            Socket().use { rawSocket ->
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

                val rawIn = BufferedInputStream(rawSocket.getInputStream())
                val connectHeaders = readHttpHeaderBlock(rawIn, MAX_HEADER_BYTES)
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
                    configureTls(tls)
                    tls.soTimeout = remainingMs()
                    tls.startHandshake()

                    if (!hostnameVerifier.verify(parsed.host, tls.session)) {
                        throw IOException("Имя сервера проверки не совпало с сертификатом TLS.")
                    }

                    val httpGet = buildString {
                        append("GET $requestPath HTTP/1.1\r\n")
                        append("Host: $hostHeader\r\n")
                        append("User-Agent: VIP-VPN/1.3.0\r\n")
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
            throw IllegalStateException(PROBE_FAILED_MESSAGE)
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
        val conn = (url.openConnection() as HttpURLConnection)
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

    fun setDnsPath(apiPort: Int, secret: String, link: PlanLink?) {
        val target = link?.let { "interactive-${it.tag}" } ?: "vip"
        selectGroup(apiPort, secret, "vip-interactive", target)
    }

    fun checkDns(apiPort: Int, secret: String, settings: Settings): Boolean {
        val host = ConfigPlanner.probeHost(settings) ?: return false
        val encodedHost = URLEncoder.encode(host, "UTF-8")
        val url = URL("http://127.0.0.1:$apiPort/dns/query?name=$encodedHost&type=A")
        val conn = (url.openConnection() as HttpURLConnection)
        return try {
            conn.requestMethod = "GET"
            conn.connectTimeout = DNS_TIMEOUT_MS
            conn.readTimeout = DNS_TIMEOUT_MS
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.setRequestProperty("Authorization", "Bearer $secret")
            if (conn.responseCode != HttpURLConnection.HTTP_OK) return false
            val bytes = readBounded(conn.inputStream, MAX_DNS_RESPONSE_BYTES)
            val obj = json.parseToJsonElement(String(bytes, Charsets.UTF_8)).jsonObject
            val status = (obj["Status"] as? JsonPrimitive)?.intOrNull
            val answer = obj["Answer"] as? JsonArray
            status == 0 && !answer.isNullOrEmpty()
        } catch (_: Exception) {
            false
        } finally {
            conn.disconnect()
        }
    }

    fun stats(apiPort: Int, secret: String): Pair<Long, Long>? {
        val url = URL("http://127.0.0.1:$apiPort/connections")
        val conn = (url.openConnection() as HttpURLConnection)
        return try {
            conn.requestMethod = "GET"
            conn.connectTimeout = API_TIMEOUT_MS
            conn.readTimeout = API_TIMEOUT_MS
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.setRequestProperty("Authorization", "Bearer $secret")
            if (conn.responseCode != HttpURLConnection.HTTP_OK) return null
            val bytes = readBounded(conn.inputStream, MAX_STATS_RESPONSE_BYTES)
            val obj = json.parseToJsonElement(String(bytes, Charsets.UTF_8)).jsonObject
            val down = (obj["downloadTotal"] as? JsonPrimitive)?.longOrNull ?: return null
            val up = (obj["uploadTotal"] as? JsonPrimitive)?.longOrNull ?: return null
            down to up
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
    ): Pair<Int, Long> {
        val order = ArrayList<Int>(plan.links.size)
        if (!skipCurrent && preferred in plan.links.indices) {
            order.add(preferred)
        }
        for (i in plan.links.indices) {
            if (i != preferred) order.add(i)
        }

        val baselineIndex = if (skipCurrent) preferred else 0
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
                if (index != baselineIndex) {
                    select(ports.apiPort, ports.apiSecret, link.tag)
                }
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
        const val API_TIMEOUT_MS = 800
        const val DNS_TIMEOUT_MS = 4_000
        private const val MAX_HEADER_BYTES = 16 * 1024
        private const val MAX_DNS_RESPONSE_BYTES = 64 * 1024
        private const val MAX_STATS_RESPONSE_BYTES = 8 * 1024 * 1024

        const val PROBE_FAILED_MESSAGE =
            "Через сервер не прошёл запрос HTTPS. Проверьте ключ, доступность сервера и адрес проверки."
        const val ALL_FAILED_MESSAGE =
            "Нет ответа HTTPS через VPN. Проверьте сервер, DNS и адрес проверки. Прямое подключение вместо VPN не использовалось."

        private fun defaultSslSocketFactory(): SSLSocketFactory =
            HttpsURLConnection.getDefaultSSLSocketFactory()

        internal fun readHttpHeaderBlock(input: InputStream, maxBytes: Int): String {
            val out = ByteArrayOutputStream(256)
            var state = 0
            while (out.size() < maxBytes) {
                val b = input.read()
                if (b == -1) break
                out.write(b)
                state = when {
                    b == '\r'.code && (state == 0 || state == 2) -> state + 1
                    b == '\n'.code && (state == 1 || state == 3) -> state + 1
                    b == '\n'.code && state == 0 -> 4 // tolerate bare \n\n edge case after checking prev
                    else -> 0
                }
                if (state == 4) {
                    return String(out.toByteArray(), Charsets.ISO_8859_1)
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
