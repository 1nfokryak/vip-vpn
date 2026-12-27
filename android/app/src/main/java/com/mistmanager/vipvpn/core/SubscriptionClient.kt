package com.mistmanager.vipvpn.core

import com.mistmanager.vipvpn.BuildConfig
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.Authenticator
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.PasswordAuthentication
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.util.Arrays
import java.util.Locale
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.withLock

internal fun requestProxy(port: Int?): Proxy {
    if (port == null) return Proxy.NO_PROXY
    require(port in 1..65535) { "Недоступен порт VPN." }
    return Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port))
}

internal object AppProxyAuth {
    private val lock = ReentrantLock()
    private val activeEntries = ArrayList<Pair<Int, String>>()

    @Volatile
    private var activeByPort: Map<Int, String> = emptyMap()

    private val authenticator = object : Authenticator() {
        override fun getPasswordAuthentication(): PasswordAuthentication? {
            if (requestorType != RequestorType.PROXY) return null
            val host = requestingHost?.lowercase(Locale.ROOT) ?: return null
            if (host != "127.0.0.1" && host != "localhost") return null
            val token = activeByPort[requestingPort] ?: return null
            return PasswordAuthentication("app", token.toCharArray())
        }
    }

    init {
        System.setProperty("jdk.http.auth.tunneling.disabledSchemes", "")
        System.setProperty("jdk.http.auth.proxying.disabledSchemes", "")
    }

    fun <T> withProxyAuth(proxyPort: Int?, proxyToken: String?, block: () -> T): T {
        if (proxyPort == null || proxyPort !in 1..65535 || proxyToken.isNullOrEmpty()) {
            return block()
        }
        val entry = proxyPort to proxyToken
        lock.withLock {
            val wasEmpty = activeEntries.isEmpty()
            activeEntries.add(entry)
            activeByPort = activeEntries.associate { it }
            if (wasEmpty) {
                Authenticator.setDefault(authenticator)
            }
        }
        return try {
            block()
        } finally {
            lock.withLock {
                activeEntries.remove(entry)
                activeByPort = if (activeEntries.isEmpty()) {
                    emptyMap()
                } else {
                    activeEntries.associate { it }
                }
                if (activeEntries.isEmpty()) {
                    Authenticator.setDefault(null)
                }
            }
        }
    }
}

object SubscriptionClient {
    const val USER_AGENT = "VIP-VPN/${BuildConfig.VERSION_NAME}"
    const val MAX_RESPONSE_BYTES = 1024 * 1024
    const val TIMEOUT_MS = 15_000
    const val MAX_REDIRECTS = 3

    internal val tlsFactory: SSLSocketFactory by lazy {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, null, null)
        ModernTlsSocketFactory(ctx.socketFactory)
    }

    fun fetch(
        link: String,
        proxyPort: Int? = null,
        proxyToken: String? = null,
        activeConnection: AtomicReference<HttpsURLConnection?>? = null,
        isCancelled: () -> Boolean = { false },
    ): List<Profile> {
        val proxy = requestProxy(proxyPort)
        return AppProxyAuth.withProxyAuth(proxyPort, proxyToken) {
            fetchWithProxy(link, proxy, activeConnection, isCancelled)
        }
    }

    private fun fetchWithProxy(
        link: String,
        proxy: Proxy,
        activeConnection: AtomicReference<HttpsURLConnection?>?,
        isCancelled: () -> Boolean,
    ): List<Profile> {
        var current = validateHttpsUrl(link.trim())
        var redirects = 0

        while (true) {
            check(!isCancelled()) { "Подключение изменилось. Повторите загрузку подписки." }
            val conn = (URL(current).openConnection(proxy) as? HttpsURLConnection)
                ?: throw IllegalArgumentException("Подписка требует HTTPS.")
            conn.sslSocketFactory = tlsFactory
            conn.instanceFollowRedirects = false
            conn.connectTimeout = TIMEOUT_MS
            conn.readTimeout = TIMEOUT_MS
            conn.requestMethod = "GET"
            conn.useCaches = false
            conn.setRequestProperty("User-Agent", USER_AGENT)
            conn.setRequestProperty("Accept", "text/plain, */*")

            activeConnection?.set(conn)
            try {
                if (isCancelled()) {
                    throw IllegalStateException("Подключение изменилось. Повторите загрузку подписки.")
                }
                val status = try {
                    conn.responseCode
                } catch (_: IOException) {
                    if (isCancelled()) {
                        throw IllegalStateException("Подключение изменилось. Повторите загрузку подписки.")
                    }
                    throw IllegalStateException("Не удалось скачать подписку. Проверьте адрес и сеть.")
                }

                if (status in intArrayOf(301, 302, 303, 307, 308)) {
                    require(redirects < MAX_REDIRECTS) {
                        "Слишком много перенаправлений подписки."
                    }
                    val location = conn.getHeaderField("Location")?.trim()
                        ?: throw IllegalStateException("Нужна прямая HTTPS-ссылка на список ключей.")
                    val resolved = try {
                        URL(URL(current), location).toString()
                    } catch (_: Exception) {
                        throw IllegalArgumentException("Неверная ссылка перенаправления подписки.")
                    }
                    current = validateHttpsUrl(resolved)
                    redirects++
                    continue
                }

                if (status != HttpsURLConnection.HTTP_OK) {
                    throw IllegalStateException("Нужна прямая HTTPS-ссылка на список ключей.")
                }

                val bodyBytes = try {
                    readBounded(conn.inputStream, MAX_RESPONSE_BYTES, isCancelled)
                } catch (e: IllegalArgumentException) {
                    throw e
                } catch (e: IllegalStateException) {
                    throw e
                } catch (_: IOException) {
                    if (isCancelled()) {
                        throw IllegalStateException("Подключение изменилось. Повторите загрузку подписки.")
                    }
                    throw IllegalStateException("Ошибка чтения подписки.")
                }

                return try {
                    val text = String(bodyBytes, Charsets.UTF_8)
                    ProfileParser.parseList(text)
                } finally {
                    Arrays.fill(bodyBytes, 0.toByte())
                }
            } finally {
                activeConnection?.compareAndSet(conn, null)
                conn.disconnect()
            }
        }
    }

    internal fun validateHttpsUrl(raw: String): String {
        require(raw.isNotEmpty() && !raw.hasControlChars()) { "Неверная ссылка подписки." }
        val parsed = parseUrl(raw)
            ?: throw IllegalArgumentException("Неверная ссылка подписки.")
        require(
            parsed.scheme == "https" &&
                parsed.host.isNotEmpty() &&
                parsed.username.isEmpty() &&
                parsed.password == null &&
                (parsed.port == null || parsed.port in 1..65535)
        ) { "Подписка требует HTTPS." }
        val host = parsed.host.lowercase(Locale.ROOT).removePrefix("[").removeSuffix("]").trimEnd('.')
        require(
            host.isNotEmpty() &&
                host != "localhost" &&
                !host.endsWith(".localhost") &&
                !host.endsWith(".local")
        ) { "Подписка не может обращаться к локальным адресам." }
        val ip = IpLiteral.parse(host)
        if (ip != null) {
            require(!isBlockedSubscriptionIp(ip)) {
                "Подписка не может обращаться к локальным или частным IP-адресам."
            }
        }
        return raw
    }

    private fun isBlockedSubscriptionIp(ip: ParsedIp): Boolean {
        if (ip.isLoopback || ip.isUnspecified || ip.isMulticast) return true
        val b = ip.bytes
        return if (ip.isV4) {
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            val b2 = b[2].toInt() and 0xFF
            val b3 = b[3].toInt() and 0xFF
            b0 == 0 ||
                b0 == 10 ||
                (b0 == 100 && b1 in 64..127) ||
                (b0 == 169 && b1 == 254) ||
                (b0 == 172 && b1 in 16..31) ||
                (b0 == 192 && b1 == 168) ||
                (b0 == 255 && b1 == 255 && b2 == 255 && b3 == 255)
        } else {
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            // IPv4-mapped IPv6 ::ffff:0:0/96
            val isV4Mapped = (0..9).all { b[it] == 0.toByte() } &&
                (b[10].toInt() and 0xFF) == 0xFF &&
                (b[11].toInt() and 0xFF) == 0xFF
            if (isV4Mapped) {
                return isBlockedSubscriptionIp(ParsedIp(b.copyOfRange(12, 16)))
            }
            // Unique local fc00::/7 or link-local fe80::/10
            (b0 and 0xFE) == 0xFC || (b0 == 0xFE && (b1 and 0xC0) == 0x80)
        }
    }

    private fun readBounded(stream: java.io.InputStream, maxBytes: Int, isCancelled: () -> Boolean): ByteArray {
        stream.use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                check(!isCancelled()) { "Подключение изменилось. Повторите загрузку подписки." }
                val read = input.read(buf)
                if (read == -1) break
                total += read
                if (total > maxBytes) {
                    throw IllegalArgumentException("Нужен непустой список до 1 МБ.")
                }
                out.write(buf, 0, read)
            }
            Arrays.fill(buf, 0.toByte())
            return out.toByteArray()
        }
    }

    private class ModernTlsSocketFactory(
        private val delegate: SSLSocketFactory,
    ) : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

        override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket =
            restrict(delegate.createSocket(s, host, port, autoClose))

        override fun createSocket(host: String, port: Int): Socket =
            restrict(delegate.createSocket(host, port))

        override fun createSocket(
            host: String,
            port: Int,
            localHost: InetAddress,
            localPort: Int,
        ): Socket = restrict(delegate.createSocket(host, port, localHost, localPort))

        override fun createSocket(host: InetAddress, port: Int): Socket =
            restrict(delegate.createSocket(host, port))

        override fun createSocket(
            address: InetAddress,
            port: Int,
            localAddress: InetAddress,
            localPort: Int,
        ): Socket = restrict(delegate.createSocket(address, port, localAddress, localPort))

        private fun restrict(socket: Socket): Socket {
            if (socket is SSLSocket) {
                val supported = socket.supportedProtocols.toSet()
                val allowed = listOf("TLSv1.3", "TLSv1.2").filter { it in supported }
                if (allowed.isNotEmpty()) {
                    socket.enabledProtocols = allowed.toTypedArray()
                }
            }
            return socket
        }
    }
}
