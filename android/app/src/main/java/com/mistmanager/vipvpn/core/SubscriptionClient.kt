package com.mistmanager.vipvpn.core

import com.mistmanager.vipvpn.BuildConfig
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.util.Arrays
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

internal fun requestProxy(port: Int?): Proxy {
    if (port == null) return Proxy.NO_PROXY
    require(port in 1..65535) { "Недоступен порт VPN." }
    return Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port))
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
        activeConnection: AtomicReference<HttpsURLConnection?>? = null,
        isCancelled: () -> Boolean = { false },
    ): List<Profile> {
        val proxy = requestProxy(proxyPort)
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
                parsed.password == null
        ) { "Подписка требует HTTPS." }
        return raw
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
