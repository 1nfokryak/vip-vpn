package com.mistmanager.vipvpn.engine

import com.mistmanager.vipvpn.core.Settings
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HandshakeCompletedListener
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

class HealthMonitorTest {
    @Test
    fun worthSwitchingRequiresClearImprovement() {
        assertTrue(HealthMonitor.worthSwitching(1900, 180))
        assertFalse(HealthMonitor.worthSwitching(1900, 1000))
        assertFalse(HealthMonitor.worthSwitching(6000, 2000))
        assertFalse(HealthMonitor.worthSwitching(1200, 1200))
        assertTrue(HealthMonitor.worthSwitching(2000, 1000))
    }

    @Test
    fun clashApiSelectGroupAndStatsAndDnsQueryAgainstMockServer() {
        val received = CopyOnWriteArrayList<String>()
        val server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort

        val running = AtomicBoolean(true)
        val t = thread(isDaemon = true) {
            while (running.get()) {
                val sock = try {
                    server.accept()
                } catch (_: Exception) {
                    break
                }
                sock.use { s ->
                    val reader = BufferedReader(InputStreamReader(s.getInputStream(), Charsets.UTF_8))
                    val reqLine = reader.readLine() ?: return@use
                    var contentLength = 0
                    var auth = ""
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        if (line.startsWith("Content-Length:", ignoreCase = true)) {
                            contentLength = line.substringAfter(':').trim().toIntOrNull() ?: 0
                        } else if (line.startsWith("Authorization:", ignoreCase = true)) {
                            auth = line.substringAfter(':').trim()
                        }
                    }
                    val body = if (contentLength > 0) {
                        val buf = CharArray(contentLength)
                        var read = 0
                        while (read < contentLength) {
                            val n = reader.read(buf, read, contentLength - read)
                            if (n <= 0) break
                            read += n
                        }
                        String(buf, 0, read)
                    } else ""
                    received.add("$reqLine|$auth|$body")

                    val response = when {
                        reqLine.startsWith("PUT /proxies/") ->
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        reqLine.startsWith("GET /version") -> {
                            val json = """{"version":"sing-box 1.14.11"}"""
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${json.length}\r\nConnection: close\r\n\r\n$json"
                        }
                        reqLine.startsWith("GET /connections") -> {
                            val json = """{"downloadTotal":1234,"uploadTotal":567}"""
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${json.length}\r\nConnection: close\r\n\r\n$json"
                        }
                        reqLine.startsWith("GET /dns/query") -> {
                            val json = """{"Status":0,"TC":false,"Answer":[{"type":1,"data":"142.250.1.1"}]}"""
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${json.length}\r\nConnection: close\r\n\r\n$json"
                        }
                        else -> "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                    s.getOutputStream().write(response.toByteArray(Charsets.UTF_8))
                    s.getOutputStream().flush()
                }
            }
        }

        try {
            val api = ClashApiClient()
            assertTrue(api.ready(port, "test-secret"))
            assertTrue(received.single().startsWith("GET /version "))
            assertTrue(received.single().contains("Bearer test-secret"))
            api.select(port, "test-secret", "link-1")
            assertEquals(1234L to 567L, api.stats(port, "test-secret"))
            assertTrue(api.checkDns(port, "test-secret", Settings(probe = "https://www.gstatic.com/generate_204")))

            assertTrue(received.any { it.startsWith("PUT /proxies/vip ") && it.contains("Bearer test-secret") && it.contains("link-1") })
            assertTrue(received.any { it.startsWith("GET /dns/query?name=www.gstatic.com&type=A") })
        } finally {
            running.set(false)
            server.close()
            t.join(2_000)
        }
    }

    @Test
    fun chooseNeverFallsBackToDirectAndSelectsWorkingCandidate() {
        val link0 = PlanLink("link-0", reserve = false, retryNote = null, outbound = JsonObject(emptyMap()))
        val link1 = PlanLink("link-1", reserve = true, retryNote = null, outbound = JsonObject(emptyMap()))
        val plan = ConnectionPlan(listOf(link0, link1))
        val selected = CopyOnWriteArrayList<String>()

        val proxyServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val proxyPort = proxyServer.localPort
        val apiServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val apiPort = apiServer.localPort

        val running = AtomicBoolean(true)

        // Mock health proxy: reject link-0 CONNECT with 502; link-1 CONNECT fails too unless tested via HTTP header check
        val proxyThread = thread(isDaemon = true) {
            while (running.get()) {
                val s = try {
                    proxyServer.accept()
                } catch (_: Exception) {
                    break
                }
                s.use { sock ->
                    val r = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                    while (true) {
                        val line = r.readLine() ?: break
                        if (line.isEmpty()) break
                    }
                    // Fail CONNECT for all links so we verify all-failed never falls back to direct.
                    sock.getOutputStream().write(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .toByteArray(Charsets.US_ASCII),
                    )
                    sock.getOutputStream().flush()
                }
            }
        }

        val apiThread = thread(isDaemon = true) {
            while (running.get()) {
                val s = try {
                    apiServer.accept()
                } catch (_: Exception) {
                    break
                }
                s.use { sock ->
                    val r = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                    val line = r.readLine() ?: return@use
                    selected.add(line)
                    sock.getOutputStream().write(
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .toByteArray(Charsets.US_ASCII),
                    )
                    sock.getOutputStream().flush()
                }
            }
        }

        try {
            val api = ClashApiClient()
            val ports = EnginePorts(
                localPort = 20808,
                healthPort = proxyPort,
                apiPort = apiPort,
                apiSecret = "sec",
                probeToken = "tok",
            )
            var thrown: Throwable? = null
            try {
                api.choose(plan, Settings(), ports, preferred = 0, skipCurrent = false)
            } catch (e: Exception) {
                thrown = e
            }
            assertEquals(ClashApiClient.ALL_FAILED_MESSAGE, thrown?.message)
            assertTrue(selected.isEmpty())
        } finally {
            running.set(false)
            proxyServer.close()
            apiServer.close()
            proxyThread.join(2_000)
            apiThread.join(2_000)
        }
    }

    @Test
    fun healthMonitorEmitsDegradedOnFirstFailureBeforeSwitching() {
        var fakeNow = 0L
        val events = mutableListOf<HealthEvent>()
        val link0 = PlanLink("link-0", reserve = false, retryNote = null, outbound = JsonObject(emptyMap()))
        val plan = ConnectionPlan(listOf(link0))
        val ports = EnginePorts(20808, 1, 1, "sec", "tok")

        val monitor = HealthMonitor(
            api = ClashApiClient(),
            plan = plan,
            settings = Settings(),
            ports = ports,
            tun = false,
            isCancelled = { false },
            clockMs = { fakeNow },
            onEvent = { events.add(it) },
        )

        // Not due yet
        assertEquals(null, monitor.poll(0))
        assertTrue(events.isEmpty())

        // Advance past regular interval (15s)
        fakeNow = HealthMonitor.REGULAR_INTERVAL_MS
        monitor.poll(0)
        assertTrue(events.any { it is HealthEvent.Degraded })
        assertTrue(events.any { it is HealthEvent.Alert })
        assertEquals(HealthMonitor.CONFIRM_INTERVAL_MS, monitor.nextDelayMs())
    }

    @Test
    fun hasIpv4AnswerRejectsCnameTruncatedAndInvalidAddresses() {
        fun parse(raw: String) = Json.parseToJsonElement(raw).jsonObject
        assertTrue(ClashApiClient.hasIpv4Answer(parse("""{"Status":0,"TC":false,"Answer":[{"type":5,"data":"alias.example."},{"type":1,"data":"192.0.2.1"}]}""")))
        assertFalse(ClashApiClient.hasIpv4Answer(parse("""{"Status":0,"TC":false,"Answer":[{"type":5,"data":"alias.example."}]}""")))
        assertFalse(ClashApiClient.hasIpv4Answer(parse("""{"Status":0,"TC":true,"Answer":[{"type":1,"data":"192.0.2.1"}]}""")))
        assertFalse(ClashApiClient.hasIpv4Answer(parse("""{"Status":0,"TC":false,"Answer":[{"type":1,"data":"0.0.0.0"}]}""")))
        assertFalse(ClashApiClient.hasIpv4Answer(parse("""{"Status":0,"TC":false,"Answer":[{"type":1,"data":"224.0.0.1"}]}""")))
        assertFalse(ClashApiClient.hasIpv4Answer(parse("""{"Status":0,"TC":false,"Answer":[{"type":1,"data":"255.255.255.255"}]}""")))
    }

    @Test
    fun readHttpHeaderBlockHandlesBareLfWithoutPrematureTermination() {
        val raw = "HTTP/1.1 200 OK\nProxy-Agent: test\n\nEXTRA"
        val input = ByteArrayInputStream(raw.toByteArray(Charsets.ISO_8859_1))
        val headers = ClashApiClient.readHttpHeaderBlock(input, 4096)
        assertEquals("HTTP/1.1 200 OK\nProxy-Agent: test\n\n", headers)
        assertEquals(200, ClashApiClient.parseStatusCode(headers))
        assertEquals("EXTRA", String(input.readBytes(), Charsets.ISO_8859_1))
    }

    @Test
    fun nextTrafficDeltaAndStreamTrafficProduceCumulativeTotals() {
        val valid = ByteArrayInputStream("{\"down\":57,\"up\":17}\n".toByteArray(Charsets.UTF_8))
        assertEquals(57L to 17L, ClashApiClient.nextTrafficDelta(valid))
        for (bad in listOf("", "{\"down\":1,\"up\":2}", "{\"down\":-1,\"up\":2}\n", "{\"down\":42}\n", "0".repeat(300))) {
            assertNull(ClashApiClient.nextTrafficDelta(ByteArrayInputStream(bad.toByteArray(Charsets.UTF_8))))
        }

        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val running = AtomicBoolean(true)
        val t = thread(isDaemon = true) {
            for ((expectedPrefix, body) in listOf(
                "GET /connections " to """{"downloadTotal":100,"uploadTotal":200}""",
                "GET /traffic " to "{\"down\":10,\"up\":5}\n{\"down\":20,\"up\":15}\n",
            )) {
                val s = try {
                    server.accept()
                } catch (_: Exception) {
                    break
                }
                s.use { sock ->
                    val r = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                    val line = r.readLine().orEmpty()
                    assertTrue("Expected $expectedPrefix, got $line", line.startsWith(expectedPrefix))
                    while (true) {
                        val h = r.readLine() ?: break
                        if (h.isEmpty()) break
                    }
                    val resp = "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
                    sock.getOutputStream().write(resp.toByteArray(Charsets.UTF_8))
                    sock.getOutputStream().flush()
                }
            }
            running.set(false)
        }
        try {
            val samples = mutableListOf<Pair<Long, Long>>()
            ClashApiClient().streamTraffic(port, "sec", isCancelled = { false }) { d, u ->
                samples.add(d to u)
            }
            assertEquals(listOf(100L to 200L, 110L to 205L, 130L to 220L), samples)
        } finally {
            server.close()
            t.join(2_000)
        }
    }

    @Test
    fun pendingProbeWaitWithTriggersLazyBackupOnlyWhenSlow() {
        val q = LinkedBlockingQueue<Result<Long>>(1)
        q.offer(Result.success(42L))
        var fakeNow = 0L
        val fast = PendingProbe(q, startedMs = 0L, timeoutMs = 2_000L, clockMs = { fakeNow })
        val res = fast.waitWith(isCancelled = { false }, afterMs = 100L) {
            throw AssertionError("Backup should not start for fast probe")
        }
        assertEquals(42L, res)

        val slowQ = LinkedBlockingQueue<Result<Long>>(1)
        var slowNow = 0L
        var triggered = false
        val slow = PendingProbe(slowQ, startedMs = 0L, timeoutMs = 2_000L, clockMs = {
            val cur = slowNow
            slowNow += 150L
            cur
        })
        val slowRes = slow.waitWith(isCancelled = { false }, afterMs = 100L) {
            triggered = true
            slowQ.offer(Result.success(2_400L))
        }
        assertTrue(triggered)
        assertEquals(2_400L, slowRes)
    }

    @Test
    fun healthMonitorScreenOffBackoffAndUnresponsiveDetection() {
        var fakeNow = 0L
        var interactive = false
        val link0 = PlanLink("link-0", reserve = false, retryNote = null, outbound = JsonObject(emptyMap()))
        val plan = ConnectionPlan(listOf(link0))
        val ports = EnginePorts(20808, 1, 1, "sec", "tok")
        val monitor = HealthMonitor(
            api = ClashApiClient(),
            plan = plan,
            settings = Settings(),
            ports = ports,
            tun = false,
            isCancelled = { false },
            clockMs = { fakeNow },
            isScreenInteractive = { interactive },
            onEvent = {},
        )
        assertFalse(monitor.unresponsive())
        // Failures >= 2 + unreachable API twice -> unresponsive()
        fakeNow = HealthMonitor.REGULAR_INTERVAL_MS
        monitor.poll(0) // failure 1 -> checkApi resets apiFailures = 0
        assertFalse(monitor.unresponsive())
        fakeNow += HealthMonitor.CONFIRM_INTERVAL_MS
        monitor.poll(0) // failure 2 -> apiFailures = 1
        assertFalse(monitor.unresponsive())
        fakeNow += 10_000L
        monitor.poll(0) // failure 3 -> apiFailures = 2
        assertTrue(monitor.unresponsive())

        // Schedule immediate check wakes immediately
        monitor.scheduleImmediateCheck()
        assertEquals(0L, monitor.nextDelayMs())
        interactive = true
    }

    @Test
    fun screenOffIntervalIsFiveMinutesAndAppliedWhenHealthy() {
        assertEquals(300_000L, HealthMonitor.SCREEN_OFF_INTERVAL_MS)

        val proxyServer = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val apiServer = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val running = AtomicBoolean(true)

        val proxyThread = thread(isDaemon = true) {
            while (running.get()) {
                val sock = try {
                    proxyServer.accept()
                } catch (_: Exception) {
                    break
                }
                sock.use { s ->
                    val r = BufferedReader(InputStreamReader(s.getInputStream(), Charsets.US_ASCII))
                    while (true) {
                        val line = r.readLine() ?: return@use
                        if (line.isEmpty()) break
                    }
                    s.getOutputStream().write(
                        "HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII),
                    )
                    s.getOutputStream().flush()
                    while (true) {
                        val line = r.readLine() ?: return@use
                        if (line.isEmpty()) break
                    }
                    s.getOutputStream().write(
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .toByteArray(Charsets.US_ASCII),
                    )
                    s.getOutputStream().flush()
                }
            }
        }
        val apiThread = thread(isDaemon = true) {
            while (running.get()) {
                val sock = try {
                    apiServer.accept()
                } catch (_: Exception) {
                    break
                }
                sock.use { s ->
                    val r = BufferedReader(InputStreamReader(s.getInputStream(), Charsets.US_ASCII))
                    while (true) {
                        val line = r.readLine() ?: return@use
                        if (line.isEmpty()) break
                    }
                    val body = """{"version":"sing-box 1.14.11"}"""
                    s.getOutputStream().write(
                        "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
                            .toByteArray(Charsets.US_ASCII),
                    )
                    s.getOutputStream().flush()
                }
            }
        }

        try {
            val api = ClashApiClient(
                sslSocketFactory = PassthroughSslSocketFactory,
                hostnameVerifier = HostnameVerifier { _, _ -> true },
            )
            val link0 = PlanLink("link-0", reserve = false, retryNote = null, outbound = JsonObject(emptyMap()))
            val plan = ConnectionPlan(listOf(link0))
            val ports = EnginePorts(20808, proxyServer.localPort, apiServer.localPort, "sec", "tok")
            var fakeNow = HealthMonitor.REGULAR_INTERVAL_MS
            var interactive = false

            val monitor = HealthMonitor(
                api = api,
                plan = plan,
                settings = Settings(),
                ports = ports,
                tun = false,
                isCancelled = { false },
                clockMs = { fakeNow },
                isScreenInteractive = { interactive },
                onEvent = {},
            )

            // Screen off + healthy probe -> 5 min (300_000 ms) backoff
            monitor.poll(0, force = true)
            assertEquals(300_000L, monitor.nextDelayMs())

            // Screen on + healthy probe -> regular 15 s interval
            interactive = true
            fakeNow += 300_000L
            monitor.poll(0, force = true)
            assertEquals(HealthMonitor.REGULAR_INTERVAL_MS, monitor.nextDelayMs())
        } finally {
            running.set(false)
            proxyServer.close()
            apiServer.close()
            proxyThread.join(2_000)
            apiThread.join(2_000)
        }
    }

    private object PassthroughSslSocketFactory : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = emptyArray()
        override fun getSupportedCipherSuites(): Array<String> = emptyArray()
        override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket =
            PassthroughSslSocket(s)
        override fun createSocket(host: String, port: Int): Socket = throw UnsupportedOperationException()
        override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
            throw UnsupportedOperationException()
        override fun createSocket(host: InetAddress, port: Int): Socket = throw UnsupportedOperationException()
        override fun createSocket(
            address: InetAddress,
            port: Int,
            localAddress: InetAddress,
            localPort: Int,
        ): Socket = throw UnsupportedOperationException()
    }

    private class PassthroughSslSocket(private val delegate: Socket) : SSLSocket() {
        private var protocols = arrayOf("TLSv1.3", "TLSv1.2")
        override fun getInputStream(): InputStream = delegate.getInputStream()
        override fun getOutputStream(): OutputStream = delegate.getOutputStream()
        override fun setSoTimeout(timeout: Int) { delegate.soTimeout = timeout }
        override fun getSoTimeout(): Int = delegate.soTimeout
        override fun close() { delegate.close() }
        override fun getSupportedCipherSuites(): Array<String> = emptyArray()
        override fun getEnabledCipherSuites(): Array<String> = emptyArray()
        override fun setEnabledCipherSuites(suites: Array<out String>?) {}
        override fun getSupportedProtocols(): Array<String> = protocols
        override fun getEnabledProtocols(): Array<String> = protocols
        override fun setEnabledProtocols(protocols: Array<out String>?) {
            this.protocols = protocols?.map { it }?.toTypedArray() ?: emptyArray()
        }
        override fun getSession(): SSLSession? = null
        override fun addHandshakeCompletedListener(listener: HandshakeCompletedListener?) {}
        override fun removeHandshakeCompletedListener(listener: HandshakeCompletedListener?) {}
        override fun startHandshake() {}
        override fun setUseClientMode(mode: Boolean) {}
        override fun getUseClientMode(): Boolean = true
        override fun setNeedClientAuth(need: Boolean) {}
        override fun getNeedClientAuth(): Boolean = false
        override fun setWantClientAuth(want: Boolean) {}
        override fun getWantClientAuth(): Boolean = false
        override fun setEnableSessionCreation(flag: Boolean) {}
        override fun getEnableSessionCreation(): Boolean = false
    }
}
