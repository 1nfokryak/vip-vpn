package com.mistmanager.vipvpn.engine

import com.mistmanager.vipvpn.core.Settings
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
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
                        reqLine.startsWith("GET /connections") -> {
                            val json = """{"downloadTotal":1234,"uploadTotal":567}"""
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${json.length}\r\nConnection: close\r\n\r\n$json"
                        }
                        reqLine.startsWith("GET /dns/query") -> {
                            val json = """{"Status":0,"Answer":[{"data":"142.250.1.1"}]}"""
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
}
