package com.mistmanager.vipvpn.engine

import com.mistmanager.vipvpn.core.ProfileParser
import com.mistmanager.vipvpn.core.RoutePath
import com.mistmanager.vipvpn.core.RoutingPolicy
import com.mistmanager.vipvpn.core.Settings
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Селекторы и DNS из Android, изолированные входы и HTTP-выходы на loopback без TUN. */
class AndroidLoopbackTest {
    private val host = InetAddress.getByName("127.0.0.1")
    private fun listener() = ServerSocket(0, 8, host).apply { soTimeout = 3_000 }

    @Test
    fun activeStreamSurvivesPrimarySwitchAndLocalDnsHasSoa() {
        val binary = verifiedTestCore()
        val settings = Settings(tlsRetry = true, strict = true, routes = RoutingPolicy(default = RoutePath.Vpn))
        val uri = "vless://${UUID.randomUUID()}@198.51.100.10:443" +
            "?encryption=none&security=tls&sni=example.org&type=tcp&flow=xtls-rprx-vision"
        val primary = ProfileParser.parse(uri)
        val reserve = ProfileParser.parse(uri.replace("198.51.100.10", "198.51.100.11"))
        for (backup in listOf(null, reserve)) {
            val plan = ConnectionPlan.build(primary, backup, settings)
            val secret = UUID.randomUUID().toString()
            val (streamPort, apiPort) = listener().use { a -> listener().use { b -> a.localPort to b.localPort } }
            val dnsPort = DatagramSocket(0, host).use { it.localPort }
            val ports = EnginePorts(20808, 20809, apiPort, secret, "probe")
            val cfg = ConfigPlanner.buildConfig(plan, settings, true, ports)
            val dns = cfg.getValue("dns").jsonObject
            val selectors = cfg.getValue("outbounds").jsonArray.map { it.jsonObject }
                .filter { it["type"] == JsonPrimitive("selector") }
            val listeners = plan.links.map { listener() }
            try {
                val http = listeners.mapIndexed { i, server ->
                    """{"tag":"link-$i","type":"http","server":"127.0.0.1","server_port":${server.localPort}}"""
                }
                val config = """
                    {
                      "log":{"disabled":true},
                      "experimental":${cfg.getValue("experimental")},
                      "inbounds":[
                        {"type":"direct","tag":"stream","listen":"127.0.0.1","listen_port":$streamPort,
                         "network":"tcp","override_address":"127.0.0.1","override_port":443},
                        {"type":"direct","tag":"vpn-in","listen":"127.0.0.1","listen_port":$dnsPort,
                         "network":"udp","override_address":"127.0.0.1","override_port":53}
                      ],
                      "outbounds":[${http.joinToString()},${selectors.joinToString()}],
                      "route":{"rules":[{"inbound":"vpn-in","action":"hijack-dns"}],"final":"vip"},
                      "dns":{"strategy":${dns.getValue("strategy")},"rules":${dns.getValue("rules")},
                             "servers":[{"type":"hosts","tag":"local-hosts","predefined":{"test.invalid":"192.0.2.1"}}],
                             "final":"local-hosts"}
                    }
                """.trimIndent()
                val api = ClashApiClient()
                val proc = ProcessBuilder(binary.absolutePath, "run", "-c", "stdin")
                    .redirectErrorStream(true).start()
                try {
                    proc.outputStream.use { it.write(config.toByteArray()) }
                    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8)
                    while (!api.ready(apiPort, secret)) {
                        assertTrue("Ядро не приняло конфигурацию стенда", proc.isAlive && System.nanoTime() < deadline)
                        Thread.sleep(50)
                    }
                    repeat(10) { i ->
                        val old = i % 2
                        val next = 1 - old
                        stream(streamPort, listeners[old]) { verifyOld ->
                            verifyOld()
                            api.selectLink(apiPort, secret, plan, index = next, previousIndex = old)
                            stream(streamPort, listeners[next]) { verifyNew ->
                                verifyNew()
                                verifyOld()
                            }
                        }
                        verifyDns(dnsPort, 28)
                        verifyDns(dnsPort, 1)
                    }
                } finally {
                    proc.destroy()
                    if (!proc.waitFor(3, TimeUnit.SECONDS)) proc.destroyForcibly().waitFor()
                }
            } finally {
                listeners.forEach(ServerSocket::close)
            }
        }
    }

    // Проверяем фактический выбор выхода по тому, какой локальный сервер принял CONNECT.
    private fun stream(port: Int, backend: ServerSocket, block: (() -> Unit) -> Unit) {
        Socket(host, port).use { client ->
            client.soTimeout = 3_000
            client.getOutputStream().write(1)
            backend.accept().use { server ->
                server.soTimeout = 3_000
                val reader = server.getInputStream().bufferedReader(Charsets.US_ASCII)
                assertTrue(reader.readLine().startsWith("CONNECT 127.0.0.1:443 "))
                while (reader.readLine().isNotEmpty()) Unit
                server.getOutputStream().write("HTTP/1.1 200 OK\r\n\r\n".toByteArray())
                assertEquals(1, reader.read())
                block {
                    client.getOutputStream().write(2)
                    assertEquals(2, reader.read())
                    server.getOutputStream().write(3)
                    assertEquals(3, client.getInputStream().read())
                }
            }
        }
    }

    private fun verifyDns(port: Int, type: Int) {
        val query = byteArrayOf(1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) +
            "\u0004test\u0007invalid\u0000".toByteArray() + byteArrayOf(0, type.toByte(), 0, 1)
        val packet = DatagramPacket(ByteArray(512), 512)
        DatagramSocket(0, host).use { socket ->
            socket.soTimeout = 3_000
            socket.connect(host, port)
            socket.send(DatagramPacket(query, query.size))
            socket.receive(packet)
        }
        val input = DataInputStream(packet.data.inputStream(0, packet.length))
        assertEquals(0x0102, input.readUnsignedShort())
        assertEquals(0x8000, input.readUnsignedShort() and 0x820f) // ответ, без усечения, NOERROR
        assertEquals(1, input.readUnsignedShort())
        assertEquals(if (type == 1) 1 else 0, input.readUnsignedShort())
        assertEquals(if (type == 1) 0 else 1, input.readUnsignedShort())
        input.readUnsignedShort()
        input.skipBytes(query.size - 12)
        // Имя владельца ресурсной записи может быть сжато указателем.
        while (true) {
            val size = input.readUnsignedByte()
            if (size == 0) break
            if (size >= 192) {
                input.readUnsignedByte()
                break
            }
            input.skipBytes(size)
        }
        assertEquals(if (type == 1) 1 else 6, input.readUnsignedShort())
        assertEquals(1, input.readUnsignedShort())
        val ttl = input.readInt()
        val length = input.readUnsignedShort()
        if (type == 1) {
            assertEquals(4, length)
            assertEquals(0xc0000201.toInt(), input.readInt())
        } else {
            assertEquals(60, ttl)
            assertTrue(length >= 22)
            input.skipBytes(length - 4)
            assertEquals(60, input.readInt()) // SOA.MINIMUM
        }
    }
}
