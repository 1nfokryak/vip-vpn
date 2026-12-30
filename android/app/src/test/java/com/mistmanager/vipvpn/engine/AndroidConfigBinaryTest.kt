package com.mistmanager.vipvpn.engine

import com.mistmanager.vipvpn.core.ProfileParser
import com.mistmanager.vipvpn.core.RoutePath
import com.mistmanager.vipvpn.core.RoutingPolicy
import com.mistmanager.vipvpn.core.Settings
import java.io.File
import java.io.OutputStream
import java.security.DigestInputStream
import java.security.MessageDigest
import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test

internal fun verifiedTestCore(): File {
    val binary = File("../../core/sing-box.exe").canonicalFile
    assumeTrue(System.getProperty("os.name").orEmpty().startsWith("Windows") && binary.isFile)
    // Используем тот же эталон, что и клиент Windows, без второй копии хеша.
    val source = File("../../src/engine.rs").readText()
    val expected = Regex("""const\s+HASH:\s*&str\s*=\s*"([a-f0-9]{64})";""").find(source)?.groupValues?.get(1)
        ?: error("Не найден эталон SHA-256 ядра")
    val digest = MessageDigest.getInstance("SHA-256")
    DigestInputStream(binary.inputStream(), digest).use { it.copyTo(OutputStream.nullOutputStream()) }
    assertEquals("Проверка SHA-256 ядра", expected, digest.digest().joinToString("") { "%02x".format(it) })
    return binary
}

class AndroidConfigBinaryTest {
    @Test
    fun pinnedCoreAcceptsAndroidTunConfigsOnWindows() {
        val binary = verifiedTestCore()
        val settings = Settings(
            routes = RoutingPolicy(default = RoutePath.Direct)
                .insert("vpn.example.org", RoutePath.Vpn).first
                .insert("direct.example.org", RoutePath.Direct).first,
            strict = true,
            secureDns = true,
            tlsRetry = true,
            blockQuic = true,
        )
        val uri = "vless://${UUID.randomUUID()}@198.51.100.10:443" +
            "?encryption=none&security=reality&sni=example.com&fp=chrome" +
            "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01234567"
        val grpc = ProfileParser.parse("$uri&type=grpc&serviceName=vip")
        val vision = ProfileParser.parse("$uri&type=tcp&flow=xtls-rprx-vision")
        val tlsUri = uri.substringBefore("security=") + "security=tls&sni=example.com&type=tcp&flow=xtls-rprx-vision"
        val tls = ProfileParser.parse(tlsUri)
        val dynamic = ProfileParser.parse(tlsUri.replace("198.51.100.10", "vpn.example.org"))
        val plans = listOf(
            ConnectionPlan.build(grpc, null, settings),
            ConnectionPlan.build(vision, grpc, settings),
            ConnectionPlan.build(grpc, null, settings, bridge = vision),
            ConnectionPlan.build(tls, null, settings),
            ConnectionPlan.build(dynamic, vision, settings),
        )
        val ports = EnginePorts(20808, 20809, 20810, "secret", "probe", 20811)
        for ((index, plan) in plans.withIndex()) {
            val config = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = ports)
            val proc = ProcessBuilder(binary.absolutePath, "check", "-c", "stdin")
                .redirectErrorStream(true).start()
            try {
                proc.outputStream.use { it.write(config.toString().toByteArray()) }
                proc.inputStream.use { it.copyTo(OutputStream.nullOutputStream()) }
                assertEquals("Ядро отклонило конфигурацию №${index + 1}", 0, proc.waitFor())
            } finally {
                if (proc.isAlive) proc.destroyForcibly().waitFor()
            }
        }
    }
}
