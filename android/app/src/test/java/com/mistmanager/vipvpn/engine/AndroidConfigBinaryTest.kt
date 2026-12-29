package com.mistmanager.vipvpn.engine

import com.mistmanager.vipvpn.core.ProfileParser
import com.mistmanager.vipvpn.core.RoutePath
import com.mistmanager.vipvpn.core.RoutingPolicy
import com.mistmanager.vipvpn.core.Settings
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test

class AndroidConfigBinaryTest {
    @Test
    fun pinnedCoreAcceptsAndroidTunConfigsOnWindows() {
        val binary = File("../../core/sing-box.exe").canonicalFile
        assumeTrue(System.getProperty("os.name").orEmpty().startsWith("Windows") && binary.isFile)
        val settings = Settings(
            routes = RoutingPolicy(default = RoutePath.Direct)
                .insert("vpn.example.org", RoutePath.Vpn).first
                .insert("direct.example.org", RoutePath.Direct).first,
            strict = true,
            secureDns = true,
            tlsRetry = true,
            blockQuic = true,
        )
        val uri = "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443" +
            "?encryption=none&security=reality&sni=example.com&fp=chrome" +
            "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01234567"
        val grpc = ProfileParser.parse("$uri&type=grpc&serviceName=vip")
        val vision = ProfileParser.parse("$uri&type=tcp&flow=xtls-rprx-vision")
        val plans = listOf(
            ConnectionPlan.build(grpc, null, settings),
            ConnectionPlan.build(vision, grpc, settings),
            ConnectionPlan.build(grpc, null, settings, bridge = vision),
        )
        val ports = EnginePorts(20808, 20809, 20810, "secret", "probe", 20811)
        for (plan in plans) {
            val config = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = ports)
            val file = File.createTempFile("vip-android-check-", ".json")
            try {
                file.writeText(config.toString())
                val proc = ProcessBuilder(binary.absolutePath, "check", "-c", file.absolutePath)
                    .redirectErrorStream(true).start()
                val diagnostic = proc.inputStream.bufferedReader().use { it.readText() }
                assertEquals(diagnostic, 0, proc.waitFor())
            } finally {
                file.delete()
            }
        }
    }
}
