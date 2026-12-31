package com.mistmanager.vipvpn.engine

import java.net.InetAddress
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PhysicalPathTest {
    private val first = InetAddress.getByName("192.0.2.1")
    private val second = InetAddress.getByName("192.0.2.2")
    private val wifi = PhysicalPath(10L, "wlan0", 3, setOf(first))

    @Test
    fun neverResetsOnStartupOrDuplicatesAnInterfaceSwitch() {
        assertFalse(wifi.needsResetAfter(null))
        assertFalse(wifi.needsResetAfter(wifi))
        val cellular = PhysicalPath(11L, "rmnet0", 4, setOf(second))
        assertFalse(cellular.needsResetAfter(wifi))
        assertFalse(wifi.needsResetAfter(cellular))
        assertFalse(wifi.copy(index = 4).needsResetAfter(wifi))
    }

    @Test
    fun resetsWhenDefaultInterfaceRemainsButPathOrIpIsReplaced() {
        val v6First = InetAddress.getByName("2001:db8::1")
        val v6Second = InetAddress.getByName("2001:db8::2")
        val dual = wifi.copy(addresses = setOf(first, v6First))
        val v6Only = wifi.copy(addresses = setOf(v6First))

        // 7. networkHandle changed on same interface -> true
        assertTrue(wifi.copy(networkHandle = 12L).needsResetAfter(wifi))
        assertTrue(wifi.copy(addresses = setOf(second)).needsResetAfter(wifi))
        assertFalse(dual.needsResetAfter(wifi))
        assertFalse(dual.copy(addresses = dual.addresses + v6Second).needsResetAfter(dual))
        // 1. Dual-stack IPv6 privacy rotation (IPv4 unchanged) -> false
        assertFalse(dual.copy(addresses = setOf(first, v6Second)).needsResetAfter(dual))
        // 2. Dual-stack IPv6 dropped completely (IPv4 unchanged) -> false
        assertFalse(dual.copy(addresses = setOf(first)).needsResetAfter(dual))
        // 3. Dual-stack IPv4 replaced (even if IPv6 unchanged) -> true
        assertTrue(dual.copy(addresses = setOf(second, v6First)).needsResetAfter(dual))
        // 4. Dual-stack IPv4 lost completely leaving only IPv6 -> true
        assertTrue(dual.copy(addresses = setOf(v6First)).needsResetAfter(dual))
        // 5. IPv6-only network address replaced -> true
        assertTrue(v6Only.copy(addresses = setOf(v6Second)).needsResetAfter(v6Only))
        // 6. IPv6-only temporary address added while old IPv6 kept -> false
        assertFalse(v6Only.copy(addresses = setOf(v6First, v6Second)).needsResetAfter(v6Only))
    }
}
