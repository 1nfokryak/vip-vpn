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
        assertTrue(wifi.copy(networkHandle = 12L).needsResetAfter(wifi))
        assertTrue(wifi.copy(addresses = setOf(second)).needsResetAfter(wifi))
        val v6 = InetAddress.getByName("2001:db8::1")
        val dual = wifi.copy(addresses = setOf(first, v6))
        assertFalse(dual.needsResetAfter(wifi))
        assertFalse(dual.copy(addresses = dual.addresses + InetAddress.getByName("2001:db8::2")).needsResetAfter(dual))
        assertTrue(dual.copy(addresses = setOf(second, v6)).needsResetAfter(dual))
    }
}
