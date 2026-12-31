package com.mistmanager.vipvpn.engine

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.system.OsConstants
import io.nekohasekai.libbox.BridgeOptions
import io.nekohasekai.libbox.BridgeSession
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.NetworkInterface as LibboxNetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.RoutePrefix
import io.nekohasekai.libbox.RoutePrefixIterator
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.util.Collections
import java.util.HashMap
import java.util.LinkedHashMap
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

// Смена интерфейса уже вызывает ResetNetwork в ядре. Отдельно нужен случай,
// когда Android оставил имя/индекс, но выдал новую сеть или заменил адрес.
internal data class PhysicalPath(
    val networkHandle: Long,
    val name: String,
    val index: Int,
    val addresses: Set<InetAddress>,
) {
    fun needsResetAfter(previous: PhysicalPath?): Boolean {
        if (previous == null || name != previous.name || index != previous.index) return false
        if (networkHandle != previous.networkHandle) return true
        if (addresses.isEmpty()) return false
        // В dual-stack сети ротация или потеря IPv6 не должна сбрасывать активные
        // соединения, пока прежний IPv4-адрес остаётся на месте.
        val prevV4 = previous.addresses.filterIsInstance<Inet4Address>()
        val currV4 = addresses.filterIsInstance<Inet4Address>()
        return if (prevV4.isNotEmpty()) {
            currV4.isEmpty() || currV4.none { it in prevV4 }
        } else {
            previous.addresses.isNotEmpty() && addresses.none { it in previous.addresses }
        }
    }
}

class AndroidPlatformInterface(
    private val context: Context,
    private val vpnService: VpnService?,
    private val onPhysicalNetworkChanged: ((reset: Boolean) -> Unit)? = null,
) : PlatformInterface {
    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val packageManager: PackageManager = context.packageManager
    private val myTunName = AtomicReference<String?>(null)
    private val dnsExecutor = ThreadPoolExecutor(
        2,
        MAX_DNS_THREADS,
        30L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue(DNS_QUEUE_CAPACITY),
        { r -> Thread(r, "vip-local-dns").apply { isDaemon = true } },
    )
    private val uidPackagesCache = Collections.synchronizedMap(
        object : LinkedHashMap<Int, CachedUidPackages>(64, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, CachedUidPackages>?): Boolean =
                size > UID_CACHE_MAX_SIZE
        },
    )

    @Volatile
    private var defaultNetworkCallback: PhysicalMonitor? = null

    @Volatile
    private var defaultNetwork: Network? = null

    private val tunPfd = AtomicReference<ParcelFileDescriptor?>(null)

    private val localDns = object : LocalDNSTransport {
        override fun raw(): Boolean = false

        override fun lookup(ctx: ExchangeContext, network: String, domain: String) {
            try {
                dnsExecutor.execute {
                    try {
                        val activeNet = currentPhysicalNetwork()
                        if (activeNet == null) {
                            ctx.errorCode(2) // SERVFAIL
                            return@execute
                        }
                        val addresses = activeNet.getAllByName(domain)
                        val filtered = addresses.filter { addr ->
                            when (network) {
                                "ip4" -> addr is Inet4Address
                                "ip6" -> addr is Inet6Address
                                else -> true
                            }
                        }
                        if (filtered.isEmpty()) {
                            ctx.errorCode(3) // NXDOMAIN
                        } else {
                            ctx.success(filtered.joinToString("\n") { it.hostAddress ?: "" })
                        }
                    } catch (_: Exception) {
                        ctx.errorCode(2) // SERVFAIL
                    }
                }
            } catch (_: RejectedExecutionException) {
                ctx.errorCode(2) // SERVFAIL
            }
        }

        override fun exchange(ctx: ExchangeContext, message: ByteArray) {
            ctx.errorCode(4) // NOTIMP
        }
    }

    override fun localDNSTransport(): LocalDNSTransport = localDns

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = vpnService != null

    override fun autoDetectInterfaceControl(fd: Int) {
        val service = vpnService ?: return
        if (!service.protect(fd)) {
            throw IllegalStateException("Android не разрешил защитить сокет VPN.")
        }
    }

    override fun openTun(options: TunOptions): Int {
        val service = vpnService
            ?: throw IllegalStateException("TUN недоступен в режиме локальной проверки.")

        val builder = service.Builder()
            .setSession("VIP VPN")
            .setMtu(options.mtu)

        var hasV4Address = false
        options.inet4Address?.forEachPrefix { prefix ->
            builder.addAddress(prefix.address(), prefix.prefix())
            hasV4Address = true
        }
        var hasV6Address = false
        options.inet6Address?.forEachPrefix { prefix ->
            builder.addAddress(prefix.address(), prefix.prefix())
            hasV6Address = true
        }

        val dnsMode = options.dnsMode?.value
        if (dnsMode != Libbox.DNSModeDisabled) {
            val servers = try {
                options.dnsServerAddress.toStringList().filter(String::isNotBlank)
            } catch (_: Exception) {
                throw IllegalStateException("Ядро не передало DNS для VPN.")
            }
            check(servers.isNotEmpty()) { "Отсутствует DNS для VPN." }
            servers.forEach { builder.addDnsServer(it) }
        }

        if (options.autoRoute) {
            val v4Ranges = options.inet4RouteRange.toPrefixList()
            val v4Routes = options.inet4RouteAddress.toPrefixList()
            val v4Excludes = options.inet4RouteExcludeAddress.toPrefixList()
            if (v4Ranges.isNotEmpty()) {
                v4Ranges.forEach { builder.addRoute(it.address(), it.prefix()) }
            } else if (v4Routes.isNotEmpty()) {
                v4Routes.forEach { builder.addRoute(it.address(), it.prefix()) }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    v4Excludes.forEach { prefix ->
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(prefix.address()), prefix.prefix()))
                    }
                }
            } else if (hasV4Address) {
                builder.addRoute("0.0.0.0", 0)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    v4Excludes.forEach { prefix ->
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(prefix.address()), prefix.prefix()))
                    }
                }
            }

            val v6Ranges = options.inet6RouteRange.toPrefixList()
            val v6Routes = options.inet6RouteAddress.toPrefixList()
            val v6Excludes = options.inet6RouteExcludeAddress.toPrefixList()
            if (v6Ranges.isNotEmpty()) {
                v6Ranges.forEach { builder.addRoute(it.address(), it.prefix()) }
            } else if (v6Routes.isNotEmpty()) {
                v6Routes.forEach { builder.addRoute(it.address(), it.prefix()) }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    v6Excludes.forEach { prefix ->
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(prefix.address()), prefix.prefix()))
                    }
                }
            } else if (hasV6Address) {
                builder.addRoute("::", 0)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    v6Excludes.forEach { prefix ->
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(prefix.address()), prefix.prefix()))
                    }
                }
            }
        }

        val selfPackage = service.packageName
        val includePackages = options.includePackage.toStringList().filter { it != selfPackage }
        val excludePackages = options.excludePackage.toStringList()

        if (includePackages.isNotEmpty()) {
            // Android forbids combining addAllowedApplication and addDisallowedApplication.
            // Self is excluded simply by omitting selfPackage from includePackages.
            for (pkg in includePackages) {
                try {
                    builder.addAllowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                    // Ignore uninstalled apps.
                }
            }
        } else {
            builder.addDisallowedApplication(selfPackage)
            for (pkg in excludePackages) {
                if (pkg == selfPackage) continue
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                    // Ignore uninstalled apps.
                }
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && options.isHTTPProxyEnabled) {
            val host = options.httpProxyServer
            val port = options.httpProxyServerPort
            if (host.isNotBlank() && port in 1..65535) {
                val bypass = options.httpProxyBypassDomain.toStringList()
                builder.setHttpProxy(android.net.ProxyInfo.buildDirectProxy(host, port, bypass))
            }
        }

        val pfd = builder.establish()
            ?: throw IllegalStateException("Android не создал интерфейс VPN (проверьте разрешение VPN).")
        // sing-box v1.14.11 dup()s the fd returned by OpenTun and does not close the original ParcelFileDescriptor.
        // Keep ownership here and close it explicitly on reload/shutdown so tun0 is always torn down cleanly.
        tunPfd.getAndSet(pfd)?.let { prev ->
            runCatching { prev.close() }.onFailure { e ->
                VpnEngineBus.appendLog("Предупреждение: не удалось закрыть прежний TUN: ${e.message}")
            }
        }
        applyUnderlyingNetwork(currentPhysicalNetwork())
        return pfd.fd
    }

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int,
    ): ConnectionOwner {
        val owner = ConnectionOwner()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val uid = try {
                connectivityManager.getConnectionOwnerUid(
                    ipProtocol,
                    InetSocketAddress(sourceAddress, sourcePort),
                    InetSocketAddress(destinationAddress, destinationPort),
                )
            } catch (_: Exception) {
                Process.INVALID_UID
            }
            if (uid != Process.INVALID_UID && uid >= 0) {
                owner.userId = uid
                val now = SystemClock.elapsedRealtime()
                val cached = uidPackagesCache[uid]
                val packages = if (cached != null && now - cached.updatedAtMs < UID_CACHE_TTL_MS) {
                    cached.packages
                } else {
                    val resolved = packageManager.getPackagesForUid(uid)?.toList().orEmpty()
                    uidPackagesCache[uid] = CachedUidPackages(resolved, now)
                    resolved
                }
                if (packages.isNotEmpty()) {
                    owner.setAndroidPackageNames(ListStringIterator(packages))
                    owner.processPath = packages.first()
                }
                return owner
            }
        }
        owner.userId = -1
        return owner
    }

    private fun isPhysicalCaps(caps: NetworkCapabilities?): Boolean =
        caps != null &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)

    private fun networkScore(
        network: Network,
        caps: NetworkCapabilities,
        active: Network?,
        activeCaps: NetworkCapabilities?,
    ): Int {
        var score = 0
        if (network == active && isPhysicalCaps(activeCaps)) score += 100
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 40
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)) score -= 50
        score += when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 30
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 20
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 10
            else -> 5
        }
        return score
    }

    private fun pickBestPhysicalNetwork(
        active: Network? = connectivityManager.activeNetwork,
        activeCaps: NetworkCapabilities? = active?.let { connectivityManager.getNetworkCapabilities(it) },
    ): Pair<Network, NetworkCapabilities>? {
        var best: Pair<Network, NetworkCapabilities>? = null
        var bestScore = Int.MIN_VALUE
        if (active != null && isPhysicalCaps(activeCaps)) {
            return active to activeCaps!!
        }
        @Suppress("DEPRECATION")
        val all = runCatching { connectivityManager.allNetworks }.getOrNull() ?: return null
        for (net in all) {
            val caps = connectivityManager.getNetworkCapabilities(net)
            if (!isPhysicalCaps(caps)) continue
            val s = networkScore(net, caps!!, active, activeCaps)
            if (s > bestScore) {
                bestScore = s
                best = net to caps
            }
        }
        return best
    }

    private fun currentPhysicalNetwork(): Network? {
        val current = defaultNetwork
        if (current != null && isPhysicalCaps(connectivityManager.getNetworkCapabilities(current))) {
            return current
        }
        return pickBestPhysicalNetwork()?.first
    }

    private fun applyUnderlyingNetwork(network: Network?) {
        val service = vpnService ?: return
        runCatching {
            service.setUnderlyingNetworks(if (network != null) arrayOf(network) else emptyArray())
        }
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        stopMonitorLocked()
        val monitor = PhysicalMonitor(listener)
        defaultNetworkCallback = monitor
        try {
            monitor.start()
        } catch (e: Exception) {
            stopMonitorLocked()
            throw e
        }
    }

    private inner class PhysicalMonitor(
        private val listener: InterfaceUpdateListener,
    ) : ConnectivityManager.NetworkCallback() {
        private val thread = HandlerThread("vip-physical-network").apply { start() }
        private val handler = Handler(thread.looper)
        private var nativeSelection = false
        private var receivedSelection = false
        private var selected: Network? = null
        private var initialized = false
        private var lastPath: PhysicalPath? = null
        private var lastReported: Triple<String, Int, Boolean>? = null
        private val refresh = Runnable {
            if (defaultNetworkCallback === this) publish()
        }

        fun start() {
            // До первого ответа Android ядру уже нужен исходящий интерфейс.
            publish()
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                nativeSelection = true
                try {
                    connectivityManager.registerBestMatchingNetworkCallback(request, this, handler)
                    return
                } catch (_: RuntimeException) {
                    // Некоторые прошивки не реализуют выбор лучшей сети.
                    nativeSelection = false
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                connectivityManager.registerNetworkCallback(request, this, handler)
            } else {
                connectivityManager.registerNetworkCallback(request, this)
            }
        }

        override fun onAvailable(network: Network) = schedule(network, available = true)

        override fun onLost(network: Network) = schedule(network, lost = true)

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = schedule(network)

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) = schedule(network)

        private fun schedule(network: Network, available: Boolean = false, lost: Boolean = false) {
            handler.post {
                if (defaultNetworkCallback !== this) return@post
                if (nativeSelection) {
                    if (available) {
                        selected = network
                        receivedSelection = true
                    } else if (network != selected) {
                        return@post
                    } else if (lost) {
                        selected = null
                    }
                }
                // Дожидаемся LinkProperties и не сбрасываем ядро на каждом
                // промежуточном событии перехода Wi-Fi ↔ мобильная сеть.
                handler.removeCallbacks(refresh)
                handler.postDelayed(refresh, NETWORK_SETTLE_MS)
            }
        }

        private fun publish() {
            val cm = connectivityManager
            val best = if (nativeSelection && receivedSelection) {
                selected?.let { network ->
                    cm.getNetworkCapabilities(network)?.takeIf(::isPhysicalCaps)?.let { network to it }
                }
            } else {
                pickBestPhysicalNetwork()
            }
            if (defaultNetworkCallback !== this) return
            if (best == null) {
                if (initialized && lastPath == null) return
                defaultNetwork = null
                lastPath = null
                lastReported = null
                initialized = true
                applyUnderlyingNetwork(null)
                listener.updateDefaultInterface("", -1, false, false)
                return
            }
            val (network, caps) = best
            val properties = cm.getLinkProperties(network) ?: return
            val name = properties.interfaceName ?: return
            if (name.isEmpty() || name == myTunName.get()) return
            val index = runCatching { NetworkInterface.getByName(name)?.index }.getOrNull() ?: return
            if (index <= 0 || defaultNetworkCallback !== this) return
            val path = PhysicalPath(
                network.networkHandle, name, index,
                properties.linkAddresses.map { it.address }
                    .filterNot { it.isLinkLocalAddress || it.isLoopbackAddress || it.isAnyLocalAddress }.toSet(),
            )
            val previous = lastPath
            val changed = initialized && (
                previous == null || previous.index != index || previous.name != name || path.needsResetAfter(previous)
                )
            if (defaultNetwork != network) {
                defaultNetwork = network
                applyUnderlyingNetwork(network)
            }
            initialized = true
            lastPath = path
            val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            val current = Triple(name, index, metered)
            if (current != lastReported) {
                lastReported = current
                listener.updateDefaultInterface(name, index, metered, false)
            }
            if (changed && defaultNetworkCallback === this) {
                onPhysicalNetworkChanged?.invoke(path.needsResetAfter(previous))
            }
        }

        fun close() {
            lastReported = null
            runCatching { connectivityManager.unregisterNetworkCallback(this) }
            handler.removeCallbacksAndMessages(null)
            thread.quitSafely()
        }
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        stopMonitorLocked()
    }

    private fun stopMonitorLocked() {
        val cb = defaultNetworkCallback
        defaultNetworkCallback = null
        defaultNetwork = null
        cb?.close()
    }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val result = ArrayList<LibboxNetworkInterface>()
        val ownTun = myTunName.get()
        val vpnIfNames = HashSet<String>()
        val networksByName = HashMap<String, Pair<LinkProperties, NetworkCapabilities?>>()
        try {
            @Suppress("DEPRECATION")
            for (net in connectivityManager.allNetworks) {
                val lp = connectivityManager.getLinkProperties(net) ?: continue
                val name = lp.interfaceName ?: continue
                val caps = connectivityManager.getNetworkCapabilities(net)
                val isVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true ||
                    caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == false
                if (isVpn) {
                    vpnIfNames.add(name)
                    continue
                }
                if (name == ownTun) continue
                networksByName[name] = lp to caps
            }
        } catch (_: Exception) {
            // Fallback to java.net enumeration below.
        }

        val sysInterfaces = try {
            Collections.list(NetworkInterface.getNetworkInterfaces())
        } catch (_: Exception) {
            emptyList()
        }

        for (sysIf in sysInterfaces) {
            val name = sysIf.name ?: continue
            if (name == ownTun || name in vpnIfNames) continue
            val (lp, caps) = networksByName[name] ?: (null to null)

            val addresses = ArrayList<String>()
            for (ia in sysIf.interfaceAddresses) {
                val addr = ia.address ?: continue
                val host = addr.hostAddress?.substringBefore('%') ?: continue
                addresses.add("$host/${ia.networkPrefixLength}")
            }

            var flags = 0
            if (runCatching { sysIf.isUp }.getOrDefault(false)) flags = flags or OsConstants.IFF_UP
            if (runCatching { sysIf.isLoopback }.getOrDefault(false)) flags = flags or OsConstants.IFF_LOOPBACK
            if (runCatching { sysIf.isPointToPoint }.getOrDefault(false)) flags = flags or OsConstants.IFF_POINTOPOINT
            if (runCatching { sysIf.supportsMulticast() }.getOrDefault(false)) flags = flags or OsConstants.IFF_MULTICAST

            val ifType = when {
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> Libbox.InterfaceTypeWIFI
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> Libbox.InterfaceTypeCellular
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> Libbox.InterfaceTypeEthernet
                else -> Libbox.InterfaceTypeOther
            }

            val dnsServers = lp?.dnsServers?.mapNotNull { it.hostAddress }.orEmpty()
            val gateways = lp?.routes
                ?.filter { it.isDefaultRoute && it.gateway != null }
                ?.mapNotNull { it.gateway?.hostAddress }
                .orEmpty()

            val entry = LibboxNetworkInterface().apply {
                index = sysIf.index
                mtu = runCatching { sysIf.mtu }.getOrDefault(1500).coerceAtLeast(1280)
                this.name = name
                this.addresses = ListStringIterator(addresses)
                this.flags = flags
                type = ifType
                this.dnsServer = ListStringIterator(dnsServers)
                this.gateway = ListStringIterator(gateways)
                metered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
            }
            result.add(entry)
        }
        return ListNetworkInterfaceIterator(result)
    }

    override fun underNetworkExtension(): Boolean = false

    override fun underAppStore(): Boolean = false

    override fun includeAllNetworks(): Boolean = false

    override fun readWIFIState(): WIFIState? = null

    override fun clearDNSCache() {
        // No-op on Android.
    }

    override fun sendNotification(notification: Notification) {
        val title = notification.title.orEmpty()
        val body = notification.body.orEmpty()
        val text = listOf(title, body).filter { it.isNotBlank() }.joinToString(": ")
        if (text.isNotEmpty()) {
            VpnEngineBus.appendLog("[sing-box] $text")
        }
    }

    override fun cancelNotification(identifier: String, typeID: Int) {
        // No-op.
    }

    override fun startNeighborMonitor(listener: NeighborUpdateListener) {
        // Not needed on Android VPN client.
    }

    override fun closeNeighborMonitor(listener: NeighborUpdateListener) {
        // Not needed on Android VPN client.
    }

    override fun registerMyInterface(name: String) {
        if (name.isNotBlank()) {
            myTunName.set(name)
        }
    }

    override fun usePlatformShell(): Boolean = false

    override fun checkPlatformShell() {
        throw UnsupportedOperationException("Platform shell is not supported")
    }

    override fun openShellSession(
        user: PlatformUser,
        command: String,
        environ: StringIterator,
        term: String,
        rows: Int,
        cols: Int,
    ): ShellSession {
        throw UnsupportedOperationException("Platform shell is not supported")
    }

    override fun lookupUser(username: String): PlatformUser {
        throw UnsupportedOperationException("lookupUser is not supported")
    }

    override fun lookupSFTPServer(): String {
        throw UnsupportedOperationException("SFTP server is not supported")
    }

    override fun readSystemSSHHostKey(): String {
        throw UnsupportedOperationException("SSH host key is not supported")
    }

    override fun tailscaleHostname(): String = ""

    override fun usePlatformBridge(): Boolean = false

    override fun createBridge(options: BridgeOptions): BridgeSession {
        throw UnsupportedOperationException("Platform bridge is not supported")
    }

    fun closeTun() {
        val prev = tunPfd.getAndSet(null) ?: return
        try {
            prev.close()
        } catch (e: Exception) {
            VpnEngineBus.appendLog("Предупреждение: не удалось закрыть TUN: ${e.message}")
        }
    }

    fun shutdown() {
        stopMonitorLocked()
        closeTun()
        uidPackagesCache.clear()
        dnsExecutor.shutdownNow()
    }

    private data class CachedUidPackages(
        val packages: List<String>,
        val updatedAtMs: Long,
    )

    companion object {
        private const val NETWORK_SETTLE_MS = 650L
        private const val MAX_DNS_THREADS = 8
        private const val DNS_QUEUE_CAPACITY = 64
        private const val UID_CACHE_MAX_SIZE = 256
        private const val UID_CACHE_TTL_MS = 30_000L
    }
}

class VipCommandServerHandler(
    private val onStopRequested: () -> Unit,
    private val onReloadRequested: () -> Unit = {},
) : CommandServerHandler {
    override fun serviceStop() {
        onStopRequested()
    }

    override fun serviceReload() {
        onReloadRequested()
    }

    override fun getSystemProxyStatus(): SystemProxyStatus =
        SystemProxyStatus().apply {
            available = false
            enabled = false
        }

    override fun setSystemProxyEnabled(enabled: Boolean) {
        // No system proxy toggle on Android.
    }

    override fun triggerNativeCrash() {
        // Disabled.
    }

    override fun writeDebugMessage(message: String) {
        VpnEngineBus.appendLog(message)
    }

    override fun connectSSHAgent(): Int {
        throw UnsupportedOperationException("SSH agent is not supported")
    }
}

class ListStringIterator(private val items: List<String>) : StringIterator {
    private var cursor = 0
    override fun hasNext(): Boolean = cursor < items.size
    override fun len(): Int = items.size
    override fun next(): String = items[cursor++]
}

private class ListNetworkInterfaceIterator(
    private val items: List<LibboxNetworkInterface>,
) : NetworkInterfaceIterator {
    private var cursor = 0
    override fun hasNext(): Boolean = cursor < items.size
    override fun next(): LibboxNetworkInterface = items[cursor++]
}

private inline fun RoutePrefixIterator?.forEachPrefix(block: (RoutePrefix) -> Unit) {
    if (this == null) return
    while (hasNext()) {
        val item = next() ?: break
        block(item)
    }
}

private fun RoutePrefixIterator?.toPrefixList(): List<RoutePrefix> {
    if (this == null) return emptyList()
    val out = ArrayList<RoutePrefix>()
    while (hasNext()) {
        val item = next() ?: break
        out.add(item)
    }
    return out
}

private inline fun StringIterator?.forEachString(block: (String) -> Unit) {
    if (this == null) return
    while (hasNext()) {
        block(next())
    }
}

private fun StringIterator?.toStringList(): List<String> {
    if (this == null) return emptyList()
    val out = ArrayList<String>()
    while (hasNext()) {
        out.add(next())
    }
    return out
}
