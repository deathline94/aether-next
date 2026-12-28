package app.aethernext

import android.content.Context
import android.util.Log
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

enum class SupervisorState {
    IDLE,
    CONNECTING,
    CONNECTED,
    STOPPING,
}

interface ProcessLauncher {
    fun launch(command: List<String>, env: Map<String, String>): Process
}

class DefaultProcessLauncher(private val workingDir: File? = null) : ProcessLauncher {
    override fun launch(command: List<String>, env: Map<String, String>): Process {
        val pb = ProcessBuilder(command)
        workingDir?.let { pb.directory(it) }
        pb.redirectErrorStream(true)
        pb.environment().putAll(env)
        return pb.start()
    }
}

open class EngineRunner(
    private val context: Context,
    private val onLine: (String) -> Unit,
    private val onExit: (Int?) -> Unit,
    private val launcher: ProcessLauncher = DefaultProcessLauncher(context.filesDir),
) {
    private val processRef = AtomicReference<Process?>(null)
    private val running = AtomicBoolean(false)
    private val supervisorState = AtomicReference(SupervisorState.IDLE)
    private val generation = java.util.concurrent.atomic.AtomicLong(0)
    private val lifecycleLock = Any()

    fun isRunning(): Boolean = running.get()

    fun getState(): SupervisorState = supervisorState.get()

    fun getGeneration(): Long = generation.get()

    fun setConnected() {
        if (supervisorState.get() == SupervisorState.CONNECTING) {
            supervisorState.set(SupervisorState.CONNECTED)
        }
    }

    fun pid(): Int? {
        val p = processRef.get() ?: return null
        return try {
            val m = p.javaClass.getMethod("pid")
            (m.invoke(p) as? Number)?.toInt()
        } catch (_: Exception) {
            try {
                val f = p.javaClass.getDeclaredField("pid").apply { isAccessible = true }
                (f.get(p) as? Number)?.toInt()
            } catch (_: Exception) {
                null
            }
        }
    }

    open fun buildProcessCommand(binary: File): List<String> = listOf(binary.absolutePath)

    open fun configureProcessEnvironment(settings: Settings, binary: File): Map<String, String> {
        val configDir = File(context.filesDir, "config").apply { mkdirs() }
        val migrated = quarantineLegacyEncryptedConfigs(configDir)
        if (migrated.isNotEmpty()) {
            onLine(
                "Migrated ${migrated.size} legacy encrypted core identity file(s) " +
                    "(${migrated.joinToString(", ")}) to *.legacy-encrypted.bak; " +
                    "official Aether core will register fresh identities automatically.",
            )
        }
        writeAuxFiles(configDir, settings)
        return engineEnv(
            settings = settings,
            configDir = configDir.absolutePath,
            homeDir = context.filesDir.absolutePath,
            tmpDir = context.cacheDir.absolutePath,
            nativeLibDir = context.applicationInfo.nativeLibraryDir,
        )
    }

    internal fun writeAuxFiles(configDir: File, settings: Settings) {
        val block = settings.routeBlock.trim()
        val direct = settings.routeDirect.trim()
        if (settings.bypassLan || block.isNotEmpty() || direct.isNotEmpty()) {
            val sb = StringBuilder()
            if (block.isNotEmpty()) {
                sb.append("[block]\n")
                block.split(',', '\n', '\r').map { it.trim() }.filter { it.isNotEmpty() }.forEach {
                    sb.append(it).append('\n')
                }
            }
            if (settings.bypassLan || direct.isNotEmpty()) {
                if (sb.isNotEmpty()) sb.append('\n')
                sb.append("[direct]\n")
                if (settings.bypassLan) {
                    sb.append("private\n")
                    sb.append("local\n")
                }
                direct.split(',', '\n', '\r').map { it.trim() }.filter { it.isNotEmpty() }.forEach {
                    if (settings.bypassLan && (it.equals("private", ignoreCase = true) || it.equals("local", ignoreCase = true))) {
                        return@forEach
                    }
                    sb.append(it).append('\n')
                }
            }
            File(configDir, "routes.txt").writeText(sb.toString())
        }
        val bridges = settings.torCustomBridges.trim()
        if (bridges.isNotEmpty()) {
            val lines = bridges.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.joinToString("\n") + "\n"
            File(configDir, "tor-bridges.txt").writeText(lines)
        }
    }

    internal fun engineEnv(
        settings: Settings,
        configDir: String,
        homeDir: String,
        tmpDir: String,
        nativeLibDir: String,
    ): Map<String, String> {
        val env = mutableMapOf<String, String>()
        fun putNonEmpty(k: String, v: String) {
            val t = v.trim()
            if (t.isNotEmpty()) env[k] = t
        }

        val bindHost = settings.bindHost.trim().ifEmpty { "127.0.0.1" }
        env["HOME"] = homeDir
        env["TMPDIR"] = tmpDir
        if (nativeLibDir.isNotBlank()) {
            env["AETHER_NATIVE_LIB_DIR"] = nativeLibDir
        }
        env["AETHER_CONFIG"] = File(configDir, "aether.toml").absolutePath
        env["AETHER_SOCKS"] = "$bindHost:${settings.socksPort}"
        if (settings.httpProxyEnabled) {
            env["AETHER_HTTP_PROXY"] = "$bindHost:${settings.httpPort}"
        }
        env["AETHER_STATS"] = "1"
        env["AETHER_STATS_SECS"] = "2"
        env["AETHER_LOG_LEVEL"] = settings.logLevel.lowercase().trim().ifEmpty { "info" }
        if (settings.perfProfile != "auto" && settings.perfProfile.isNotBlank()) {
            env["AETHER_PERF_PROFILE"] = settings.perfProfile.lowercase().trim()
        }

        when (val proto = protocolEnv(settings.protocol)) {
            "tor-only" -> env["AETHER_TOR"] = "only"
            "psiphon-only" -> env["AETHER_PSIPHON"] = "only"
            "gool-classic" -> {
                env["AETHER_PROTOCOL"] = "gool"
                env["AETHER_GOOL_MODE"] = "classic"
            }
            else -> env["AETHER_PROTOCOL"] = proto
        }

        env["AETHER_MASQUE_HTTP2"] = if (settings.transport.equals("h2", ignoreCase = true)) "1" else "0"
        env["AETHER_SCAN"] = settings.scanMode.lowercase().trim()
        env["AETHER_IP"] = settings.ipVersion.lowercase().trim()
        env["AETHER_QUICK_RECONNECT"] = if (settings.quickReconnect) "1" else "0"
        env["AETHER_NOIZE"] = noizeEnv(settings.noize)

        putNonEmpty("AETHER_PEER", settings.peer)
        putNonEmpty("AETHER_MASQUE_H2_PEER", settings.h2Peer)
        putNonEmpty("AETHER_WG_PEER", settings.wgPeer)
        putNonEmpty("AETHER_GOOL_INNER", settings.goolPeer)
        putNonEmpty("AETHER_WIW_OUTER_PEER", settings.wiwOuter)
        putNonEmpty("AETHER_WIW_INNER_PEER", settings.wiwInner)
        putNonEmpty("AETHER_MIM_OUTER_PEER", settings.mimOuter)
        putNonEmpty("AETHER_MIM_INNER_PEER", settings.mimInner)

        putNonEmpty("AETHER_HANDSHAKE_VIA", settings.handshakeVia)
        putNonEmpty("AETHER_NAT64", settings.nat64)
        putNonEmpty("AETHER_EXIT_LOC", settings.exitLoc)
        if (settings.exitLoc.isNotBlank() && settings.exitLocSecs > 0) {
            env["AETHER_EXIT_LOC_SECS"] = settings.exitLocSecs.toString()
        }

        env["AETHER_OPENER"] = settings.opener.lowercase().trim().ifEmpty { "auto" }
        if (settings.noQuicV2) env["AETHER_QUIC_V2"] = "0"
        env["AETHER_MASQUE_H2_FRAGMENT"] = if (settings.fragment) "1" else "0"
        if (settings.fragment) {
            putNonEmpty("AETHER_MASQUE_H2_FRAGMENT_SIZE", settings.fragmentSize)
            putNonEmpty("AETHER_MASQUE_H2_FRAGMENT_DELAY", settings.fragmentDelay)
        }
        putNonEmpty("AETHER_MASQUE_SNI", settings.masqueSni)

        putNonEmpty("AETHER_ECH", settings.ech)
        putNonEmpty("AETHER_ECH_DNS", settings.echDns)
        putNonEmpty("AETHER_ECH_DOMAIN", settings.echDomain)
        if (settings.tlsVerify) env["AETHER_TLS_VERIFY"] = "1"
        if (settings.insecure) env["AETHER_INSECURE"] = "1"
        putNonEmpty("AETHER_TLS_CIPHERS", settings.tlsCiphers)
        putNonEmpty("AETHER_TLS13_CIPHERS", settings.tls13Ciphers)
        putNonEmpty("AETHER_TLS_GROUPS", settings.tlsGroups)
        putNonEmpty("AETHER_TLS_KEY_SHARES", settings.tlsKeyShares)
        putNonEmpty("AETHER_TLS_SIGALGS", settings.tlsSigalgs)
        putNonEmpty("AETHER_TLS_CERT_COMPRESSION", settings.tlsCertCompression)
        putNonEmpty("AETHER_TLS_ALPS", settings.tlsAlps)
        putNonEmpty("AETHER_TLS_TRUST_ANCHORS", settings.tlsTrustAnchors)
        settings.tlsServerPadding?.let { env["AETHER_TLS_SERVER_PADDING"] = it.toString() }
        if (settings.disableGrease) env["AETHER_DISABLE_GREASE"] = "1"
        if (settings.enableGreaseSigalgs) env["AETHER_ENABLE_GREASE_SIGALGS"] = "1"
        if (settings.enableEchGrease) env["AETHER_ENABLE_ECH_GREASE"] = "1"
        if (settings.disableOcspStapling) env["AETHER_DISABLE_OCSP_STAPLING"] = "1"
        if (settings.disableSct) env["AETHER_DISABLE_SCT"] = "1"
        if (settings.disableSessionTicket) env["AETHER_DISABLE_SESSION_TICKET"] = "1"
        if (settings.disableExtensionPermutation) env["AETHER_DISABLE_EXTENSION_PERMUTATION"] = "1"

        val protoLower = settings.protocol.lowercase().trim()
        if (settings.torMode != "off" && protoLower != "tor-only") {
            env["AETHER_TOR"] = settings.torMode.lowercase().trim()
            env["AETHER_TOR_BIND"] = "$bindHost:${settings.torBindPort}"
            settings.torHttpPort?.let { env["AETHER_TOR_HTTP"] = "$bindHost:$it" }
        }
        if (settings.torMode != "off" || protoLower == "tor-only") {
            env["AETHER_TOR_DIR"] = File(configDir, "tor").absolutePath
            if (protoLower == "tor-only" && settings.httpProxyEnabled) {
                env["AETHER_TOR_HTTP"] = "$bindHost:${settings.httpPort}"
            }
            when (settings.torBridges.lowercase().trim()) {
                "force" -> env["AETHER_TOR_BRIDGES"] = "auto"
                "off" -> env["AETHER_TOR_BRIDGES"] = "off"
            }
            if (settings.torCustomBridges.isNotBlank()) {
                env["AETHER_TOR_BRIDGE_FILE"] = File(configDir, "tor-bridges.txt").absolutePath
            }
            putNonEmpty("AETHER_TOR_RELAYS", settings.torRelays)
            env["AETHER_TOR_RELAY_PORTS"] = settings.torRelayPorts.lowercase().trim().ifEmpty { "web" }
        }

        if (settings.psiphonMode != "off" && protoLower != "psiphon-only") {
            env["AETHER_PSIPHON"] = settings.psiphonMode.lowercase().trim()
            env["AETHER_PSIPHON_BIND"] = "$bindHost:${settings.psiphonBindPort}"
            settings.psiphonHttpPort?.let { env["AETHER_PSIPHON_HTTP"] = "$bindHost:$it" }
        }
        if (settings.psiphonMode != "off" || protoLower == "psiphon-only") {
            env["AETHER_PSIPHON_DIR"] = File(configDir, "psiphon").absolutePath
            if (protoLower == "psiphon-only" && settings.httpProxyEnabled) {
                env["AETHER_PSIPHON_HTTP"] = "$bindHost:${settings.httpPort}"
            }
            putNonEmpty("AETHER_PSIPHON_REGION", settings.psiphonRegion)
            env["AETHER_PSIPHON_MODE"] = settings.psiphonTransport.lowercase().trim().ifEmpty { "auto" }
            putNonEmpty("AETHER_PSIPHON_CDN_IPS", settings.psiphonCdnIps)
            putNonEmpty("AETHER_PSIPHON_CDN_SNI", settings.psiphonCdnSni)
            putNonEmpty("AETHER_PSIPHON_CDN_SETS", settings.psiphonCdnSets)
            putNonEmpty("AETHER_PSIPHON_CONFIG", settings.psiphonConfigPath)
            putNonEmpty("AETHER_PSIPHON_SERVER_ENTRIES", settings.psiphonServerEntriesPath)
        }

        if (settings.bypassLan || settings.routeBlock.isNotBlank() || settings.routeDirect.isNotBlank()) {
            env["AETHER_ROUTES_FILE"] = File(configDir, "routes.txt").absolutePath
        }
        if (!settings.routeSniff) env["AETHER_ROUTE_SNIFF"] = "0"
        putNonEmpty("AETHER_UPSTREAM", settings.upstream)

        putNonEmpty("AETHER_TEAM", settings.team)
        putNonEmpty("AETHER_ACCESS_EMAIL", settings.accessEmail)
        putNonEmpty("AETHER_ACCESS_TOKEN", settings.accessToken)
        putNonEmpty("AETHER_ACCESS_CLIENT_ID", settings.accessClientId)
        putNonEmpty("AETHER_ACCESS_CLIENT_SECRET", settings.accessClientSecret)
        if (settings.gateway) env["AETHER_GATEWAY"] = "1"
        putNonEmpty("AETHER_API_ADDRESS", settings.apiAddress)
        putNonEmpty("AETHER_API_HOST", settings.apiHost)
        putNonEmpty("AETHER_API_SNI", settings.apiSni)

        putNonEmpty("AETHER_DNS", settings.dns)
        if (settings.keepaliveSecs > 0) env["AETHER_WG_KEEPALIVE"] = settings.keepaliveSecs.toString()
        if (settings.noProfileRetry) env["AETHER_WG_NO_PROFILE_RETRY"] = "1"
        if (settings.noDataCheck) {
            env["AETHER_MASQUE_NO_DATA_CHECK"] = "1"
            env["AETHER_WG_NO_DATA_CHECK"] = "1"
        }
        if (settings.validateSecs > 0) {
            env["AETHER_MASQUE_VALIDATE_SECS"] = settings.validateSecs.toString()
            env["AETHER_WG_VALIDATE_SECS"] = settings.validateSecs.toString()
        }
        if (settings.startupSecs > 0) env["AETHER_MASQUE_STARTUP_SECS"] = settings.startupSecs.toString()
        if (settings.reconnectSecs > 0) {
            env["AETHER_MASQUE_RECONNECT_SECS"] = settings.reconnectSecs.toString()
            env["AETHER_WG_RECONNECT_SECS"] = settings.reconnectSecs.toString()
        }

        return env
    }

    private fun readBoundedLine(reader: BufferedReader): String? {
        val line = reader.readLine() ?: return null
        return if (line.length > MAX_LINE_CHARS) line.substring(0, MAX_LINE_CHARS) else line
    }

    private fun startIoThread(name: String, body: () -> Unit) {
        Thread(body, name).apply { isDaemon = true }.start()
    }

    internal fun closeChildStreams(proc: Process?) {
        proc ?: return
        listOf(proc.outputStream, proc.errorStream, proc.inputStream).forEach { stream ->
            try {
                stream.close()
            } catch (_: Exception) {
            }
        }
    }

    fun start(settings: Settings): String? = synchronized(lifecycleLock) {
        if (running.get() || supervisorState.get() != SupervisorState.IDLE) {
            return "Aether is already running"
        }
        val binary = resolveEngine()
            ?: return "Official core binary not found in the APK (libaether.so)."
        running.set(true)
        supervisorState.set(SupervisorState.CONNECTING)
        val currentGeneration = generation.incrementAndGet()
        return try {
            val command = buildProcessCommand(binary)
            val env = configureProcessEnvironment(settings, binary)
            val proc = launcher.launch(command, env)
            processRef.set(proc)
            try { proc.outputStream.close() } catch (_: Exception) {}

            startIoThread("aether-engine-io") {
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                        var line: String?
                        while (readBoundedLine(reader).also { line = it } != null) {
                            onLine(line!!)
                        }
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "reader ended: ${e.message}")
                } finally {
                    val code = try {
                        proc.waitFor()
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        null
                    } catch (_: Exception) {
                        null
                    }
                    if (!proc.isAlive) {
                        closeChildStreams(proc)
                        val won = generation.compareAndSet(currentGeneration, currentGeneration + 1)
                        if (processRef.compareAndSet(proc, null)) {
                            running.set(false)
                            supervisorState.set(SupervisorState.IDLE)
                        }
                        if (won) {
                            onExit(code)
                        }
                    }
                }
            }
            null
        } catch (e: Exception) {
            running.set(false)
            supervisorState.set(SupervisorState.IDLE)
            processRef.set(null)
            Log.e(TAG, "start failed", e)
            "Could not start engine: ${e.message}"
        }
    }

    fun readCoreVersion(): String? {
        val binary = resolveEngine()
        if (binary != null) {
            try {
                val proc = launcher.launch(listOf(binary.absolutePath, "--version"), emptyMap())
                val out = BufferedReader(InputStreamReader(proc.inputStream)).readText()
                proc.waitFor(5, TimeUnit.SECONDS)
                proc.destroyForcibly()
                parseVersionOutput(out)?.let { return it }
            } catch (e: Exception) {
                Log.w(TAG, "readCoreVersion via binary failed: ${e.message}")
            }
        }
        return try {
            context.assets.open("core-version.txt").bufferedReader().use {
                parseVersionOutput(it.readText())
            }
        } catch (_: Exception) {
            null
        }
    }

    fun runRegister(which: String, settings: Settings): String {
        val target = which.trim().lowercase()
        require(target in setOf("masque", "wg", "gool", "gool-classic", "mim", "all")) {
            "Unsupported registration target '$target'"
        }
        val binary = resolveEngine()
            ?: throw IllegalStateException("Official core binary not found in the APK (libaether.so).")
        val env = configureProcessEnvironment(settings, binary)
        val proc = launcher.launch(listOf(binary.absolutePath, "--register", target), env)
        val outLines = mutableListOf<String>()
        BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
            var line: String?
            while (readBoundedLine(reader).also { line = it } != null) {
                val l = line!!
                outLines += l
                onLine(l)
            }
        }
        val ok = proc.waitFor(120, TimeUnit.SECONDS) && proc.exitValue() == 0
        if (!ok) {
            proc.destroyForcibly()
            val reason = outLines.lastOrNull { it.isNotBlank() } ?: "Registration failed"
            throw IllegalStateException(reason)
        }
        return "Registered $target identity configuration"
    }

    fun stopAndWait(timeoutMs: Long = 5000): Boolean = synchronized(lifecycleLock) {
        generation.incrementAndGet()
        val p = processRef.get() ?: run {
            running.set(false)
            supervisorState.set(SupervisorState.IDLE)
            return true
        }
        supervisorState.set(SupervisorState.STOPPING)
        val graceful = System.currentTimeMillis() + (timeoutMs * 3 / 5).coerceAtLeast(1000)
        p.destroy()
        while (p.isAlive && System.currentTimeMillis() < graceful) {
            Thread.sleep(50)
        }
        if (p.isAlive) {
            p.destroyForcibly()
            val hard = System.currentTimeMillis() + 1000
            while (p.isAlive && System.currentTimeMillis() < hard) {
                Thread.sleep(20)
            }
        }
        if (p.isAlive) {
            running.set(true)
            supervisorState.set(SupervisorState.STOPPING)
            false
        } else {
            running.set(false)
            supervisorState.set(SupervisorState.IDLE)
            processRef.compareAndSet(p, null)
            closeChildStreams(p)
            true
        }
    }

    fun stop() {
        stopAndWait(5000)
    }

    protected open fun resolveEngine(): File? {
        val libDir = File(context.applicationInfo.nativeLibraryDir)
        listOf("libaether.so", "aether").forEach { name ->
            val f = File(libDir, name)
            if (f.exists()) return f
        }
        return null
    }

    companion object {
        private const val TAG = "EngineRunner"
        private const val MAX_LINE_CHARS = 65_536
        private val LEGACY_CONFIG_MAGIC = "AETHERCFG".toByteArray(Charsets.US_ASCII)

        internal fun isLegacyEncryptedConfig(bytes: ByteArray): Boolean {
            if (bytes.size >= LEGACY_CONFIG_MAGIC.size &&
                bytes.sliceArray(0 until LEGACY_CONFIG_MAGIC.size).contentEquals(LEGACY_CONFIG_MAGIC)
            ) {
                return true
            }
            return try {
                Charsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                false
            } catch (_: CharacterCodingException) {
                true
            }
        }

        internal fun quarantineLegacyEncryptedConfigs(configDir: File): List<String> {
            val files = configDir.listFiles() ?: return emptyList()
            val migrated = mutableListOf<String>()
            for (file in files) {
                if (!file.isFile) continue
                val lower = file.name.lowercase()
                if (!lower.startsWith("aether") || !lower.endsWith(".toml")) continue
                val bytes = file.readBytes()
                if (!isLegacyEncryptedConfig(bytes)) continue
                val backup = File(configDir, "${file.name}.legacy-encrypted.bak")
                if (backup.exists()) {
                    backup.delete()
                }
                if (!file.renameTo(backup)) {
                    backup.writeBytes(bytes)
                    if (!file.delete() && file.exists()) {
                        throw IllegalStateException(
                            "Could not migrate legacy encrypted config ${file.name}",
                        )
                    }
                }
                migrated += file.name
            }
            return migrated.sorted()
        }

        internal fun parseVersionOutput(raw: String): String? {
            val token = raw.trim().split(Regex("\\s+")).firstOrNull { part ->
                part.removePrefix("v").firstOrNull()?.isDigit() == true
            } ?: return null
            val clean = token.removePrefix("v")
            return if (clean.split('.').size >= 2) clean else null
        }

        internal fun protocolEnv(protocol: String): String =
            when (protocol.lowercase().trim()) {
                "wg", "wireguard", "warp" -> "wg"
                "masque", "masque-h2", "masque-h3", "h2", "h3" -> "masque"
                "gool", "wiw", "warp-in-warp", "warpinwarp" -> "gool"
                "gool-classic" -> "gool-classic"
                "mim", "m2", "masque-in-masque", "masqueinmasque" -> "mim"
                "tor-only" -> "tor-only"
                "psiphon-only" -> "psiphon-only"
                else -> throw IllegalArgumentException(
                    "protocol '$protocol' has no engine equivalent; expected masque|wg|gool|gool-classic|mim|tor-only|psiphon-only.",
                )
            }

        internal fun noizeEnv(noize: String): String =
            NoizeProfiles.forEngine(noize) ?: throw IllegalArgumentException(
                "noise profile '$noize' has no engine equivalent; expected ${NoizeProfiles.engineValues.joinToString("|")}.",
            )
    }
}
