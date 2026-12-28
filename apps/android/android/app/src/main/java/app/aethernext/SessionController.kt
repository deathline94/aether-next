package app.aethernext

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Mirrors desktop session orchestration: start official `CluvexStudio/Aether` engine,
 * parse upstream log/stats lines, and optionally manage Android [AetherVpnService].
 *
 * Full VPN mode: after local SOCKS is up, start [AetherVpnService] which runs
 * hev-socks5-tunnel (tun2socks) against 127.0.0.1:socksPort.
 */
class SessionController(
    private val context: Context,
    emitter: (event: String, payload: JSONObject) -> Unit,
    runnerFactory: ((onLine: (String) -> Unit, onExit: (Int?) -> Unit) -> EngineRunner)? = null,
) {
    /**
     * Last published state. Writes build a fresh immutable [RuntimeState] under
     * [stateLock] and publish it in one @Volatile store (T215).
     */
    @Volatile
    private var runtime = RuntimeState()

    private val stateLock = Any()

    fun setEmitter(fn: (event: String, payload: JSONObject) -> Unit) {
        defaultEmitter = fn
    }

    /** The process-wide sink, set by [get]; per-activity sinks go through [attachUi]. */
    @Volatile
    private var defaultEmitter: (event: String, payload: JSONObject) -> Unit = emitter

    /** The one path every event takes: [fanOut]. */
    private val emit: (event: String, payload: JSONObject) -> Unit = { event, payload ->
        fanOut(event, payload)
    }

    private val emitterLock = Any()
    private val uiEmitters = LinkedHashMap<Any, (event: String, payload: JSONObject) -> Unit>()

    /** Attach [owner]'s sink. Idempotent per owner, so `onResume` may re-attach. */
    fun attachUi(owner: Any, fn: (event: String, payload: JSONObject) -> Unit) {
        synchronized(emitterLock) { uiEmitters[owner] = fn }
        reportUnfinishedSession()
    }

    private fun reportUnfinishedSession() {
        if (!ledgerReported.compareAndSet(false, true)) return
        val since = ledger.takeUnfinished() ?: return
        val message = SessionLedger.messageFor(since, System.currentTimeMillis())
        Log.w(TAG, message)
        emit("session://log", JSONObject().put("level", "error").put("message", message))
        setRuntime("error", message, null, null)
    }

    /** Remove [owner]'s sink; returns true when no UI sinks remain. */
    fun detachUi(owner: Any): Boolean = synchronized(emitterLock) {
        uiEmitters.remove(owner)
        uiEmitters.isEmpty()
    }

    /** Whether at least one UI sink is registered. */
    fun hasUi(): Boolean = synchronized(emitterLock) { uiEmitters.isNotEmpty() }

    private fun fanOut(event: String, payload: JSONObject) {
        try {
            defaultEmitter(event, payload)
        } catch (e: Exception) {
            Log.w(TAG, "the process sink threw for $event: ${e.message}")
        }
        val sinks = synchronized(emitterLock) { uiEmitters.values.toList() }
        for (sink in sinks) {
            try {
                sink(event, payload)
            } catch (e: Exception) {
                Log.w(TAG, "a UI sink threw for $event and was dropped: ${e.message}")
                synchronized(emitterLock) { uiEmitters.values.removeIf { it === sink } }
            }
        }
    }

    /**
     * Tear the session down when no UI is left that could control the tunnel.
     */
    fun shutdownHeadless(reason: String = "no interface left to control the tunnel") {
        if (hasUi()) return
        if (runtime.status == "disconnected" && !VpnTunnel.up && !runner.isRunning()) return
        Log.w(TAG, "stopping the session headlessly: $reason")
        disconnect()
    }

    private val store = SettingsStore(context)
    private val ledger = SessionLedger(context)
    private val ledgerReported = AtomicBoolean(false)
    private val connectedOnce = AtomicBoolean(false)
    private val socksSeen = AtomicBoolean(false)
    private val tunnelSeen = AtomicBoolean(false)
    private val vpnStarted = AtomicBoolean(false)
    private val vpnEstablished = AtomicBoolean(false)
    private val tearingDown = AtomicBoolean(false)

    private val transitionLock = Any()
    private val teardownEpoch = AtomicLong(0)
    private val vpnStopPending = AtomicBoolean(false)

    // Stats throughput tracking across consecutive upstream `[=]` samples
    private val statsLock = Any()
    private var prevUpBytes: Long = 0L
    private var prevDownBytes: Long = 0L
    private var prevStatsElapsedMs: Long = 0L

    @Volatile
    private var settings = store.load()

    @Volatile
    private var cachedCoreVersion: String? = null

    // Log coalescing
    private val logLock = Any()
    private val logBatch = mutableListOf<JSONObject>()
    private val logDropped = AtomicInteger(0)
    private val logFlushScheduled = AtomicBoolean(false)

    private val logScheduler: ScheduledExecutorService by lazy {
        Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "aether-log-batch").apply { isDaemon = true }
        }
    }

    private fun resetSessionFlags() {
        connectedOnce.set(false)
        socksSeen.set(false)
        tunnelSeen.set(false)
        vpnStarted.set(false)
        vpnEstablished.set(false)
        synchronized(statsLock) {
            prevUpBytes = 0L
            prevDownBytes = 0L
            prevStatsElapsedMs = 0L
        }
    }

    private val httpClient = okhttp3.OkHttpClient()
    private val appUpdater by lazy { AppUpdater(httpClient) }
    private val backgroundExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "aether-session-bg").apply { isDaemon = true }
    }

    private fun handleExit(code: Int?) {
        resetSessionFlags()
        ledger.clearActive()
        val isError = code != null && code != 0
        val vpnErr = stopVpnService()
        setRuntime(
            if (vpnErr != null || isError) "error" else "disconnected",
            vpnErr ?: if (isError) "Engine exited unexpectedly ($code)" else "Engine stopped",
            null,
            null,
        )
        try {
            context.stopService(Intent(context, EngineService::class.java))
        } catch (e: Exception) {
            Log.w(TAG, "stopService(EngineService) failed: ${e.message}")
        }
    }

    internal val runner: EngineRunner = runnerFactory?.invoke(
        { line -> handleEngineLine(line) },
        { code -> handleExit(code) },
    ) ?: EngineRunner(
        context = context,
        onLine = { line -> handleEngineLine(line) },
        onExit = { code -> handleExit(code) },
    )

    fun getSettings(): Settings = store.load().also { settings = it }

    fun saveSettings(s: Settings) {
        validate(s)
        store.save(s)
        settings = s
    }

    fun resetSettings(): Settings = store.resetCorruptSettings().also { settings = it }

    /** Snapshot of the published state with live dead-path reconciliation (T215). */
    fun getState(): RuntimeState {
        val snapshot = runtime
        val dead = deadPathReason(snapshot.status) ?: return snapshot
        connectedOnce.set(false)
        vpnEstablished.set(false)
        setRuntime("error", dead, null, snapshot.endpoint)
        return runtime
    }

    internal fun deadPathReason(status: String): String? {
        if (status != "connected") return null
        if (!runner.isRunning()) {
            return "The engine process is gone — nothing is carrying this device's traffic any more."
        }
        if (settings.routingMode != "tun") return null
        if (!VpnTunnel.up) {
            return "The VPN tunnel dropped — Aether is connected but the device is no longer routed through it."
        }
        AetherVpnService.current?.let { service ->
            if (!service.isTunnelUp()) {
                return "The VPN tunnel closed — the device is no longer routed through Aether."
            }
        }
        return null
    }

    fun isVpnPrepared(): Boolean = VpnService.prepare(context) == null

    internal fun rollbackStartup(reason: String): String {
        Log.e(TAG, "Rolling back session startup: $reason")
        emitLog("Rolling back session startup: $reason")

        try {
            context.stopService(Intent(context, EngineService::class.java))
        } catch (e: Exception) {
            Log.w(TAG, "Failed to stop EngineService during rollback: ${e.message}")
        }
        val vpnErr = stopVpnService()

        resetSessionFlags()
        ledger.clearActive()

        val stopped = runner.stopAndWait(3000)
        val stillRunning = runner.isRunning()
        val problems = mutableListOf<String>()
        if (vpnErr != null) problems += vpnErr
        if (!stopped || stillRunning) {
            val alivePid = runner.pid()
            val warn = "Engine process pid=$alivePid still running after rollback timeout"
            Log.e(TAG, warn)
            emitLog(warn)
            problems += warn
        }
        val finalReason = if (problems.isEmpty()) reason else "$reason — ${problems.joinToString("; ")}"
        setRuntime("error", finalReason, null, runtime.endpoint)
        return finalReason
    }

    fun connect(s: Settings): String? = synchronized(transitionLock) {
        if (tearingDown.get()) return STOPPING_MESSAGE
        val epoch = teardownEpoch.get()
        if (runner.isRunning()) {
            val err = "Aether is already running"
            setRuntime("error", err, null, null)
            return err
        }
        validate(s)
        if (s.routingMode == "tun") {
            val prep = VpnService.prepare(context)
            if (prep != null) {
                return "VPN_PERMISSION_REQUIRED"
            }
        }
        if (aStopOvertook(epoch)) return STOPPING_MESSAGE
        store.save(s)
        settings = s
        val hadStaleVpn = vpnStarted.get() || VpnTunnel.up
        resetSessionFlags()
        if (hadStaleVpn) {
            val stale = stopVpnService()
            if (stale != null) {
                setRuntime("error", stale, null, null)
                return stale
            }
        }

        if (aStopOvertook(epoch)) return STOPPING_MESSAGE
        setRuntime("connecting", "Starting official core (${s.protocol})", null, null)
        val err = runner.start(s)
        if (err != null) {
            setRuntime("error", err, null, null)
            return err
        }

        val svc = Intent(context, EngineService::class.java)
        try {
            context.startForegroundService(svc)
        } catch (e: Exception) {
            Log.e(TAG, "startForegroundService failed: ${e.message}", e)
            return rollbackStartup("Service start failed: ${e.message}")
        }

        if (aStopOvertook(epoch)) return abandonOvertakenStart()
        setRuntime("connecting", "Connecting (${s.protocol})", runner.pid(), null)
        if (aStopOvertook(epoch)) return abandonOvertakenStart()
        null
    }

    private fun aStopOvertook(epoch: Long): Boolean =
        tearingDown.get() || teardownEpoch.get() != epoch

    private fun abandonOvertakenStart(): String {
        Log.w(TAG, "connect aborted: a stop landed while the engine was starting")
        val engineStopped = runner.stopAndWait(3000)
        try {
            context.stopService(Intent(context, EngineService::class.java))
        } catch (e: Exception) {
            Log.w(TAG, "Failed to stop EngineService during connect abort: ${e.message}")
        }
        val vpnErr = stopVpnService()
        resetSessionFlags()
        ledger.clearActive()
        val problems = mutableListOf<String>()
        if (vpnErr != null) problems += vpnErr
        if (!engineStopped || runner.isRunning()) {
            problems += "engine process pid=${runner.pid()} is still running"
        }
        if (problems.isNotEmpty()) {
            val detail = "Could not fully stop Aether: ${problems.joinToString("; ")}"
            Log.e(TAG, detail)
            setRuntime("error", detail, null, runtime.endpoint)
            return detail
        }
        setRuntime("disconnected", "Ready", null, null)
        return STOPPING_MESSAGE
    }

    fun disconnect(): String? {
        if (!tearingDown.compareAndSet(false, true)) {
            val deadline = System.currentTimeMillis() + 4000L
            while (tearingDown.get() && System.currentTimeMillis() < deadline) {
                try {
                    Thread.sleep(50)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
            return if (tearingDown.get()) "Teardown still in progress" else null
        }
        teardownEpoch.incrementAndGet()
        val engineStopped = runner.stopAndWait(3000)
        val engineStillUp = !engineStopped || runner.isRunning()
        try {
            context.stopService(Intent(context, EngineService::class.java))
        } catch (e: Exception) {
            Log.w(TAG, "Failed to stop EngineService during disconnect: ${e.message}")
        }
        val vpnErr = stopVpnService()
        resetSessionFlags()
        ledger.clearActive()

        val problems = mutableListOf<String>()
        if (vpnErr != null) problems += vpnErr
        if (engineStillUp) problems += "engine process pid=${runner.pid()} is still running"

        val detail = if (problems.isEmpty()) {
            null
        } else {
            "Could not fully stop Aether: ${problems.joinToString("; ")}"
        }
        if (detail != null) {
            Log.e(TAG, detail)
            setRuntime("error", detail, null, runtime.endpoint)
        } else {
            setRuntime("disconnected", "Ready", null, null)
        }
        tearingDown.set(false)
        return detail
    }

    fun testConnection(s: Settings): JSONObject {
        validate(s)
        if (!s.httpProxyEnabled) {
            throw IllegalStateException("HTTP proxy is disabled in Settings; enable HTTP proxy to run an HTTP latency check.")
        }
        val host = s.bindHost.trim().ifEmpty { "127.0.0.1" }
        val proxy = "http://$host:${s.httpPort}"
        val client = httpClient.newBuilder()
            .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress(host, s.httpPort)))
            .callTimeout(java.time.Duration.ofSeconds(12))
            .build()
        val req = okhttp3.Request.Builder()
            .url("https://www.cloudflare.com/cdn-cgi/trace")
            .get()
            .build()
        val startedAt = SystemClock.elapsedRealtime()
        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) throw Exception("proxy test failed: HTTP ${resp.code}")
            val body = resp.body?.string().orEmpty()
            val latencyMs = SystemClock.elapsedRealtime() - startedAt
            val ip = body.lineSequence().firstOrNull { it.startsWith("ip=") }?.removePrefix("ip=")
                ?: "unknown"
            val loc = body.lineSequence().firstOrNull { it.startsWith("loc=") }?.removePrefix("loc=")
                ?: "?"
            return JSONObject()
                .put("detail", "OK via $proxy - ip=$ip loc=$loc")
                .put("latencyMs", latencyMs)
                .put("ip", ip)
                .put("loc", loc)
        }
    }

    fun getCoreInfo(): JSONObject {
        val version = cachedCoreVersion ?: runner.readCoreVersion()?.also { cachedCoreVersion = it }
        val libDir = File(context.applicationInfo.nativeLibraryDir)
        val hasCore = listOf("libaether.so", "aether").any { File(libDir, it).exists() }
        return JSONObject()
            .put("version", version ?: JSONObject.NULL)
            .put("repo", "CluvexStudio/Aether")
            .put("available", hasCore)
            .put("hasLyrebird", File(libDir, "liblyrebird.so").exists())
            .put("hasPsiphon", File(libDir, "libpsiphon.so").exists())
            .put("hasTun2Socks", File(libDir, "libhev-socks5-tunnel.so").exists())
    }

    fun checkCoreUpdate(httpPort: Int?, useLocalProxy: Boolean): JSONObject {
        val current = cachedCoreVersion ?: runner.readCoreVersion()?.also { cachedCoreVersion = it }
        return appUpdater.checkCoreUpdate(current, httpPort, useLocalProxy)
    }

    fun registerIdentities(which: String): JSONObject {
        val s = getSettings()
        val msg = runner.runRegister(which, s)
        return JSONObject()
            .put("target", which)
            .put("detail", msg)
    }

    fun diagnostics(): JSONObject {
        val libDir = File(context.applicationInfo.nativeLibraryDir)
        val s = getSettings()
        val coreVer = cachedCoreVersion ?: runner.readCoreVersion()?.also { cachedCoreVersion = it } ?: "unknown"
        val abi = Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown"
        val lines = listOf(
            "Aether Next Android Diagnostics",
            "App version: ${BuildConfig.VERSION_NAME}",
            "Official core: CluvexStudio/Aether $coreVer ($abi)",
            "Native libs: libaether=${File(libDir, "libaether.so").exists()} liblyrebird=${File(libDir, "liblyrebird.so").exists()} libpsiphon=${File(libDir, "libpsiphon.so").exists()} libhev=${File(libDir, "libhev-socks5-tunnel.so").exists()}",
            "State: ${runtime.status} (pid=${runtime.pid ?: "none"}, endpoint=${runtime.endpoint ?: "none"}, exit=${runtime.exitInfo ?: "none"})",
            "Protocol: ${s.protocol} transport=${s.transport} noize=${s.noize} opener=${s.opener} routing=${s.routingMode}",
            "Listeners: bind=${s.bindHost} socks=${s.socksPort} http=${if (s.httpProxyEnabled) s.httpPort.toString() else "disabled"} tor=${s.torMode}:${s.torBindPort} psiphon=${s.psiphonMode}:${s.psiphonBindPort}",
            "VPN prepared: ${isVpnPrepared()} VpnTunnel.up=${VpnTunnel.up}",
        )
        return JSONObject()
            .put("summary", lines.joinToString("\n"))
            .put("coreVersion", coreVer)
    }

    fun validate(s: Settings) {
        validateSettings(s)
    }

    fun checkUpdate(httpPort: Int?, useLocalProxy: Boolean): JSONObject =
        appUpdater.checkUpdate(BuildConfig.VERSION_NAME, httpPort, useLocalProxy)

    fun downloadAndInstallUpdate(
        assetUrl: String,
        assetName: String,
        sha256: String?,
        httpPort: Int?,
        useLocalProxy: Boolean,
    ): JSONObject = appUpdater.downloadAndInstall(
        context = context,
        currentVersion = BuildConfig.VERSION_NAME,
        assetUrl = assetUrl,
        assetName = assetName,
        expectedSha256 = sha256,
        httpPort = httpPort,
        useLocalProxy = useLocalProxy,
        onProgress = { payload -> emit("update-progress", payload) },
    )

    private fun handleEngineLine(line: String) {
        emitLog(line)
        val ev = EngineEvent.parse(line, settings.protocol) ?: return
        when (ev) {
            is EngineEvent.EndpointSelected -> {
                if (ev.addr.isNotEmpty()) {
                    setEndpoint(ev.addr, ev.rttMs)
                }
            }

            is EngineEvent.SocksReady -> {
                if (tearingDown.get()) return
                socksSeen.set(true)
                maybeStartVpn()
                evaluateReadiness()
            }

            is EngineEvent.TunnelReady -> {
                if (tearingDown.get()) return
                tunnelSeen.set(true)
                maybeStartVpn()
                evaluateReadiness()
            }

            is EngineEvent.ExitInfo -> {
                if (!tearingDown.get()) {
                    setExitInfo(ev.description)
                }
            }

            is EngineEvent.StatsSample -> {
                if (!tearingDown.get()) {
                    emitStatsSample(ev)
                }
            }

            is EngineEvent.ErrorLine -> {
                emitLog("engine error: ${ev.message}")
                if (runtime.status == "connecting") {
                    rollbackStartup(ev.message)
                }
            }
        }
    }

    private fun emitStatsSample(sample: EngineEvent.StatsSample) {
        val nowMs = SystemClock.elapsedRealtime()
        val (upBps, downBps) = synchronized(statsLock) {
            val dtMs = (nowMs - prevStatsElapsedMs).coerceAtLeast(1L)
            val pair = if (prevStatsElapsedMs > 0L && sample.upBytes >= prevUpBytes && sample.downBytes >= prevDownBytes) {
                val up = ((sample.upBytes - prevUpBytes) * 1000L) / dtMs
                val down = ((sample.downBytes - prevDownBytes) * 1000L) / dtMs
                up to down
            } else {
                0L to 0L
            }
            prevUpBytes = sample.upBytes
            prevDownBytes = sample.downBytes
            prevStatsElapsedMs = nowMs
            pair
        }
        emit(
            "session://stats",
            JSONObject()
                .put("upBps", upBps)
                .put("downBps", downBps)
                .put("upBytes", sample.upBytes)
                .put("downBytes", sample.downBytes)
                .put("uptimeSecs", sample.uptimeSecs),
        )
    }

    private fun reportStreamError(message: String) {
        Log.e(TAG, message)
        emit("session://log", JSONObject().put("level", "error").put("message", message))
    }

    private fun evaluateReadiness() {
        val s = settings
        val pathReady = if (isMasqueFamily(s.protocol)) {
            socksSeen.get() && tunnelSeen.get()
        } else {
            socksSeen.get()
        }
        if (!pathReady) return
        if (s.routingMode == "tun" && !vpnEstablished.get()) return
        markConnected()
    }

    private fun requiresTunnelPath(protocol: String): Boolean = isMasqueFamily(protocol)

    private fun maybeStartVpn() {
        if (settings.routingMode != "tun") return
        if (!socksSeen.get()) return
        if (requiresTunnelPath(settings.protocol) && !tunnelSeen.get()) return
        if (!vpnStarted.compareAndSet(false, true)) return
        val port = settings.socksPort
        try {
            val vpn = Intent(context, AetherVpnService::class.java).apply {
                putExtra(AetherVpnService.EXTRA_SOCKS_PORT, port)
                putExtra(AetherVpnService.EXTRA_BYPASS_LAN, settings.bypassLan)
            }
            context.startForegroundService(vpn)
            Log.i(TAG, "started AetherVpnService socks=$port")
            emitLog("VPN: starting tun2socks -> 127.0.0.1:$port")
        } catch (e: Exception) {
            Log.e(TAG, "VPN start failed: ${e.message}", e)
            vpnStarted.set(false)
            rollbackStartup("VPN start failed: ${e.message}")
        }
    }

    internal fun stopVpnService(): String? {
        if (!VpnTunnel.up && AetherVpnService.current == null && !vpnStarted.get()) {
            return null
        }
        var refused: Throwable? = null
        val stop = Intent(context, AetherVpnService::class.java).apply {
            action = AetherVpnService.ACTION_STOP
        }
        var stopDelivered = false
        try {
            context.startService(stop)
            vpnStopPending.set(true)
            stopDelivered = true
        } catch (e: Exception) {
            refused = e
            Log.e(TAG, "VPN stop request failed: ${e.message}", e)
            if (e is IllegalStateException) {
                try {
                    context.startForegroundService(stop)
                    vpnStopPending.set(true)
                    refused = null
                    stopDelivered = true
                } catch (e2: Exception) {
                    refused = e2
                    Log.e(TAG, "escalated VPN stop request also failed: ${e2.message}", e2)
                }
            }
        }
        if (!stopDelivered) {
            try {
                context.stopService(Intent(context, AetherVpnService::class.java))
            } catch (e: Exception) {
                refused = refused ?: e
                Log.e(TAG, "VPN stopService failed: ${e.message}", e)
            }
        }
        if (refused == null) return null
        vpnStopPending.set(false)
        val stillUp = VpnTunnel.up || AetherVpnService.current?.isTunnelUp() == true
        val evidence = if (stillUp) {
            "the tunnel still reports itself up"
        } else {
            "whether the tunnel closed cannot be confirmed"
        }
        val detail = "VPN tunnel could not be stopped (${refused.message ?: refused.javaClass.simpleName}); " +
            "$evidence, so it may still be carrying this device's traffic. Open system Settings > " +
            "Network & internet > VPN and disconnect Aether Next, then force-stop the app."
        reportStreamError(detail)
        return detail
    }

    fun onVpnEstablished() {
        vpnEstablished.set(true)
        VpnTunnel.established(true, settings.socksPort)
        emitLog("VPN: tun2socks established")
        evaluateReadiness()
    }

    fun onVpnRestartScheduled(attempt: Int) {
        connectedOnce.set(false)
        vpnEstablished.set(false)
        emitLog("VPN: data path unresponsive, supervised restart #$attempt")
        setRuntime("connecting", "Recovering the tunnel (attempt $attempt)", runtime.pid, runtime.endpoint)
    }

    fun onVpnStopped() {
        VpnTunnel.established(false, -1)
        vpnEstablished.set(false)
        if (!vpnStopPending.compareAndSet(true, false)) return
        if (!runner.isRunning() && !tearingDown.get()) {
            setRuntime("disconnected", "Ready", null, null)
        }
    }

    fun onVpnFailed(message: String) {
        backgroundExecutor.execute { rollbackStartup("VPN failed: $message") }
    }

    fun reportCrash(reason: String) {
        resetSessionFlags()
        setRuntime("error", "App crashed: $reason", null, runtime.endpoint)
    }

    private fun markConnected() {
        if (!connectedOnce.compareAndSet(false, true)) return
        runner.setConnected()
        val detail = when (settings.routingMode) {
            "tun" -> "VPN active (full device)"
            else -> "Proxy only active"
        }
        ledger.markActive()
        setRuntime("connected", detail, runner.pid(), runtime.endpoint)
    }

    private fun setRuntime(
        status: String,
        detail: String,
        pid: Int?,
        endpoint: String?,
    ) {
        val next = synchronized(stateLock) {
            val previous = runtime
            val resolved = RuntimeState(
                status = status,
                detail = detail,
                pid = pid,
                endpoint = when {
                    status == "disconnected" -> null
                    endpoint != null -> endpoint
                    status == "connecting" -> null
                    else -> previous.endpoint
                },
                handshakeRttMs = when {
                    status == "disconnected" -> null
                    status == "connecting" && previous.status != "connecting" -> null
                    else -> previous.handshakeRttMs
                },
                exitInfo = when {
                    status == "disconnected" -> null
                    status == "connecting" && previous.status != "connecting" -> null
                    else -> previous.exitInfo
                },
            )
            runtime = resolved
            resolved
        }
        if (status != "connected") {
            emit(
                "session://stats",
                JSONObject()
                    .put("upBps", 0L)
                    .put("downBps", 0L)
                    .put("upBytes", 0L)
                    .put("downBytes", 0L)
                    .put("uptimeSecs", 0L),
            )
        }
        emit("session://state", next.toJson())
    }

    private fun setEndpoint(endpoint: String, rttMs: Int? = null) {
        val next = synchronized(stateLock) {
            val updated = runtime.copy(
                endpoint = endpoint,
                handshakeRttMs = rttMs ?: runtime.handshakeRttMs,
            )
            runtime = updated
            updated
        }
        emit("session://state", next.toJson())
    }

    private fun setExitInfo(description: String) {
        val next = synchronized(stateLock) {
            val updated = runtime.copy(exitInfo = description)
            runtime = updated
            updated
        }
        emit("session://state", next.toJson())
    }

    fun emitLog(message: String) {
        val level = logLevelOf(message)
        emitAt(level, message)
    }

    fun emitWarn(message: String) = emitAt("warn", message)

    internal fun logLevelOf(message: String): String {
        val lower = message.lowercase()
        return when {
            lower.contains("error:") || lower.contains("failed") || lower.startsWith("error ") -> "error"
            lower.contains("warn") || lower.contains("[-]") -> "warn"
            else -> "info"
        }
    }

    private fun emitAt(level: String, message: String) {
        if (level != "info") {
            flushLogs()
            emit("session://log", JSONObject().put("level", level).put("message", message))
            return
        }
        val full: Boolean
        synchronized(logLock) {
            if (logBatch.size >= LOG_HARD_CAP) {
                logDropped.incrementAndGet()
                full = false
            } else {
                logBatch.add(JSONObject().put("level", level).put("message", message))
                full = logBatch.size >= LOG_BATCH_MAX_LINES
            }
        }
        if (full) flushLogs() else scheduleLogFlush()
    }

    private fun scheduleLogFlush() {
        if (logFlushScheduled.getAndSet(true)) return
        logScheduler.schedule({ flushLogs() }, LOG_FLUSH_INTERVAL_MS, TimeUnit.MILLISECONDS)
    }

    internal fun flushLogs() {
        var batch: List<JSONObject>
        val dropped: Int
        synchronized(logLock) {
            logFlushScheduled.set(false)
            if (logBatch.isEmpty()) return
            batch = logBatch.toList()
            logBatch.clear()
            dropped = logDropped.getAndSet(0)
        }
        if (dropped > 0) {
            batch += JSONObject().put("level", "warn")
                .put("message", "$dropped log lines were dropped during this burst")
        }
        if (batch.size == 1) {
            emit("session://log", batch[0])
        } else {
            emit("session://logs", JSONObject().put("entries", JSONArray(batch)))
        }
    }

    companion object {
        private const val TAG = "SessionController"
        private val PEER_SOCKET_RE = Regex("^(\\[[0-9a-fA-F:]+]|\\d{1,3}(?:\\.\\d{1,3}){3}):(\\d{1,5})$")
        private const val STOPPING_MESSAGE = "Aether is stopping; try again in a moment"

        /**
         * MASQUE-family protocols nest traffic inside a tunnel where SOCKS5 can
         * come up alongside tunnel validation, so readiness waits for both.
         */
        fun isMasqueFamily(protocol: String): Boolean =
            when (protocol.lowercase().trim()) {
                "masque", "masque-h2", "masque-h3", "h2", "h3",
                "gool", "gool-classic", "mim", "m2", "masque-in-masque", "masqueinmasque" -> true
                else -> false
            }

        const val LOG_FLUSH_INTERVAL_MS = 40L
        const val LOG_BATCH_MAX_LINES = 64
        const val LOG_HARD_CAP = 2_000

        @Volatile
        private var instance: SessionController? = null

        private fun checkSocketField(field: String, raw: String) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return
            val m = PEER_SOCKET_RE.matchEntire(trimmed)
                ?: throw SettingRejected(field, "$field must be ip:port or [ipv6]:port")
            val port = m.groupValues[2].toIntOrNull() ?: 0
            if (port !in 1..65535) {
                throw SettingRejected(field, "$field port must be 1-65535")
            }
        }

        fun validateSettings(s: Settings) {
            val validProtocols = setOf("masque", "wg", "gool", "gool-classic", "mim", "tor-only", "psiphon-only")
            if (s.protocol.lowercase() !in validProtocols) {
                throw SettingRejected("protocol", "Invalid protocol '${s.protocol}'. Allowed: $validProtocols")
            }
            if (s.transport.lowercase() !in setOf("h2", "h3")) {
                throw SettingRejected("transport", "Invalid transport '${s.transport}'. Allowed: h2, h3")
            }
            if (s.scanMode.lowercase() !in setOf("turbo", "balanced", "thorough", "verified", "ironclad")) {
                throw SettingRejected("scanMode", "Invalid scanMode '${s.scanMode}'. Allowed: turbo, balanced, thorough, verified, ironclad")
            }
            if (s.ipVersion.lowercase() !in setOf("v4", "v6", "both")) {
                throw SettingRejected("ipVersion", "Invalid ipVersion '${s.ipVersion}'. Allowed: v4, v6, both")
            }
            if (s.routingMode.lowercase() !in setOf("tun", "proxy-only")) {
                throw SettingRejected("routingMode", "Invalid routingMode '${s.routingMode}'. Allowed: tun, proxy-only")
            }
            if (NoizeProfiles.forEngine(s.noize) == null) {
                throw SettingRejected(
                    "noize",
                    "Invalid noize mode '${s.noize}'. Allowed: ${NoizeProfiles.engineValues.joinToString("|")}",
                )
            }
            if (s.opener.lowercase() !in setOf("auto", "stun", "quic-v2", "off")) {
                throw SettingRejected("opener", "Invalid opener '${s.opener}'. Allowed: auto, stun, quic-v2, off")
            }
            if (s.bindHost.lowercase() !in setOf("127.0.0.1", "0.0.0.0")) {
                throw SettingRejected("bindHost", "bindHost must be 127.0.0.1 or 0.0.0.0")
            }
            if (s.socksPort !in 1024..65535) {
                throw SettingRejected("socksPort", "SOCKS5 port must be 1024-65535 (got ${s.socksPort})")
            }
            if (s.httpProxyEnabled) {
                if (s.httpPort !in 1024..65535) {
                    throw SettingRejected("httpPort", "HTTP port must be 1024-65535 (got ${s.httpPort})")
                }
                if (s.socksPort == s.httpPort) {
                    throw SettingRejected("httpPort", "HTTP and SOCKS5 ports must differ")
                }
            }
            if (s.torMode.lowercase() !in setOf("off", "chain", "reverse")) {
                throw SettingRejected("torMode", "Invalid torMode '${s.torMode}'. Allowed: off, chain, reverse")
            }
            if (s.torBindPort !in 1024..65535) {
                throw SettingRejected("torBindPort", "torBindPort must be 1024-65535")
            }
            s.torHttpPort?.let { p ->
                if (p !in 1024..65535) throw SettingRejected("torHttpPort", "torHttpPort must be 1024-65535")
            }
            if (s.torBridges.lowercase() !in setOf("auto", "force", "off")) {
                throw SettingRejected("torBridges", "Invalid torBridges '${s.torBridges}'")
            }
            if (s.torRelayPorts.lowercase() !in setOf("web", "any")) {
                throw SettingRejected("torRelayPorts", "Invalid torRelayPorts '${s.torRelayPorts}'")
            }
            if (s.psiphonMode.lowercase() !in setOf("off", "chain", "reverse")) {
                throw SettingRejected("psiphonMode", "Invalid psiphonMode '${s.psiphonMode}'. Allowed: off, chain, reverse")
            }
            if (s.psiphonBindPort !in 1024..65535) {
                throw SettingRejected("psiphonBindPort", "psiphonBindPort must be 1024-65535")
            }
            s.psiphonHttpPort?.let { p ->
                if (p !in 1024..65535) throw SettingRejected("psiphonHttpPort", "psiphonHttpPort must be 1024-65535")
            }
            if (s.psiphonTransport.lowercase() !in setOf("auto", "direct", "cdn")) {
                throw SettingRejected("psiphonTransport", "Invalid psiphonTransport '${s.psiphonTransport}'")
            }
            if (s.perfProfile.lowercase() !in setOf("auto", "low", "medium", "high")) {
                throw SettingRejected("perfProfile", "Invalid perfProfile '${s.perfProfile}'")
            }
            if (s.logLevel.lowercase() !in setOf("error", "warn", "info", "debug", "trace")) {
                throw SettingRejected("logLevel", "Invalid logLevel '${s.logLevel}'")
            }
            if (s.nat64.lowercase() !in setOf("auto", "on", "off")) {
                throw SettingRejected("nat64", "Invalid nat64 '${s.nat64}'")
            }
            val torActive = s.torMode.lowercase() != "off" && s.protocol.lowercase() != "tor-only"
            val psiphonActive = s.psiphonMode.lowercase() != "off" && s.protocol.lowercase() != "psiphon-only"
            val usedPorts = mutableMapOf(s.socksPort to "socksPort")
            if (s.httpProxyEnabled) usedPorts[s.httpPort] = "httpPort"
            if (torActive) {
                usedPorts[s.torBindPort]?.let { conflict ->
                    throw SettingRejected("torBindPort", "Tor SOCKS port conflicts with $conflict (${s.torBindPort})")
                }
                usedPorts[s.torBindPort] = "torBindPort"
                s.torHttpPort?.let { p ->
                    usedPorts[p]?.let { conflict ->
                        throw SettingRejected("torHttpPort", "Tor HTTP port conflicts with $conflict ($p)")
                    }
                    usedPorts[p] = "torHttpPort"
                }
            }
            if (psiphonActive) {
                usedPorts[s.psiphonBindPort]?.let { conflict ->
                    throw SettingRejected("psiphonBindPort", "Psiphon SOCKS port conflicts with $conflict (${s.psiphonBindPort})")
                }
                usedPorts[s.psiphonBindPort] = "psiphonBindPort"
                s.psiphonHttpPort?.let { p ->
                    usedPorts[p]?.let { conflict ->
                        throw SettingRejected("psiphonHttpPort", "Psiphon HTTP port conflicts with $conflict ($p)")
                    }
                    usedPorts[p] = "psiphonHttpPort"
                }
            }

            if (s.torMode.equals("reverse", ignoreCase = true) && s.psiphonMode.equals("reverse", ignoreCase = true)) {
                throw SettingRejected(
                    "torMode",
                    "Tor and Psiphon cannot both carry the tunnel (pick one reverse carrier, or chain the other)",
                )
            }
            if ((s.torMode.equals("reverse", ignoreCase = true) || s.psiphonMode.equals("reverse", ignoreCase = true)) &&
                s.protocol.lowercase() in setOf("wg", "gool-classic")
            ) {
                throw SettingRejected(
                    "protocol",
                    "Tor/Psiphon reverse carry TCP only; use MASQUE, Gool, or MASQUE-in-MASQUE",
                )
            }
            if (s.handshakeVia.isNotBlank()) {
                if (s.protocol.lowercase() !in setOf("masque", "gool", "mim")) {
                    throw SettingRejected(
                        "handshakeVia",
                        "Handshake-via only applies to MASQUE, Gool, or MASQUE-in-MASQUE",
                    )
                }
                if (!s.transport.equals("h3", ignoreCase = true)) {
                    throw SettingRejected(
                        "handshakeVia",
                        "Handshake-via requires HTTP/3 (QUIC), not HTTP/2",
                    )
                }
                if (s.ipVersion.equals("v6", ignoreCase = true)) {
                    throw SettingRejected(
                        "handshakeVia",
                        "Handshake-via does not support IPv6-only mode",
                    )
                }
            }
            val upstream = s.upstream.trim()
            if (upstream.isNotEmpty() &&
                !upstream.startsWith("socks5://") &&
                !upstream.startsWith("socks5h://") &&
                !upstream.startsWith("http://") &&
                !upstream.startsWith("https://")
            ) {
                throw SettingRejected(
                    "upstream",
                    "Upstream proxy must start with socks5://, socks5h://, http://, or https://",
                )
            }

            checkSocketField("peer", s.peer)
            checkSocketField("h2Peer", s.h2Peer)
            checkSocketField("wgPeer", s.wgPeer)
            checkSocketField("goolPeer", s.goolPeer)
            checkSocketField("wiwOuter", s.wiwOuter)
            checkSocketField("wiwInner", s.wiwInner)
            checkSocketField("mimOuter", s.mimOuter)
            checkSocketField("mimInner", s.mimInner)
        }

        fun get(context: Context, emit: (String, JSONObject) -> Unit): SessionController {
            return synchronized(this) {
                val existing = instance
                if (existing != null) {
                    existing.setEmitter(emit)
                    existing
                } else {
                    SessionController(context.applicationContext, emit).also { instance = it }
                }
            }
        }

        fun getOrNull(): SessionController? = instance
    }
}

/**
 * Process-wide answer to "is there a tun right now, and on which SOCKS port?".
 */
internal object VpnTunnel {
    @Volatile
    var up: Boolean = false
        private set

    @Volatile
    var socksPort: Int = -1
        private set

    fun established(isUp: Boolean, port: Int) {
        socksPort = port
        up = isUp
    }
}
