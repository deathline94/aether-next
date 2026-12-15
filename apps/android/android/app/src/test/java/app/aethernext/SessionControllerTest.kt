package app.aethernext

import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.SharedPreferences
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File

class FakeSessionContext(private val baseDir: File) : ContextWrapper(null) {
    val stopServiceCalls = mutableListOf<Intent?>()
    val startedServices = mutableListOf<Intent?>()
    val startedForeground = mutableListOf<Intent?>()
    var throwOnStartForegroundService = false
    var throwOnStartService = false
    private val prefs = FakeSharedPreferences()

    override fun getApplicationContext(): Context = this
    override fun getFilesDir(): File = File(baseDir, "files").apply { mkdirs() }
    override fun getCacheDir(): File = File(baseDir, "cache").apply { mkdirs() }
    override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = prefs

    override fun startForegroundService(service: Intent?): ComponentName? {
        if (throwOnStartForegroundService) {
            throw SecurityException("Foreground service not allowed from background")
        }
        startedForeground.add(service)
        return ComponentName("app.aethernext", "FakeService")
    }

    override fun stopService(service: Intent?): Boolean {
        stopServiceCalls.add(service)
        return true
    }

    override fun startService(service: Intent?): ComponentName? {
        if (throwOnStartService) {
            throw IllegalStateException("Not allowed to start service Intent: app is in background")
        }
        startedServices.add(service)
        return ComponentName("app.aethernext", "FakeService")
    }
}

/**
 * Session orchestration driven through official `CluvexStudio/Aether` stdout/stderr lines.
 */
class SessionControllerTest {

    private val fakeBinary = File("fake_engine_binary")

    private class Harness(
        val context: FakeSessionContext,
        val controller: SessionController,
        val emitted: MutableList<Pair<String, JSONObject>>,
        val feed: (String) -> Unit,
    ) {
        fun states(): List<JSONObject> = emitted.filter { it.first == "session://state" }.map { it.second }
        fun stats(): List<JSONObject> = emitted.filter { it.first == "session://stats" }.map { it.second }
    }

    private fun harness(routingMode: String = "proxy-only", protocol: String = "masque"): Harness {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "session_${System.nanoTime()}").apply { mkdirs() }
        val fakeContext = FakeSessionContext(tempDir)
        val fakeProc = FakeProcess(ProcessExitBehavior.GRACEFUL)
        val launcher = FakeProcessLauncher(nextProcess = fakeProc)
        val emitted = mutableListOf<Pair<String, JSONObject>>()
        var feedLine: (String) -> Unit = { throw IllegalStateException("no line reader yet") }

        val controller = SessionController(
            context = fakeContext,
            emitter = { event, payload -> emitted.add(event to payload) },
            runnerFactory = { onLine, onExit ->
                feedLine = onLine
                TestableEngineRunner(fakeContext, fakeBinary, onLine, onExit, launcher)
            },
        )
        val settings = Settings(routingMode = routingMode, protocol = protocol)
        val err = controller.connect(settings)
        assertNull("connect must succeed against the fake engine, got: $err", err)
        return Harness(fakeContext, controller, emitted, { feedLine(it) })
    }

    private val probeLine = "[+] selected MASQUE gateway 162.159.198.1:443 (rtt 42ms)"

    private fun delivered(sink: List<Pair<String, JSONObject>>): Int =
        sink.count { it.first == "session://state" }

    @Before
    fun resetSharedTunnelState() {
        VpnTunnel.established(false, -1)
    }

    @Test
    fun aSecondActivityKeepsReceivingEventsAfterTheFirstOneDies() {
        val h = harness()
        val a = mutableListOf<Pair<String, JSONObject>>()
        val b = mutableListOf<Pair<String, JSONObject>>()
        h.controller.attachUi("activity-A") { event, payload -> a.add(event to payload) }
        h.controller.attachUi("activity-B") { event, payload -> b.add(event to payload) }

        h.feed(probeLine)
        assertEquals(1, delivered(a))
        assertEquals(1, delivered(b))

        val seenByA = delivered(a)
        val seenByB = delivered(b)
        assertFalse(h.controller.detachUi("activity-A"))
        assertTrue(h.controller.hasUi())

        h.feed("[+] masque exit: 104.28.1.1 (DE)")
        assertEquals(seenByA, delivered(a))
        assertEquals(seenByB + 1, delivered(b))

        assertTrue(h.controller.detachUi("activity-B"))
        assertFalse(h.controller.hasUi())
    }

    @Test
    fun attachingTheSameOwnerTwiceReplacesItsSinkInsteadOfStackingIt() {
        val h = harness()
        val first = mutableListOf<Pair<String, JSONObject>>()
        val second = mutableListOf<Pair<String, JSONObject>>()
        h.controller.attachUi("activity-A") { event, payload -> first.add(event to payload) }
        h.controller.attachUi("activity-A") { event, payload -> second.add(event to payload) }

        h.feed(probeLine)
        assertEquals(0, delivered(first))
        assertEquals(1, delivered(second))
        assertTrue(h.controller.detachUi("activity-A"))
    }

    @Test
    fun defaultStateIsDisconnected() {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "session_default_${System.nanoTime()}").apply { mkdirs() }
        val controller = SessionController(
            context = FakeSessionContext(tempDir),
            emitter = { _, _ -> },
            runnerFactory = { onLine, onExit ->
                TestableEngineRunner(FakeSessionContext(tempDir), fakeBinary, onLine, onExit, FakeProcessLauncher())
            },
        )
        assertEquals("disconnected", controller.getState().status)
        tempDir.deleteRecursively()
    }

    @Test
    fun unrecognisedProseDoesNotMoveStateToConnected() {
        val h = harness(routingMode = "proxy-only")
        h.feed("[*] probing gateways")
        h.feed("quic handshake established")
        assertEquals("connecting", h.controller.getState().status)
    }

    @Test
    fun socksAndTunnelValidationTogetherReachConnected() {
        val h = harness(routingMode = "proxy-only", protocol = "masque")

        h.feed("[+] socks5 server listening on 127.0.0.1:1819")
        assertEquals("MASQUE must wait for tunnel validation", "connecting", h.controller.getState().status)

        h.feed("[+] masque tunnel validated")
        val state = h.controller.getState()
        assertEquals("connected", state.status)
        assertEquals("connected", h.states().last().optString("status"))
    }

    @Test
    fun endpointExitAndStatsEventsPopulateRuntimeTelemetry() {
        val h = harness()

        h.feed("[+] selected MASQUE gateway 162.159.198.1:443 (rtt 42.4ms)")
        assertEquals("162.159.198.1:443", h.controller.getState().endpoint)
        assertEquals(42, h.controller.getState().handshakeRttMs)
        assertEquals("connecting", h.controller.getState().status)

        h.feed("[+] masque exit: 104.28.1.1 (DE)")
        assertEquals("104.28.1.1 (DE)", h.controller.getState().exitInfo)

        h.feed("[=] up 2.0 KiB down 4.0 KiB uptime 00:00:02")
        val lastStats = h.stats().last()
        assertEquals(2048L, lastStats.optLong("upBytes"))
        assertEquals(4096L, lastStats.optLong("downBytes"))
        assertEquals(2L, lastStats.optLong("uptimeSecs"))
    }

    @Test
    fun aPublishedStateIsASnapshotAndNotASharedMutable() {
        val h = harness(protocol = "wg")
        val before = h.controller.getState()

        h.feed("[+] socks5 server listening on 127.0.0.1:1819")

        val after = h.controller.getState()
        assertEquals("connecting", before.status)
        assertEquals("connected", after.status)
        assertFalse(before === after)
    }

    @Test
    fun aConnectedTunnelThatVanishedIsNotReportedAsConnected() {
        val h = harness(routingMode = "tun")
        h.feed("[+] socks5 server listening on 127.0.0.1:1819")
        h.feed("[+] masque tunnel validated")
        h.controller.onVpnEstablished()
        assertEquals("connected", h.controller.getState().status)

        VpnTunnel.established(false, -1)

        val after = h.controller.getState()
        assertNotEquals("connected", after.status)
        assertEquals("error", after.status)
        assertTrue(
            after.detail.contains("tunnel", ignoreCase = true) &&
                after.detail.contains("no longer routed", ignoreCase = true),
        )
        h.feed("[+] masque tunnel validated")
        assertNotEquals("connected", h.controller.getState().status)
    }

    @Test
    fun disconnectReportsDisconnectedOnlyWhenTheStopWasAccepted() {
        val h = harness(routingMode = "tun")
        assertNull(h.controller.disconnect())
        assertEquals("disconnected", h.controller.getState().status)
    }

    @Test
    fun aStopThatLandsDuringStartDoesNotLeaveAnEngineOrAConnectingUiBehind() {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "session_race_${System.nanoTime()}").apply { mkdirs() }
        val fakeContext = FakeSessionContext(tempDir)
        val emitted = mutableListOf<Pair<String, JSONObject>>()
        lateinit var controller: SessionController

        val launcher = object : ProcessLauncher {
            override fun launch(command: List<String>, env: Map<String, String>): Process {
                controller.disconnect()
                return FakeProcess(ProcessExitBehavior.GRACEFUL)
            }
        }
        controller = SessionController(
            context = fakeContext,
            emitter = { event, payload -> emitted.add(event to payload) },
            runnerFactory = { onLine, onExit ->
                TestableEngineRunner(fakeContext, fakeBinary, onLine, onExit, launcher)
            },
        )

        val err = controller.connect(Settings(routingMode = "proxy-only"))

        assertNotNull("the connect must report that the stop won, got: $err", err)
        assertEquals("disconnected", controller.getState().status)
        assertFalse(controller.runner.isRunning())
        assertFalse(
            emitted.filter { it.first == "session://state" }.last().second.optString("status") == "connecting",
        )
        tempDir.deleteRecursively()
    }

    @Test
    fun `masque family covers masque gool and mim`() {
        for (p in listOf("masque", "gool", "gool-classic", "mim", "MASQUE", " mim ")) {
            assertTrue("'$p' is MASQUE-family", SessionController.isMasqueFamily(p))
        }
    }

    @Test
    fun `wireguard tor-only and psiphon-only are not masque family`() {
        for (p in listOf("wg", "wireguard", "tor-only", "psiphon-only", "", "nonsense")) {
            assertFalse("'$p' is not MASQUE-family", SessionController.isMasqueFamily(p))
        }
    }

    @Test
    fun `validateSettings enforces cross-option core constraints`() {
        fun rejectField(s: Settings): String? =
            try {
                SessionController.validateSettings(s)
                null
            } catch (e: SettingRejected) {
                e.field
            }

        assertEquals(
            "torMode",
            rejectField(Settings(torMode = "reverse", psiphonMode = "reverse")),
        )
        assertEquals(
            "protocol",
            rejectField(Settings(protocol = "wg", torMode = "reverse")),
        )
        assertEquals(
            "protocol",
            rejectField(Settings(protocol = "gool-classic", psiphonMode = "reverse")),
        )
        assertEquals(
            "handshakeVia",
            rejectField(Settings(protocol = "wg", transport = "h3", handshakeVia = "tor")),
        )
        assertEquals(
            "handshakeVia",
            rejectField(Settings(protocol = "masque", transport = "h2", handshakeVia = "tor")),
        )
        assertEquals(
            "handshakeVia",
            rejectField(Settings(protocol = "masque", transport = "h3", ipVersion = "v6", handshakeVia = "tor")),
        )
        assertEquals(
            "upstream",
            rejectField(Settings(upstream = "ftp://bad.example:21")),
        )
        assertNull(
            rejectField(Settings(protocol = "masque", transport = "h3", ipVersion = "v4", handshakeVia = "tor", upstream = "socks5://127.0.0.1:9050")),
        )
    }
}
