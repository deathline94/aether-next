package app.aethernext

import android.content.Context
import android.content.ContextWrapper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class TestableEngineRunner(
    context: Context,
    private val fakeBinary: File,
    onLine: (String) -> Unit = {},
    onExit: (Int?) -> Unit = {},
    launcher: ProcessLauncher,
) : EngineRunner(context, onLine, onExit, launcher) {
    override fun resolveEngine(): File = fakeBinary
    override fun configureProcessEnvironment(settings: Settings, binary: File): Map<String, String> {
        return mapOf("TEST_ENV" to "1")
    }
}

class EngineRunnerTest {

    private val dummyContext: Context = ContextWrapper(null)
    private val fakeBinary = File("fake_binary")

    @Test
    fun parseVersionOutputExtractsCoreVersion() {
        assertEquals("2.5.0", EngineRunner.parseVersionOutput("aether 2.5.0\n"))
        assertEquals("2.5.1", EngineRunner.parseVersionOutput("v2.5.1"))
        assertNull(EngineRunner.parseVersionOutput("no version here"))
    }

    @Test
    fun supervisorStateTracksTheRealLifecycle() {
        val runner = TestableEngineRunner(
            dummyContext,
            fakeBinary,
            launcher = FakeProcessLauncher(nextProcess = FakeProcess(ProcessExitBehavior.UNKILLABLE)),
        )

        assertEquals(SupervisorState.IDLE, runner.getState())
        assertNull(runner.start(Settings()))
        assertEquals(SupervisorState.CONNECTING, runner.getState())

        runner.setConnected()
        assertEquals(SupervisorState.CONNECTED, runner.getState())

        val idle = TestableEngineRunner(
            dummyContext,
            fakeBinary,
            launcher = FakeProcessLauncher(nextProcess = FakeProcess(ProcessExitBehavior.UNKILLABLE)),
        )
        idle.setConnected()
        assertEquals(SupervisorState.IDLE, idle.getState())
    }

    @Test
    fun engineEnvMapsOfficialCoreVariables() {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "env_${System.nanoTime()}").apply { mkdirs() }
        try {
            val runner = TestableEngineRunner(
                FakeSessionContext(tempDir),
                fakeBinary,
                launcher = FakeProcessLauncher(nextProcess = FakeProcess(ProcessExitBehavior.GRACEFUL)),
            )
            val env = runner.engineEnv(
                settings = Settings(
                    protocol = "gool-classic",
                    transport = "h2",
                    httpProxyEnabled = true,
                    fragment = true,
                    fragmentSize = "10-20",
                    torMode = "chain",
                    team = "acme",
                    gateway = true,
                ),
                configDir = "/tmp/cfg",
                homeDir = "/tmp/home",
                tmpDir = "/tmp/tmp",
                nativeLibDir = "/data/app/lib/arm64",
            )
            assertEquals("127.0.0.1:1820", env["AETHER_HTTP_PROXY"])
            assertEquals("gool", env["AETHER_PROTOCOL"])
            assertEquals("classic", env["AETHER_GOOL_MODE"])
            assertEquals("1", env["AETHER_MASQUE_HTTP2"])
            assertEquals("10-20", env["AETHER_MASQUE_H2_FRAGMENT_SIZE"])
            assertEquals("chain", env["AETHER_TOR"])
            assertEquals("acme", env["AETHER_TEAM"])
            assertEquals("1", env["AETHER_GATEWAY"])
            assertEquals("/data/app/lib/arm64", env["AETHER_NATIVE_LIB_DIR"])
            assertEquals("1", env["AETHER_STATS"])

            val torOnlyEnv = runner.engineEnv(
                settings = Settings(protocol = "tor-only", httpProxyEnabled = true, httpPort = 2820),
                configDir = "/tmp/cfg",
                homeDir = "/tmp/home",
                tmpDir = "/tmp/tmp",
                nativeLibDir = "",
            )
            assertEquals("only", torOnlyEnv["AETHER_TOR"])
            assertEquals("127.0.0.1:2820", torOnlyEnv["AETHER_TOR_HTTP"])

            val psiphonOnlyEnv = runner.engineEnv(
                settings = Settings(protocol = "psiphon-only", httpProxyEnabled = true, httpPort = 2821),
                configDir = "/tmp/cfg",
                homeDir = "/tmp/home",
                tmpDir = "/tmp/tmp",
                nativeLibDir = "",
            )
            assertEquals("only", psiphonOnlyEnv["AETHER_PSIPHON"])
            assertEquals("127.0.0.1:2821", psiphonOnlyEnv["AETHER_PSIPHON_HTTP"])
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun generationAdvancesWithRealStartsAndStops() {
        val runner = TestableEngineRunner(
            dummyContext,
            fakeBinary,
            launcher = FakeProcessLauncher(nextProcess = FakeProcess(ProcessExitBehavior.GRACEFUL)),
        )
        val before = runner.getGeneration()

        assertNull(runner.start(Settings()))
        assertTrue("start() takes a generation", runner.getGeneration() > before)
        val started = runner.getGeneration()

        assertTrue(runner.stopAndWait(1000))
        assertTrue("stop() takes another", runner.getGeneration() > started)
    }

    @Test
    fun singleInstanceMutualExclusionUnderConcurrency() {
        val launcher = FakeProcessLauncher(nextProcess = FakeProcess(ProcessExitBehavior.UNKILLABLE))
        val runner = TestableEngineRunner(dummyContext, fakeBinary, launcher = launcher)
        val threads = 16
        val accepted = AtomicInteger(0)
        val rejected = AtomicInteger(0)
        val done = CountDownLatch(threads)

        repeat(threads) {
            Thread {
                try {
                    val err = runner.start(Settings())
                    if (err == null) accepted.incrementAndGet() else rejected.incrementAndGet()
                } finally {
                    done.countDown()
                }
            }.start()
        }
        assertTrue("the contenders deadlocked", done.await(10, TimeUnit.SECONDS))

        assertEquals("exactly one launch may reach the launcher", 1, launcher.launchCount)
        assertEquals(1, accepted.get())
        assertEquals(threads - 1, rejected.get())
        assertEquals("Aether is already running", runner.start(Settings()))
    }

    @Test
    fun testStopAndWaitBarrierOnIdle() {
        val launcher = FakeProcessLauncher()
        val runner = TestableEngineRunner(dummyContext, fakeBinary, launcher = launcher)

        assertEquals(SupervisorState.IDLE, runner.getState())
        assertFalse(runner.isRunning())

        val stopped = runner.stopAndWait(1000)
        assertTrue(stopped)
        assertEquals(SupervisorState.IDLE, runner.getState())
        assertFalse(runner.isRunning())
    }

    @Test
    fun testStartAndGracefulTermination() {
        val fakeProc = FakeProcess(ProcessExitBehavior.GRACEFUL)
        val launcher = FakeProcessLauncher(nextProcess = fakeProc)
        val runner = TestableEngineRunner(dummyContext, fakeBinary, launcher = launcher)

        val err = runner.start(Settings())
        assertNull("start should succeed with null error", err)
        assertTrue(runner.isRunning())

        val stopped = runner.stopAndWait(2000)
        assertTrue("stopAndWait should return true on graceful exit", stopped)
        assertFalse(runner.isRunning())
        assertEquals(SupervisorState.IDLE, runner.getState())
    }

    @Test
    fun testStartAndForcedTermination() {
        val fakeProc = FakeProcess(ProcessExitBehavior.FORCED_ON_DESTROY_FORCIBLY)
        val launcher = FakeProcessLauncher(nextProcess = fakeProc)
        val runner = TestableEngineRunner(dummyContext, fakeBinary, launcher = launcher)

        val err = runner.start(Settings())
        assertNull(err)
        assertTrue(runner.isRunning())

        val stopped = runner.stopAndWait(2000)
        assertTrue("stopAndWait should return true when destroyForcibly kills process", stopped)
        assertTrue("destroyForcibly must have been called", fakeProc.destroyForciblyCalled.get())
        assertFalse(runner.isRunning())
        assertEquals(SupervisorState.IDLE, runner.getState())
    }

    @Test
    fun testUnkillableProcessRetainsStoppingStateAndBlocksNewLaunches() {
        val fakeProc = FakeProcess(ProcessExitBehavior.UNKILLABLE)
        val launcher = FakeProcessLauncher(nextProcess = FakeProcess(ProcessExitBehavior.UNKILLABLE).let { fakeProc })
        val runner = TestableEngineRunner(dummyContext, fakeBinary, launcher = launcher)

        val err = runner.start(Settings())
        assertNull(err)
        assertTrue(runner.isRunning())

        val stopped = runner.stopAndWait(500)
        assertFalse("stopAndWait must return false for unkillable process", stopped)
        assertTrue("runner must remain in running state", runner.isRunning())
        assertEquals("supervisor state must remain STOPPING", SupervisorState.STOPPING, runner.getState())

        val secondStart = runner.start(Settings())
        assertEquals("Aether is already running", secondStart)
    }

    @Test
    fun quarantineLegacyEncryptedConfigsMovesEncryptedTomlAndKeepsPlainFiles() {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "quarantine_${System.nanoTime()}").apply { mkdirs() }
        try {
            val encrypted = "AETHERCFG2\n".toByteArray(Charsets.US_ASCII) + byteArrayOf(0x01, 0xFE.toByte(), 0xFF.toByte())
            val targets = listOf(
                "aether.toml",
                "aether-secondary.toml",
                "aether-masque.toml",
                "aether-masque-secondary.toml",
            )
            targets.forEach { File(tempDir, it).writeBytes(encrypted) }
            File(tempDir, "aether.toml.legacy-encrypted.bak").writeBytes("stale".toByteArray())

            File(tempDir, "aether.lastconn.toml").writeText("[h2]\npeer = \"1.2.3.4:443\"\n")
            File(tempDir, "settings.json").writeText("{\"protocol\":\"masque\"}")
            File(tempDir, "keystore-wrapped.bin").writeBytes(byteArrayOf(0x00, 0xFE.toByte(), 0xFF.toByte()))

            val migrated = EngineRunner.quarantineLegacyEncryptedConfigs(tempDir)
            assertEquals(
                listOf(
                    "aether-masque-secondary.toml",
                    "aether-masque.toml",
                    "aether-secondary.toml",
                    "aether.toml",
                ),
                migrated,
            )
            migrated.forEach { name ->
                assertFalse("$name should be quarantined", File(tempDir, name).exists())
                assertTrue(
                    "backup content should match for $name",
                    File(tempDir, "$name.legacy-encrypted.bak").readBytes().contentEquals(encrypted),
                )
            }

            assertTrue(File(tempDir, "aether.lastconn.toml").isFile)
            assertTrue(File(tempDir, "settings.json").isFile)
            assertTrue(File(tempDir, "keystore-wrapped.bin").isFile)

            File(tempDir, "aether.toml").writeText("device_id = \"fresh\"\n")
            assertTrue(EngineRunner.quarantineLegacyEncryptedConfigs(tempDir).isEmpty())
            assertTrue(File(tempDir, "aether.toml").isFile)
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
