package app.aethernext

import android.content.Context
import android.content.ContextWrapper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Settings-to-official-core token translators (`CluvexStudio/Aether` v2.5.0).
 */
class EngineEnvTranslationTest {

    @Test
    fun everyProtocolTheSettingsUiOffersReachesTheEngineWithItsMeaning() {
        assertEquals("masque", EngineRunner.protocolEnv("masque"))
        assertEquals("masque", EngineRunner.protocolEnv("masque-h2"))
        assertEquals("masque", EngineRunner.protocolEnv("MASQUE-H3"))
        assertEquals("wg", EngineRunner.protocolEnv("wireguard"))
        assertEquals("wg", EngineRunner.protocolEnv(" WG "))
        assertEquals("gool", EngineRunner.protocolEnv("gool"))
        assertEquals("gool-classic", EngineRunner.protocolEnv("gool-classic"))
        assertEquals("mim", EngineRunner.protocolEnv("mim"))
        assertEquals("tor-only", EngineRunner.protocolEnv("tor-only"))
        assertEquals("psiphon-only", EngineRunner.protocolEnv("psiphon-only"))
    }

    @Test
    fun anUnknownProtocolIsRefusedAndSaysWhatItWanted() {
        for (bad in listOf("wiregrd", "proxifier", "masque-h9", "")) {
            val thrown = runCatching { EngineRunner.protocolEnv(bad) }.exceptionOrNull()
            assertTrue("$bad must not be guessed: got $thrown", thrown is IllegalArgumentException)
            val message = thrown!!.message.orEmpty()
            assertTrue("the refusal must name the accepted set, got: $message", message.contains("masque|"))
        }
    }

    @Test
    fun anUnknownNoiseProfileIsRefusedToo() {
        val thrown = runCatching { EngineRunner.noizeEnv("definitely-not-a-profile") }.exceptionOrNull()
        assertTrue(
            "a noise profile with no engine equivalent must not pass through",
            thrown is IllegalArgumentException,
        )
    }

    @Test
    fun canonicalAndLegacyNoiseProfilesMapToOfficialCoreNames() {
        assertEquals("off", EngineRunner.noizeEnv("off"))
        assertEquals("off", EngineRunner.noizeEnv("none"))
        assertEquals("light", EngineRunner.noizeEnv("light"))
        assertEquals("firewall", EngineRunner.noizeEnv("firewall"))
        assertEquals("balanced", EngineRunner.noizeEnv("balanced"))
        assertEquals("gfw", EngineRunner.noizeEnv("gfw"))
        assertEquals("aggressive", EngineRunner.noizeEnv("aggressive"))
        assertEquals("aggressive", EngineRunner.noizeEnv("heavy"))
        assertEquals("aggressive", EngineRunner.noizeEnv("max"))
        assertEquals("gfw", EngineRunner.noizeEnv("high"))
        assertEquals("firewall", EngineRunner.noizeEnv("medium"))
    }

    @Test
    fun bypassLanWritesPrivateAndLocalDirectRulesAndControlsRoutesEnv() {
        val tempDir = Files.createTempDirectory("aether-routes-env-test").toFile()
        try {
            val fakeContext = object : ContextWrapper(null as Context?) {
                override fun getFilesDir(): File = tempDir
            }
            val runner = EngineRunner(fakeContext, {}, {})
            val withLan = Settings(bypassLan = true, routeDirect = "PRIVATE, local, nas.home")
            runner.writeAuxFiles(tempDir, withLan)
            assertEquals("[direct]\nprivate\nlocal\nnas.home\n", File(tempDir, "routes.txt").readText())

            val envOn = runner.engineEnv(withLan, tempDir.absolutePath, tempDir.absolutePath, tempDir.absolutePath, "")
            assertTrue(envOn.containsKey("AETHER_ROUTES_FILE"))

            val withoutLan = Settings(bypassLan = false, routeBlock = "", routeDirect = "")
            val envOff = runner.engineEnv(withoutLan, tempDir.absolutePath, tempDir.absolutePath, tempDir.absolutePath, "")
            assertFalse(envOff.containsKey("AETHER_ROUTES_FILE"))
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
