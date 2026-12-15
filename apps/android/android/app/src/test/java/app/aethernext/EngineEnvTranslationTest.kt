package app.aethernext

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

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
}
