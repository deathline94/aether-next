package app.aethernext

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Official `CluvexStudio/Aether` v2.5.0 stdout/stderr log & stats parser tests.
 */
class EngineEventsTest {

    @Test
    fun plainInformationalLinesReturnNull() {
        assertNull(EngineEvent.parse("[*] starting masque mode"))
        assertNull(EngineEvent.parse("[+] handshake successful"))
    }

    @Test
    fun parsesSocksReadyAndTunnelValidationAcrossProtocols() {
        assertEquals(
            EngineEvent.SocksReady,
            EngineEvent.parse("[2026-01-01T00:00:00Z INFO aether] [+] socks5 server listening on 127.0.0.1:1819"),
        )
        assertEquals(EngineEvent.TunnelReady, EngineEvent.parse("[+] masque tunnel validated"))
        assertEquals(EngineEvent.TunnelReady, EngineEvent.parse("[h2] tunnel validated"))
        assertEquals(EngineEvent.TunnelReady, EngineEvent.parse("[+] wireguard tunnel validated"))
        assertEquals(EngineEvent.TunnelReady, EngineEvent.parse("[+] gool ready: inner wg"))
        assertEquals(EngineEvent.TunnelReady, EngineEvent.parse("[+] masque-in-masque ready: chain"))
        assertEquals(EngineEvent.TunnelReady, EngineEvent.parse("[+] tor is ready; bootstrapped 100%", "tor-only"))
        assertEquals(EngineEvent.TunnelReady, EngineEvent.parse("[+] psiphon is ready; tunnel up", "psiphon-only"))
        // tor/psiphon readiness line alone does not validate a primary masque tunnel
        assertNull(EngineEvent.parse("[+] tor is ready; bootstrapped 100%", "masque"))
    }

    @Test
    fun parsesSelectedEndpointsAndRttDurations() {
        assertEquals(
            EngineEvent.EndpointSelected("162.159.198.1:443", 43),
            EngineEvent.parse("[+] selected MASQUE gateway 162.159.198.1:443 (rtt 42.6ms)"),
        )
        assertEquals(
            EngineEvent.EndpointSelected("162.159.192.1:2408", 1200),
            EngineEvent.parse("[+] selected WireGuard endpoint 162.159.192.1:2408 (rtt 1.2s)"),
        )
        assertEquals(
            EngineEvent.EndpointSelected("104.16.132.229:443", null),
            EngineEvent.parse("[+] using cloudflare edge 104.16.132.229:443"),
        )
        assertEquals(
            EngineEvent.EndpointSelected("162.159.192.5:2408", null),
            EngineEvent.parse("[+] using forced peer 162.159.192.5:2408"),
        )
    }

    @Test
    fun parsesStatsSamplesAndExitLocation() {
        assertEquals(
            EngineEvent.StatsSample(upBytes = 1024L, downBytes = 2L * 1024L * 1024L, uptimeSecs = 3665L),
            EngineEvent.parse("[=] up 1.0 KiB down 2.00 MiB uptime 01:01:05"),
        )
        assertEquals(
            EngineEvent.StatsSample(upBytes = 500L, downBytes = 2048L, uptimeSecs = 90061L),
            EngineEvent.parse("[=] up 500 B down 2.0 KiB uptime 1d 01:01:01"),
        )
        assertEquals(
            EngineEvent.ExitInfo("104.28.1.1 (DE / Frankfurt)"),
            EngineEvent.parse("[+] masque exit: 104.28.1.1 (DE / Frankfurt)"),
        )
        val err = EngineEvent.parse("Error: handshake timed out")
        assertTrue(err is EngineEvent.ErrorLine)
        assertEquals("handshake timed out", (err as EngineEvent.ErrorLine).message)
    }
}
