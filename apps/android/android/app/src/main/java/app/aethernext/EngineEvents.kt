package app.aethernext

import kotlin.math.roundToInt

/**
 * Official `CluvexStudio/Aether` stdout/stderr log & stats parser.
 */
internal sealed class EngineEvent {
    data class EndpointSelected(val addr: String, val rttMs: Int? = null) : EngineEvent()
    data object SocksReady : EngineEvent()
    data object TunnelReady : EngineEvent()
    data class ExitInfo(val description: String) : EngineEvent()
    data class StatsSample(val upBytes: Long, val downBytes: Long, val uptimeSecs: Long) : EngineEvent()
    data class ErrorLine(val message: String) : EngineEvent()

    companion object {
        private val BYTE_SIZE_RE = Regex("^([0-9]+(?:\\.[0-9]+)?)\\s+([A-Za-z]+)$")

        private fun parseByteSize(raw: String): Long? {
            val m = BYTE_SIZE_RE.matchEntire(raw.trim()) ?: return null
            val num = m.groupValues[1].toDoubleOrNull() ?: return null
            val mult = when (m.groupValues[2]) {
                "B" -> 1.0
                "KiB" -> 1024.0
                "MiB" -> 1024.0 * 1024.0
                "GiB" -> 1024.0 * 1024.0 * 1024.0
                "TiB" -> 1024.0 * 1024.0 * 1024.0 * 1024.0
                else -> return null
            }
            return (num * mult).coerceAtLeast(0.0).toLong()
        }

        private fun parseUptimeSecs(raw: String): Long? {
            val trimmed = raw.trim()
            val dIdx = trimmed.indexOf("d ")
            val (days, clock) = if (dIdx >= 0) {
                val d = trimmed.substring(0, dIdx).trim().toLongOrNull() ?: return null
                d to trimmed.substring(dIdx + 2).trim()
            } else {
                0L to trimmed
            }
            val parts = clock.split(':')
            if (parts.size != 3) return null
            val h = parts[0].toLongOrNull() ?: return null
            val m = parts[1].toLongOrNull() ?: return null
            val s = parts[2].toLongOrNull() ?: return null
            return days * 86_400L + h * 3600L + m * 60L + s
        }

        fun parseDurationMs(raw: String): Int? {
            val s = raw.trim().trimEnd(')')
            return when {
                s.endsWith("ms") -> s.removeSuffix("ms").trim().toDoubleOrNull()?.roundToInt()?.coerceAtLeast(1)
                s.endsWith("µs") -> s.removeSuffix("µs").trim().toDoubleOrNull()?.div(1000.0)?.roundToInt()?.coerceAtLeast(1)
                s.endsWith("us") -> s.removeSuffix("us").trim().toDoubleOrNull()?.div(1000.0)?.roundToInt()?.coerceAtLeast(1)
                s.endsWith("s") -> s.removeSuffix("s").trim().toDoubleOrNull()?.times(1000.0)?.roundToInt()?.coerceAtLeast(1)
                else -> null
            }
        }

        fun parseStats(line: String): StatsSample? {
            val marker = "[=] up "
            val idx = line.indexOf(marker)
            if (idx < 0) return null
            val body = line.substring(idx + marker.length)
            val downIdx = body.indexOf(" down ")
            if (downIdx < 0) return null
            val upPart = body.substring(0, downIdx)
            val afterDown = body.substring(downIdx + " down ".length)
            val upIdx = afterDown.indexOf(" uptime ")
            if (upIdx < 0) return null
            val downPart = afterDown.substring(0, upIdx)
            val uptimePart = afterDown.substring(upIdx + " uptime ".length)
            val upBytes = parseByteSize(upPart) ?: return null
            val downBytes = parseByteSize(downPart) ?: return null
            val uptimeSecs = parseUptimeSecs(uptimePart) ?: return null
            return StatsSample(upBytes, downBytes, uptimeSecs)
        }

        fun parseEndpoint(line: String): EndpointSelected? {
            for (prefix in listOf("[+] selected MASQUE gateway ", "[+] selected WireGuard endpoint ")) {
                val idx = line.indexOf(prefix)
                if (idx >= 0) {
                    val rest = line.substring(idx + prefix.length)
                    val rttIdx = rest.indexOf(" (rtt ")
                    return if (rttIdx >= 0) {
                        val addr = rest.substring(0, rttIdx).trim()
                        val rttRaw = rest.substring(rttIdx + " (rtt ".length).substringBefore(')')
                        EndpointSelected(addr, parseDurationMs(rttRaw))
                    } else {
                        val addr = rest.trim().split(Regex("\\s+")).firstOrNull().orEmpty()
                        if (addr.isNotEmpty()) EndpointSelected(addr, null) else null
                    }
                }
            }
            for (prefix in listOf("[+] using cloudflare edge ", "[+] using forced peer ")) {
                val idx = line.indexOf(prefix)
                if (idx >= 0) {
                    val addr = line.substring(idx + prefix.length).trim().split(Regex("\\s+")).firstOrNull().orEmpty()
                    if (addr.isNotEmpty()) return EndpointSelected(addr, null)
                }
            }
            return null
        }

        fun parseExitInfo(line: String): ExitInfo? {
            val plusIdx = line.indexOf("[+] ")
            if (plusIdx < 0) return null
            val afterPlus = line.substring(plusIdx + 4)
            val exitIdx = afterPlus.indexOf(" exit: ")
            if (exitIdx <= 0) return null
            val desc = afterPlus.substring(exitIdx + " exit: ".length).trim()
            return if (desc.isNotEmpty()) ExitInfo(desc) else null
        }

        fun isTunnelReady(line: String, protocol: String): Boolean {
            val lower = line.lowercase()
            if (
                lower.contains("masque tunnel validated") ||
                lower.contains("[h2] tunnel validated") ||
                lower.contains("wireguard tunnel validated") ||
                lower.contains("[+] gool ready:") ||
                lower.contains("[+] masque-in-masque ready:")
            ) {
                return true
            }
            return when (protocol.lowercase().trim()) {
                "tor-only" -> lower.contains("[+] tor is ready;")
                "psiphon-only" -> lower.contains("[+] psiphon is ready;")
                else -> false
            }
        }

        fun parse(line: String, protocol: String = "masque"): EngineEvent? {
            if (line.startsWith("Error: ")) {
                val msg = line.removePrefix("Error: ").trim()
                if (msg.isNotEmpty()) return ErrorLine(msg)
            }
            parseStats(line)?.let { return it }
            if (line.lowercase().contains("socks5 server listening on ")) {
                return SocksReady
            }
            if (isTunnelReady(line, protocol)) {
                return TunnelReady
            }
            parseEndpoint(line)?.let { return it }
            parseExitInfo(line)?.let { return it }
            return null
        }
    }
}
