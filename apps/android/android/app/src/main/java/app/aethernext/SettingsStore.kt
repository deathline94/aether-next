package app.aethernext

import android.content.Context
import org.json.JSONException
import org.json.JSONObject

data class Settings(
    // Protocol & Discovery
    var protocol: String = "masque",
    var transport: String = "h3",
    var scanMode: String = "balanced",
    var ipVersion: String = "v4",
    var quickReconnect: Boolean = true,

    // Peers
    var peer: String = "",
    var h2Peer: String = "",
    var wgPeer: String = "",
    var goolPeer: String = "",
    var wiwOuter: String = "",
    var wiwInner: String = "",
    var mimOuter: String = "",
    var mimInner: String = "",

    // Foreign exit & NAT64
    var handshakeVia: String = "",
    var nat64: String = "auto",
    var exitLoc: String = "",
    var exitLocSecs: Int = 60,

    // Anti-DPI & Obfuscation
    var noize: String = "firewall",
    var opener: String = "auto",
    var noQuicV2: Boolean = false,
    var fragment: Boolean = false,
    var fragmentSize: String = "8-16",
    var fragmentDelay: String = "2-10",
    var masqueSni: String = "auto",

    // ECH & TLS
    var ech: String = "",
    var echDns: String = "",
    var echDomain: String = "",
    var tlsVerify: Boolean = false,
    var insecure: Boolean = false,
    var tlsCiphers: String = "",
    var tls13Ciphers: String = "",
    var tlsGroups: String = "",
    var tlsKeyShares: String = "",
    var tlsSigalgs: String = "",
    var tlsCertCompression: String = "",
    var tlsAlps: String = "",
    var tlsTrustAnchors: String = "",
    var tlsServerPadding: Int? = null,
    var disableGrease: Boolean = false,
    var enableGreaseSigalgs: Boolean = false,
    var enableEchGrease: Boolean = false,
    var disableOcspStapling: Boolean = false,
    var disableSct: Boolean = false,
    var disableSessionTicket: Boolean = false,
    var disableExtensionPermutation: Boolean = false,

    // Tor
    var torMode: String = "off",
    var torBindPort: Int = 1821,
    var torHttpPort: Int? = null,
    var torBridges: String = "auto",
    var torCustomBridges: String = "",
    var torRelays: String = "auto",
    var torRelayPorts: String = "web",

    // Psiphon
    var psiphonMode: String = "off",
    var psiphonBindPort: Int = 1822,
    var psiphonHttpPort: Int? = null,
    var psiphonRegion: String = "",
    var psiphonTransport: String = "auto",
    var psiphonCdnIps: String = "",
    var psiphonCdnSni: String = "",
    var psiphonCdnSets: String = "",
    var psiphonConfigPath: String = "",
    var psiphonServerEntriesPath: String = "",

    // Routing rules & Upstream
    var routeBlock: String = "",
    var routeDirect: String = "",
    var routeSniff: Boolean = true,
    var bypassLan: Boolean = true,
    var upstream: String = "",

    // Zero Trust & WARP API
    var team: String = "",
    var accessEmail: String = "",
    var accessToken: String = "",
    var accessClientId: String = "",
    var accessClientSecret: String = "",
    var gateway: Boolean = false,
    var apiAddress: String = "",
    var apiHost: String = "",
    var apiSni: String = "",

    // Local listeners & Engine tuning
    var routingMode: String = "tun",
    var bindHost: String = "127.0.0.1",
    var socksPort: Int = 1819,
    var httpProxyEnabled: Boolean = true,
    var httpPort: Int = 1820,
    var dns: String = "1.1.1.1,1.0.0.1",
    var keepaliveSecs: Int = 5,
    var noProfileRetry: Boolean = false,
    var noDataCheck: Boolean = false,
    var validateSecs: Int = 10,
    var startupSecs: Int = 30,
    var reconnectSecs: Int = 2,
    var perfProfile: String = "auto",
    var logLevel: String = "info",

    // Android shell
    var launchAtLogin: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("protocol", protocol)
        put("transport", transport)
        put("scanMode", scanMode)
        put("ipVersion", ipVersion)
        put("quickReconnect", quickReconnect)

        put("peer", peer)
        put("h2Peer", h2Peer)
        put("wgPeer", wgPeer)
        put("goolPeer", goolPeer)
        put("wiwOuter", wiwOuter)
        put("wiwInner", wiwInner)
        put("mimOuter", mimOuter)
        put("mimInner", mimInner)

        put("handshakeVia", handshakeVia)
        put("nat64", nat64)
        put("exitLoc", exitLoc)
        put("exitLocSecs", exitLocSecs)

        put("noize", noize)
        put("opener", opener)
        put("noQuicV2", noQuicV2)
        put("fragment", fragment)
        put("fragmentSize", fragmentSize)
        put("fragmentDelay", fragmentDelay)
        put("masqueSni", masqueSni)

        put("ech", ech)
        put("echDns", echDns)
        put("echDomain", echDomain)
        put("tlsVerify", tlsVerify)
        put("insecure", insecure)
        put("tlsCiphers", tlsCiphers)
        put("tls13Ciphers", tls13Ciphers)
        put("tlsGroups", tlsGroups)
        put("tlsKeyShares", tlsKeyShares)
        put("tlsSigalgs", tlsSigalgs)
        put("tlsCertCompression", tlsCertCompression)
        put("tlsAlps", tlsAlps)
        put("tlsTrustAnchors", tlsTrustAnchors)
        put("tlsServerPadding", tlsServerPadding ?: JSONObject.NULL)
        put("disableGrease", disableGrease)
        put("enableGreaseSigalgs", enableGreaseSigalgs)
        put("enableEchGrease", enableEchGrease)
        put("disableOcspStapling", disableOcspStapling)
        put("disableSct", disableSct)
        put("disableSessionTicket", disableSessionTicket)
        put("disableExtensionPermutation", disableExtensionPermutation)

        put("torMode", torMode)
        put("torBindPort", torBindPort)
        put("torHttpPort", torHttpPort ?: JSONObject.NULL)
        put("torBridges", torBridges)
        put("torCustomBridges", torCustomBridges)
        put("torRelays", torRelays)
        put("torRelayPorts", torRelayPorts)

        put("psiphonMode", psiphonMode)
        put("psiphonBindPort", psiphonBindPort)
        put("psiphonHttpPort", psiphonHttpPort ?: JSONObject.NULL)
        put("psiphonRegion", psiphonRegion)
        put("psiphonTransport", psiphonTransport)
        put("psiphonCdnIps", psiphonCdnIps)
        put("psiphonCdnSni", psiphonCdnSni)
        put("psiphonCdnSets", psiphonCdnSets)
        put("psiphonConfigPath", psiphonConfigPath)
        put("psiphonServerEntriesPath", psiphonServerEntriesPath)

        put("routeBlock", routeBlock)
        put("routeDirect", routeDirect)
        put("routeSniff", routeSniff)
        put("bypassLan", bypassLan)
        put("upstream", upstream)

        put("team", team)
        put("accessEmail", accessEmail)
        put("accessToken", accessToken)
        put("accessClientId", accessClientId)
        put("accessClientSecret", accessClientSecret)
        put("gateway", gateway)
        put("apiAddress", apiAddress)
        put("apiHost", apiHost)
        put("apiSni", apiSni)

        put("routingMode", routingMode)
        put("bindHost", bindHost)
        put("socksPort", socksPort)
        put("httpProxyEnabled", httpProxyEnabled)
        put("httpPort", httpPort)
        put("dns", dns)
        put("keepaliveSecs", keepaliveSecs)
        put("noProfileRetry", noProfileRetry)
        put("noDataCheck", noDataCheck)
        put("validateSecs", validateSecs)
        put("startupSecs", startupSecs)
        put("reconnectSecs", reconnectSecs)
        put("perfProfile", perfProfile)
        put("logLevel", logLevel)
        put("launchAtLogin", launchAtLogin)
    }

    companion object {
        private fun optIntNullable(o: JSONObject, key: String): Int? {
            if (!o.has(key) || o.isNull(key)) return null
            val v = o.optInt(key, -1)
            return if (v >= 0) v else null
        }

        internal fun migrateLegacyProtocol(raw: String): String = when (raw.trim().lowercase()) {
            "wireguard", "warp" -> "wg"
            "wiw", "warp-in-warp" -> "gool"
            else -> raw.trim().lowercase()
        }

        internal fun migrateLegacyScanMode(raw: String): String = when (raw.trim().lowercase()) {
            "fast" -> "turbo"
            "auto" -> "balanced"
            "deep" -> "thorough"
            "stealth", "quiet", "proven" -> "verified"
            "verify" -> "ironclad"
            else -> raw.trim().lowercase()
        }

        internal fun migrateLegacyNoize(raw: String): String = when (raw.trim().lowercase()) {
            "none" -> "off"
            "low" -> "light"
            "default", "medium" -> "firewall"
            "high" -> "gfw"
            "heavy", "max", "custom" -> "aggressive"
            else -> raw.trim().lowercase()
        }

        internal fun migrateLegacyIp(raw: String): String = when (raw.trim().lowercase()) {
            "dual", "all" -> "both"
            "auto", "4", "ipv4" -> "v4"
            "6", "ipv6" -> "v6"
            else -> raw.trim().lowercase()
        }

        fun fromJson(o: JSONObject, migrateLegacy: Boolean = false): Settings {
            val rawProto = o.optString("protocol", "masque")
            val rawScan = o.optString("scanMode", "balanced")
            val rawNoize = o.optString("noize", "firewall")
            val rawIp = o.optString("ipVersion", "v4")
            return Settings(
                protocol = if (migrateLegacy) migrateLegacyProtocol(rawProto) else rawProto,
                transport = o.optString("transport", "h3").let { if (migrateLegacy && it == "auto") "h3" else it },
                scanMode = if (migrateLegacy) migrateLegacyScanMode(rawScan) else rawScan,
                ipVersion = if (migrateLegacy) migrateLegacyIp(rawIp) else rawIp,
                quickReconnect = o.optBoolean("quickReconnect", true),

                peer = o.optString("peer", ""),
                h2Peer = o.optString("h2Peer", ""),
                wgPeer = o.optString("wgPeer", ""),
                goolPeer = o.optString("goolPeer", ""),
                wiwOuter = o.optString("wiwOuter", ""),
                wiwInner = o.optString("wiwInner", ""),
                mimOuter = o.optString("mimOuter", ""),
                mimInner = o.optString("mimInner", ""),

                handshakeVia = o.optString("handshakeVia", ""),
                nat64 = o.optString("nat64", "auto"),
                exitLoc = o.optString("exitLoc", ""),
                exitLocSecs = o.optInt("exitLocSecs", 60),

                noize = if (migrateLegacy) migrateLegacyNoize(rawNoize) else rawNoize,
                opener = o.optString("opener", "auto"),
                noQuicV2 = o.optBoolean("noQuicV2", false),
                fragment = o.optBoolean("fragment", false),
                fragmentSize = o.optString("fragmentSize", "8-16"),
                fragmentDelay = o.optString("fragmentDelay", "2-10"),
                masqueSni = o.optString("masqueSni", "auto"),

                ech = o.optString("ech", ""),
                echDns = o.optString("echDns", ""),
                echDomain = o.optString("echDomain", ""),
                tlsVerify = o.optBoolean("tlsVerify", false),
                insecure = o.optBoolean("insecure", false),
                tlsCiphers = o.optString("tlsCiphers", ""),
                tls13Ciphers = o.optString("tls13Ciphers", ""),
                tlsGroups = o.optString("tlsGroups", ""),
                tlsKeyShares = o.optString("tlsKeyShares", ""),
                tlsSigalgs = o.optString("tlsSigalgs", ""),
                tlsCertCompression = o.optString("tlsCertCompression", ""),
                tlsAlps = o.optString("tlsAlps", ""),
                tlsTrustAnchors = o.optString("tlsTrustAnchors", ""),
                tlsServerPadding = optIntNullable(o, "tlsServerPadding"),
                disableGrease = o.optBoolean("disableGrease", false),
                enableGreaseSigalgs = o.optBoolean("enableGreaseSigalgs", false),
                enableEchGrease = o.optBoolean("enableEchGrease", false),
                disableOcspStapling = o.optBoolean("disableOcspStapling", false),
                disableSct = o.optBoolean("disableSct", false),
                disableSessionTicket = o.optBoolean("disableSessionTicket", false),
                disableExtensionPermutation = o.optBoolean("disableExtensionPermutation", false),

                torMode = o.optString("torMode", "off"),
                torBindPort = o.optInt("torBindPort", 1821),
                torHttpPort = optIntNullable(o, "torHttpPort"),
                torBridges = o.optString("torBridges", "auto"),
                torCustomBridges = o.optString("torCustomBridges", ""),
                torRelays = o.optString("torRelays", "auto"),
                torRelayPorts = o.optString("torRelayPorts", "web"),

                psiphonMode = o.optString("psiphonMode", "off"),
                psiphonBindPort = o.optInt("psiphonBindPort", 1822),
                psiphonHttpPort = optIntNullable(o, "psiphonHttpPort"),
                psiphonRegion = o.optString("psiphonRegion", ""),
                psiphonTransport = o.optString("psiphonTransport", "auto"),
                psiphonCdnIps = o.optString("psiphonCdnIps", ""),
                psiphonCdnSni = o.optString("psiphonCdnSni", ""),
                psiphonCdnSets = o.optString("psiphonCdnSets", ""),
                psiphonConfigPath = o.optString("psiphonConfigPath", ""),
                psiphonServerEntriesPath = o.optString("psiphonServerEntriesPath", ""),

                routeBlock = o.optString("routeBlock", ""),
                routeDirect = o.optString("routeDirect", ""),
                routeSniff = o.optBoolean("routeSniff", true),
                bypassLan = o.optBoolean("bypassLan", true),
                upstream = o.optString("upstream", ""),

                team = o.optString("team", ""),
                accessEmail = o.optString("accessEmail", ""),
                accessToken = o.optString("accessToken", ""),
                accessClientId = o.optString("accessClientId", ""),
                accessClientSecret = o.optString("accessClientSecret", ""),
                gateway = o.optBoolean("gateway", false),
                apiAddress = o.optString("apiAddress", ""),
                apiHost = o.optString("apiHost", ""),
                apiSni = o.optString("apiSni", ""),

                routingMode = o.optString("routingMode", "tun"),
                bindHost = o.optString("bindHost", "127.0.0.1"),
                socksPort = o.optInt("socksPort", 1819),
                httpProxyEnabled = o.optBoolean("httpProxyEnabled", true),
                httpPort = o.optInt("httpPort", 1820),
                dns = o.optString("dns", "1.1.1.1,1.0.0.1"),
                keepaliveSecs = o.optInt("keepaliveSecs", 5),
                noProfileRetry = o.optBoolean("noProfileRetry", false),
                noDataCheck = o.optBoolean("noDataCheck", false),
                validateSecs = o.optInt("validateSecs", 10),
                startupSecs = o.optInt("startupSecs", 30),
                reconnectSecs = o.optInt("reconnectSecs", 2),
                perfProfile = o.optString("perfProfile", "auto"),
                logLevel = o.optString("logLevel", "info"),
                launchAtLogin = o.optBoolean("launchAtLogin", false),
            )
        }
    }
}

data class RuntimeState(
    val status: String = "disconnected",
    val detail: String = "Ready",
    val pid: Int? = null,
    val endpoint: String? = null,
    val handshakeRttMs: Int? = null,
    val exitInfo: String? = null,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("status", status)
        put("detail", detail)
        if (pid != null) put("pid", pid) else put("pid", JSONObject.NULL)
        if (endpoint != null) put("endpoint", endpoint) else put("endpoint", JSONObject.NULL)
        if (handshakeRttMs != null) put("handshakeRttMs", handshakeRttMs) else put("handshakeRttMs", JSONObject.NULL)
        if (exitInfo != null) put("exitInfo", exitInfo) else put("exitInfo", JSONObject.NULL)
        put("settingsError", SettingsHealth.snapshot() ?: JSONObject.NULL)
    }
}

class SettingsStore(context: Context) {
    private val prefs = context.getSharedPreferences("aether_settings", Context.MODE_PRIVATE)

    @Volatile
    private var state: SettingsReadState = SettingsReadState.Missing

    fun load(): Settings {
        val raw = prefs.getString(KEY_BLOB, null)
        val migrationPending = !prefs.getBoolean(KEY_OFFICIAL_V25, false)

        if (raw == null) {
            state = SettingsReadState.Missing
            SettingsHealth.clear()
            if (migrationPending) {
                val fresh = Settings()
                prefs.edit()
                    .putString(KEY_BLOB, fresh.toJson().toString())
                    .putBoolean(KEY_OFFICIAL_V25, true)
                    .apply()
                return fresh
            }
            return Settings()
        }

        val read = parseStored(raw, migrateLegacy = migrationPending)
        if (read is StoredRead.Corrupt) {
            state = SettingsReadState.Corrupt
            quarantine(raw, read)
            SettingsHealth.publish(reason = read.reason, field = read.field, atMs = currentTimeMillis())
            return Settings()
        }

        val settings = (read as StoredRead.Ok).settings
        state = SettingsReadState.Healthy
        recoverQuarantine()
        SettingsHealth.clear()
        if (migrationPending) {
            prefs.edit()
                .putString(KEY_BLOB, settings.toJson().toString())
                .putBoolean(KEY_OFFICIAL_V25, true)
                .apply()
        }
        return settings
    }

    fun save(settings: Settings) {
        if (hasUnresolvedCorruption()) {
            throw SettingRejected(
                "settings",
                "Settings were not saved: the stored settings are corrupt and would be " +
                    "overwritten. Choose Reset settings to accept defaults, or restore the " +
                    "saved file, then save again.",
            )
        }
        SessionController.validateSettings(settings)
        prefs.edit()
            .putString(KEY_BLOB, settings.toJson().toString())
            .putBoolean(KEY_OFFICIAL_V25, true)
            .apply()
    }

    fun hasUnresolvedCorruption(): Boolean =
        prefs.contains(KEY_CORRUPT_RAW) && !prefs.getBoolean(KEY_CORRUPT_ACK, false)

    fun readState(): SettingsReadState = state

    fun settingsAreHealthy(): Boolean = state == SettingsReadState.Healthy

    fun resetCorruptSettings(): Settings {
        prefs.edit().putBoolean(KEY_CORRUPT_ACK, true).apply()
        SettingsHealth.clear()
        val defaults = Settings()
        prefs.edit()
            .putString(KEY_BLOB, defaults.toJson().toString())
            .putBoolean(KEY_OFFICIAL_V25, true)
            .apply()
        state = SettingsReadState.Healthy
        return defaults
    }

    fun quarantinedBlob(): String? = try {
        prefs.getString(KEY_CORRUPT_RAW, null)
    } catch (_: Exception) {
        null
    }

    private fun quarantine(raw: String, read: StoredRead.Corrupt) {
        try {
            prefs.edit()
                .putString(KEY_CORRUPT_RAW, raw)
                .putString(KEY_CORRUPT_REASON, read.reason)
                .putLong(KEY_CORRUPT_AT, currentTimeMillis())
                .remove(KEY_CORRUPT_ACK)
                .apply()
        } catch (e: Exception) {
            android.util.Log.e("SettingsStore", "could not quarantine the corrupt blob: ${e.message}")
        }
    }

    private fun recoverQuarantine() {
        if (!prefs.contains(KEY_CORRUPT_RAW)) {
            if (prefs.contains(KEY_CORRUPT_ACK)) prefs.edit().remove(KEY_CORRUPT_ACK).apply()
            return
        }
        if (prefs.getBoolean(KEY_CORRUPT_ACK, false)) return
        prefs.edit()
            .remove(KEY_CORRUPT_RAW)
            .remove(KEY_CORRUPT_REASON)
            .remove(KEY_CORRUPT_AT)
            .remove(KEY_CORRUPT_ACK)
            .apply()
    }

    private fun parseStored(raw: String, migrateLegacy: Boolean): StoredRead = try {
        val settings = Settings.fromJson(JSONObject(raw), migrateLegacy = migrateLegacy)
        SessionController.validateSettings(settings)
        StoredRead.Ok(settings)
    } catch (e: SettingRejected) {
        StoredRead.Corrupt(e.message ?: "stored settings are not valid", e.field)
    } catch (e: JSONException) {
        StoredRead.Corrupt("the stored settings are not readable: ${e.message ?: e.javaClass.simpleName}", null)
    } catch (e: Exception) {
        StoredRead.Corrupt(e.message ?: e.javaClass.simpleName, null)
    }

    private fun currentTimeMillis(): Long = System.currentTimeMillis()

    companion object {
        internal const val KEY_OFFICIAL_V25 = "official_v25"
        internal const val KEY_BLOB = "json"
        internal const val KEY_CORRUPT_RAW = "corrupt_json"
        internal const val KEY_CORRUPT_REASON = "corrupt_reason"
        internal const val KEY_CORRUPT_AT = "corrupt_at"
        internal const val KEY_CORRUPT_ACK = "corrupt_acknowledged"

        fun load(context: Context): Settings = SettingsStore(context).load()
    }
}

enum class SettingsReadState {
    Healthy,
    Missing,
    Corrupt,
}

private sealed interface StoredRead {
    data class Ok(val settings: Settings) : StoredRead
    data class Corrupt(val reason: String, val field: String?) : StoredRead
}

internal object SettingsHealth {
    @Volatile
    private var report: JSONObject? = null

    fun publish(reason: String, field: String?, atMs: Long) {
        report = corruptionPayload(reason, field, atMs)
    }

    fun clear() {
        report = null
    }

    fun isCorrupt(): Boolean = report != null

    fun snapshot(): JSONObject? = report

    fun reset() {
        report = null
    }
}

internal fun corruptionPayload(reason: String, field: String?, atMs: Long): JSONObject =
    JSONObject().apply {
        put("state", "corrupt")
        put("reason", reason)
        put("field", field ?: JSONObject.NULL)
        put("detectedAt", atMs)
        put("action", "reset")
    }
