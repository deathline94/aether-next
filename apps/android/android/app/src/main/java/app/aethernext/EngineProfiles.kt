package app.aethernext

/**
 * Official `CluvexStudio/Aether` v2.5.0 noise profile vocabulary.
 */
internal object NoizeProfiles {
    val engineValues: Set<String> = setOf("off", "light", "firewall", "balanced", "gfw", "aggressive")

    private val aliases: Map<String, String> = mapOf(
        "off" to "off",
        "none" to "off",
        "light" to "light",
        "low" to "light",
        "firewall" to "firewall",
        "default" to "firewall",
        "medium" to "firewall",
        "balanced" to "balanced",
        "gfw" to "gfw",
        "high" to "gfw",
        "aggressive" to "aggressive",
        "heavy" to "aggressive",
        "max" to "aggressive",
        "custom" to "aggressive",
    )

    val appValues: Set<String> = aliases.keys

    fun forEngine(value: String): String? = aliases[value.lowercase().trim()]
}
