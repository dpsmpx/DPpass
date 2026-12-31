package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ConfigLimits
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonBool
import com.dpsmpx.dppass.core.JsonNull
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.JsonValue
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor
import org.yaml.snakeyaml.events.AliasEvent
import org.yaml.snakeyaml.nodes.MappingNode
import org.yaml.snakeyaml.nodes.Node
import org.yaml.snakeyaml.nodes.ScalarNode
import org.yaml.snakeyaml.nodes.SequenceNode
import org.yaml.snakeyaml.nodes.Tag
import java.io.StringReader

/** YAML только как дерево данных: ни создания объектов, ни загрузки внешних providers. */
internal object ClashYaml {
    private val marker = Regex("""(?m)^[ \t]*(?:proxies|"proxies"|'proxies')[ \t]*:""")
    private val yamlFlowStart = Regex("""^\{\s*(?:[A-Za-z_][A-Za-z0-9_-]*|'[^'\r\n]+')\s*:""")
    private val flowProxyKey = Regex("""(?:\{|,)\s*(?:proxies|"proxies"|'proxies')\s*:""")

    /** Explicit YAML spelling at the first key, or a YAML document
     * marker, is required before a brace-root flow map is sent to YAML.
     * A JSON-looking document is never retried after JSON parse failure. */
    fun looksLikeFlow(text: String): Boolean {
        val start = afterLeadingComments(text)
        val marked = start.startsWith("---") && start.getOrNull(3)?.isWhitespace() == true
        val body = if (marked) afterLeadingComments(start.substring(3)) else start
        if (!body.startsWith("{")) return false
        return (marked || yamlFlowStart.containsMatchIn(body)) && flowProxyKey.containsMatchIn(body)
    }

    // Do not let a leading comment or a nested block key send JSON-looking
    // collections into the YAML parser. Only explicit YAML flow syntax wins.
    fun hasUnmarkedCollectionRoot(text: String): Boolean {
        val root = afterLeadingComments(text)
        return root.startsWith("{") || root.startsWith("[")
    }

    private fun afterLeadingComments(text: String): String {
        var index = 0
        while (index < text.length) {
            while (index < text.length && text[index].isWhitespace()) index++
            if (index == text.length || text[index] != '#') break
            while (index < text.length && text[index] != '\r' && text[index] != '\n') index++
        }
        return text.substring(index)
    }

    fun looksLike(text: String): Boolean = looksLikeFlow(text) ||
        (!hasUnmarkedCollectionRoot(text) && marker.containsMatchIn(text))

    fun decode(text: String, prefix: String, maxEntries: Int): Outcome<DecodedPayload> {
        val limits = ConfigLimits()
        if (text.toByteArray(Charsets.UTF_8).size > limits.maxBytes) {
            return Outcome.failure(DiagCode.SUBSCRIPTION_TOO_LARGE, "YAML превышает предел размера")
        }
        val root = try {
            val options = LoaderOptions().apply {
                setAllowDuplicateKeys(false)
                setAllowRecursiveKeys(false)
                setMaxAliasesForCollections(0)
                setNestingDepthLimit(limits.maxDepth)
                setCodePointLimit(limits.maxBytes)
            }
            val yaml = Yaml(SafeConstructor(options))
            // Даже псевдонимы скаляров и merge-key не входят в контракт импорта.
            require(yaml.parse(StringReader(text)).none { it is AliasEvent })
            val nodes = mapping(requireNotNull(yaml.compose(StringReader(text))))
            // Match the JSON dialect fence: never reinterpret mixed native,
            // Xray or sing-box roots as Clash provider documents.
            require(nodes.keys.none { it in setOf("format", "outbounds", "endpoints") })
            require("servers" !in nodes || "version" !in nodes)
            val proxies = nodes["proxies"] as? SequenceNode ?: throw IllegalArgumentException()
            require(proxies.tag == Tag.SEQ)
            val converted = proxies.value.take(maxEntries.coerceAtLeast(0)).map { node ->
                try {
                    convert(node, 0, limits)
                } catch (_: IllegalArgumentException) {
                    JsonNull
                }
            }.toMutableList()
            // Сохраняем один маркер превышения для общей диагностики, не копируем весь хвост.
            if (proxies.value.size > maxEntries) converted.add(JsonNull)
            JsonObject(nodes.keys.associateWith { key -> if (key == "proxies") JsonArray(converted) else JsonNull })
        } catch (_: Exception) {
            return Outcome.failure(DiagCode.SUBSCRIPTION_FORMAT_UNKNOWN, "некорректный или неподдерживаемый YAML")
        }
        return ExternalOutbounds.decodeClash(root, prefix, maxEntries)
    }

    private fun mapping(node: Node): Map<String, Node> {
        require(node is MappingNode && node.tag == Tag.MAP)
        val result = linkedMapOf<String, Node>()
        for (pair in node.value) {
            val key = pair.keyNode as? ScalarNode ?: throw IllegalArgumentException()
            require(key.tag == Tag.STR && key.value.length <= 4096)
            require(result.put(key.value, pair.valueNode) == null)
        }
        return result
    }

    private fun convert(node: Node, depth: Int, limits: ConfigLimits): JsonValue {
        require(depth <= limits.maxDepth)
        return when (node) {
            is MappingNode -> JsonObject(mapping(node).mapValues { (_, value) -> convert(value, depth + 1, limits) })
            is SequenceNode -> {
                require(node.tag == Tag.SEQ)
                JsonArray(node.value.map { convert(it, depth + 1, limits) })
            }
            is ScalarNode -> {
                require(node.value.length <= limits.maxStringLength)
                when (node.tag) {
                    Tag.STR, Tag.INT, Tag.FLOAT, Tag.TIMESTAMP -> JsonString(node.value)
                    Tag.BOOL -> {
                        require(node.value.lowercase() in setOf("true", "false"))
                        JsonBool(node.value.equals("true", ignoreCase = true))
                    }
                    Tag.NULL -> JsonNull
                    else -> throw IllegalArgumentException()
                }
            }
            else -> throw IllegalArgumentException()
        }
    }
}
