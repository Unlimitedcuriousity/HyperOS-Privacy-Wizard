package io.github.hyperos.privacywizard.core

import org.w3c.dom.Document
import org.w3c.dom.Element
import org.xml.sax.InputSource
import java.io.StringReader
import java.io.StringWriter
import java.security.MessageDigest
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.transform.OutputKeys
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult

data class PackageSpec(
    val packageName: String,
    val label: String,
    val description: String,
    val checkDualApp: Boolean = false
)

data class FirewallTargetSpec(
    val packageName: String,
    val label: String,
    val category: FirewallCategory,
    val description: String,
    val defaultSelected: Boolean = true
)

enum class FirewallCategory(val title: String) {
    SYSTEM_COMPONENT("高危系统组件（保留功能，只断外网）"),
    IME("常用输入法（本地打字，词库不上云）")
}

object PrivacySpecs {
    const val AFWALL_PACKAGE = "dev.ukanth.ufirewall"
    const val ADAWAY_PACKAGE = "org.adaway"
    const val INSTALLERX_PACKAGE = "com.rosan.installer.x.revived"
    const val KERNELSU_PACKAGE = "me.weishu.kernelsu"

    const val HOSTS_SRC = "/data/adb/hosts/hosts"
    const val HOSTS_DST = "/system/etc/hosts"
    const val STATE_DIR = "/data/adb/hyperos_privacy_wizard"
    const val BACKUP_DIR = "$STATE_DIR/backup"
    const val SNAPSHOT_PATH = "$STATE_DIR/snapshot.properties"
    const val MOUNT_MARKER_PATH = "$STATE_DIR/hosts_mount.marker"
    const val RESTORE_SCRIPT_PATH = "$STATE_DIR/restore_privacy.sh"

    const val AFWALL_PROFILE_PREFS = "/data/data/$AFWALL_PACKAGE/shared_prefs/AFWallPrefs.xml"
    const val AFWALL_GLOBAL_PREFS = "/data/data/$AFWALL_PACKAGE/shared_prefs/${AFWALL_PACKAGE}_preferences.xml"

    val TELEMETRY_PACKAGES: List<PackageSpec> = listOf(
        PackageSpec("com.miui.analytics", "MIUI 行为统计引擎", "数据采集与画像上报主引擎（含双开空间补刀）", checkDualApp = true),
        PackageSpec("com.miui.systemAdSolution", "系统广告服务 (MSA)", "系统级开屏与推荐广告推送核心"),
        PackageSpec("com.miui.bugreport", "用户反馈日志上报", "后台日志抓取与问题诊断上传"),
        PackageSpec("com.miui.misightservice", "设备运行遥测诊断", "系统运行状态收集与遥测上传"),
        PackageSpec("com.miui.hybrid", "快应用广告框架", "广告页自动拉起快应用核心组件"),
        PackageSpec("com.xiaomi.ab", "云端灰度实验", "云端 A/B 实验策略下发与统计"),
        PackageSpec("com.mobiletools.systemhelper", "系统辅助统计组件", "额外系统辅助信息收集组件")
    )

    val FIREWALL_TARGETS: List<FirewallTargetSpec> = listOf(
        FirewallTargetSpec(
            "com.miui.packageinstaller",
            "系统应用安装器",
            FirewallCategory.SYSTEM_COMPONENT,
            "彻底断掉装包联网校验与扫描上报"
        ),
        FirewallTargetSpec(
            "com.miui.guardprovider",
            "系统安全云扫组件",
            FirewallCategory.SYSTEM_COMPONENT,
            "防止后台上传已装应用清单"
        ),
        FirewallTargetSpec(
            "com.mobiletools.systemhelper",
            "系统辅助统计组件",
            FirewallCategory.SYSTEM_COMPONENT,
            "与禁用层形成双保险断网"
        ),
        FirewallTargetSpec(
            "com.sohu.inputmethod.sogou.xiaomi",
            "搜狗输入法小米版",
            FirewallCategory.IME,
            "保留离线打字，切断词库与输入习惯联网"
        ),
        FirewallTargetSpec(
            "com.sohu.inputmethod.sogou",
            "搜狗输入法",
            FirewallCategory.IME,
            "保留离线打字，切断词库与输入习惯联网"
        ),
        FirewallTargetSpec(
            "com.baidu.input_mi",
            "百度输入法小米版",
            FirewallCategory.IME,
            "保留离线打字，切断词库与输入习惯联网"
        ),
        FirewallTargetSpec(
            "com.baidu.input",
            "百度输入法",
            FirewallCategory.IME,
            "保留离线打字，切断词库与输入习惯联网"
        ),
        FirewallTargetSpec(
            "com.iflytek.inputmethod.miui",
            "讯飞输入法小米版",
            FirewallCategory.IME,
            "保留离线打字，切断联网（在线语音输入需联网，可取消勾选）"
        ),
        FirewallTargetSpec(
            "com.iflytek.inputmethod",
            "讯飞输入法",
            FirewallCategory.IME,
            "保留离线打字，切断联网（在线语音输入需联网，可取消勾选）"
        ),
        FirewallTargetSpec(
            "com.tencent.wetype",
            "微信输入法",
            FirewallCategory.IME,
            "保留离线打字，切断联网同步"
        ),
        FirewallTargetSpec(
            "com.xiaomi.type",
            "小米输入法",
            FirewallCategory.IME,
            "保留离线打字，切断联网同步"
        ),
        FirewallTargetSpec(
            "com.tencent.qqpinyin",
            "QQ 输入法",
            FirewallCategory.IME,
            "保留离线打字，切断联网同步"
        )
    )

    val EXTRA_HOSTS_DOMAINS: List<String> = listOf(
        "flash.sec.miui.com",
        "miav-cse.avlyun.com",
        "diag.intl.miui.com",
        "a0.app.xiaomi.com",
        "tmfsdk.m.qq.com",
        "dm.wo.com.cn",
        "daup.map.baidu.com"
    )

    val PROTECTED_DOMAINS: List<String> = listOf(
        "account.xiaomi.com",
        "i.mi.com",
        "api.io.mi.com"
    )
}

data class AfwallProfileInspection(
    val blockMode: String,
    val blockedWifiUids: Set<Int>,
    val allUidKeyValues: Map<String, Set<Int>>,
    val protectedUidsFound: Set<Int>
)

sealed class XmlMergeOutcome {
    data class Success(val xml: String) : XmlMergeOutcome()
    data class Refused(val reason: String) : XmlMergeOutcome()
}

object UidSafetyGuard {
    private val PM_UID_REGEX = Regex("""^package:([a-zA-Z0-9._]+)\s+uid:(\d+)$""")

    val AFWALL_ACTIVE_UID_KEYS = listOf(
        "AllowedPKGWifi_UIDS",
        "AllowedPKG3G_UIDS",
        "AllowedPKGRoaming_UIDS",
        "AllowedPKGVPN_UIDS",
        "AllowedPKGLAN_UIDS"
    )

    // Includes Tether and Tor lists so no protected UID (e.g., 1000) survives anywhere in AFWallPrefs.xml
    val AFWALL_ALL_UID_KEYS = AFWALL_ACTIVE_UID_KEYS + listOf(
        "AllowedPKGTether_UIDS",
        "AllowedPKGTor_UIDS"
    )

    /**
     * 硬性红线：严禁封禁系统核心 UID 1000（含多用户映射如 99901000 / 1001000）以及任何 <10000 的底层系统 UID。
     */
    fun isSafeToBlockUid(uid: Int): Boolean {
        if (uid < 10000) return false
        val appId = uid % 100000
        if (appId < 10000 || appId == 1000) return false
        return true
    }

    fun filterSafeUids(uids: Collection<Int>): List<Int> =
        uids.filter { isSafeToBlockUid(it) }.distinct().sorted()

    /**
     * 解析 `pm list packages -U --user <userId>` 输出，返回 packageName -> 完整多用户 UID。
     * 严格校验用户归属：如果输出的 UID 已经带多用户前缀（>= 100000），其 userId 必须等于请求的 userId，否则拒绝丢弃。
     */
    fun parsePmUidOutput(output: String, userId: Int): Map<String, Int> {
        if (userId < 0) return emptyMap()
        val result = linkedMapOf<String, Int>()
        output.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            val match = PM_UID_REGEX.matchEntire(line) ?: return@forEach
            val pkg = match.groupValues[1]
            val parsedUid = match.groupValues[2].toIntOrNull() ?: return@forEach
            val normalizedUid = if (parsedUid >= 100000) {
                val parsedUser = parsedUid / 100000
                if (parsedUser != userId) return@forEach
                parsedUid
            } else {
                if (userId == 0) parsedUid else userId * 100000 + parsedUid
            }
            result[pkg] = normalizedUid
        }
        return result
    }

    /**
     * 检测给定选中包所映射的 UID 是否与未选中的其他包共享同一 UID（sharedUserId 冲突防误伤）。
     * 返回：UID -> 共享该 UID 的未选中包列表。
     */
    fun findSharedUidConflicts(
        selectedPackages: Set<String>,
        allPkgToUid: Map<String, Int>
    ): Map<Int, List<String>> {
        val targetUids = selectedPackages.mapNotNull { allPkgToUid[it] }.toSet()
        if (targetUids.isEmpty()) return emptyMap()
        val conflicts = linkedMapOf<Int, MutableList<String>>()
        for ((pkg, uid) in allPkgToUid) {
            if (uid in targetUids && pkg !in selectedPackages) {
                conflicts.getOrPut(uid) { mutableListOf() }.add(pkg)
            }
        }
        return conflicts
    }

    fun inspectAfwallProfileXml(xml: String?): Result<AfwallProfileInspection> {
        val trimmed = xml?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            return Result.success(
                AfwallProfileInspection(
                    blockMode = "",
                    blockedWifiUids = emptySet(),
                    allUidKeyValues = emptyMap(),
                    protectedUidsFound = emptySet()
                )
            )
        }
        val doc = parseXmlDocument(trimmed).getOrElse { return Result.failure(it) }
        val root = doc.documentElement
        if (root.tagName != "map") {
            return Result.failure(IllegalArgumentException("AFWallPrefs.xml 根节点不是 <map>"))
        }

        val blockMode = getDomString(root, "BlockMode").orEmpty().trim()
        val allMap = linkedMapOf<String, Set<Int>>()
        val protectedFound = linkedSetOf<Int>()

        for (key in AFWALL_ALL_UID_KEYS) {
            val raw = getDomString(root, key).orEmpty()
            val parsed = parsePipeUids(raw)
            allMap[key] = parsed.toSet()
            parsed.filter { !isSafeToBlockUid(it) && it >= 0 }.forEach { protectedFound.add(it) }
        }

        return Result.success(
            AfwallProfileInspection(
                blockMode = blockMode,
                blockedWifiUids = allMap["AllowedPKGWifi_UIDS"].orEmpty(),
                allUidKeyValues = allMap,
                protectedUidsFound = protectedFound
            )
        )
    }

    /**
     * 使用真实 XML DOM 安全合并 AFWallPrefs.xml（仅负责 BlockMode 与 AllowedPKG*_UIDS）：
     * - 拒绝畸形/截断 XML；
     * - 拒绝反转现有白名单 (whitelist) 或未知模式（P0-03 硬拦截）；
     * - 保留所有无关配置与特殊负值标记（不误删 AFWall+ 既有特殊条目），同时强制清理所有 7 个列表中的受保护系统 UID（如 1000）。
     */
    fun mergeAfwallProfileXml(existingXml: String?, uidsToAdd: Collection<Int>): XmlMergeOutcome {
        val safeAdd = filterSafeUids(uidsToAdd)
        if (safeAdd.isEmpty()) {
            return XmlMergeOutcome.Refused("没有可安全写入的合法 UID（已过滤 UID 1000 及 <10000 底层 UID）。")
        }

        val doc: Document = if (existingXml.isNullOrBlank()) {
            createEmptyMapDocument()
        } else {
            val parsed = parseXmlDocument(existingXml)
            if (parsed.isFailure) {
                return XmlMergeOutcome.Refused("现有 AFWallPrefs.xml 格式损坏或无法解析，已拒绝覆盖以防数据丢失。")
            }
            parsed.getOrThrow()
        }

        val root = doc.documentElement
        if (root.tagName != "map") {
            return XmlMergeOutcome.Refused("现有 AFWallPrefs.xml 根节点非法，已拒绝写入。")
        }

        val currentMode = getDomString(root, "BlockMode")?.trim().orEmpty()
        if (currentMode.isNotEmpty() && currentMode != "blacklist") {
            return XmlMergeOutcome.Refused(
                "检测到 AFWall+ 当前处于「$currentMode」模式（非黑名单）。直接切换会反向封禁原有放行软件，已中止操作！请先在 AFWall+ 手动切为黑名单并清空旧列表后再试。"
            )
        }

        upsertDomString(doc, root, "BlockMode", "blacklist")

        // Sanitize all 7 UID keys (remove any unsafe positive UID like 1000; preserve AFWall+ negative meta-IDs if present)
        for (key in AFWALL_ALL_UID_KEYS) {
            val raw = getDomString(root, key)
            val existingTokens = parseRawUidTokens(raw.orEmpty())
            val sanitizedExisting = existingTokens.filter { token ->
                val v = token.toIntOrNull() ?: return@filter false
                v < 0 || isSafeToBlockUid(v)
            }
            val merged = if (key in AFWALL_ACTIVE_UID_KEYS) {
                (sanitizedExisting + safeAdd.map { it.toString() }).distinct().sortedBy { it.toInt() }
            } else {
                sanitizedExisting.distinct().sortedBy { it.toInt() }
            }
            if (key in AFWALL_ACTIVE_UID_KEYS || raw != null) {
                upsertDomString(doc, root, key, merged.joinToString("|"))
            }
        }

        return serializeXmlDocument(doc).fold(
            onSuccess = { XmlMergeOutcome.Success(it) },
            onFailure = { XmlMergeOutcome.Refused("XML 序列化失败: ${it.message}") }
        )
    }

    /**
     * 使用真实 XML DOM 安全合并 AFWall+ 全局开关文件 dev.ukanth.ufirewall_preferences.xml（P1-01）。
     */
    fun mergeAfwallGlobalPrefsXml(existingXml: String?): XmlMergeOutcome {
        val doc: Document = if (existingXml.isNullOrBlank()) {
            createEmptyMapDocument()
        } else {
            val parsed = parseXmlDocument(existingXml)
            if (parsed.isFailure) {
                return XmlMergeOutcome.Refused("现有 dev.ukanth.ufirewall_preferences.xml 无法解析，已拒绝写入。")
            }
            parsed.getOrThrow()
        }
        val root = doc.documentElement
        if (root.tagName != "map") {
            return XmlMergeOutcome.Refused("全局配置文件根节点不是 <map>，已拒绝写入。")
        }

        upsertDomBoolean(doc, root, "enableIPv6", true)
        upsertDomBoolean(doc, root, "enableVPN", true)
        upsertDomBoolean(doc, root, "enableLAN", true)
        upsertDomBoolean(doc, root, "enableRoam", true)
        upsertDomBoolean(doc, root, "activeRules", true)

        return serializeXmlDocument(doc).fold(
            onSuccess = { XmlMergeOutcome.Success(it) },
            onFailure = { XmlMergeOutcome.Refused("全局配置 XML 序列化失败: ${it.message}") }
        )
    }

    private fun parsePipeUids(raw: String): List<Int> =
        raw.split('|').mapNotNull { it.trim().toIntOrNull() }

    private fun parseRawUidTokens(raw: String): List<String> =
        raw.split('|').map { it.trim() }.filter { it.isNotEmpty() }

    private fun createEmptyMapDocument(): Document {
        val factory = secureDocBuilderFactory()
        val doc = factory.newDocumentBuilder().newDocument()
        doc.appendChild(doc.createElement("map"))
        return doc
    }

    private fun parseXmlDocument(xml: String): Result<Document> = runCatching {
        val factory = secureDocBuilderFactory()
        val builder = factory.newDocumentBuilder()
        builder.parse(InputSource(StringReader(xml)))
    }

    private fun secureDocBuilderFactory(): DocumentBuilderFactory =
        DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = false
            runCatching { setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true) }
            runCatching { setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) }
            runCatching { setFeature("http://xml.org/sax/features/external-general-entities", false) }
            runCatching { setFeature("http://xml.org/sax/features/external-parameter-entities", false) }
            isExpandEntityReferences = false
        }

    private fun getDomString(root: Element, name: String): String? {
        val children = root.childNodes
        for (i in 0 until children.length) {
            val node = children.item(i)
            if (node is Element && node.tagName == "string" && node.getAttribute("name") == name) {
                return node.textContent
            }
        }
        return null
    }

    private fun upsertDomString(doc: Document, root: Element, name: String, value: String) {
        val matches = mutableListOf<Element>()
        val children = root.childNodes
        for (i in 0 until children.length) {
            val node = children.item(i)
            if (node is Element && node.tagName == "string" && node.getAttribute("name") == name) {
                matches.add(node)
            }
        }
        if (matches.isEmpty()) {
            val el = doc.createElement("string")
            el.setAttribute("name", name)
            el.textContent = value
            root.appendChild(el)
        } else {
            matches.first().textContent = value
            // Remove duplicate keys if any existed
            for (idx in 1 until matches.size) {
                root.removeChild(matches[idx])
            }
        }
    }

    private fun upsertDomBoolean(doc: Document, root: Element, name: String, value: Boolean) {
        val matches = mutableListOf<Element>()
        val children = root.childNodes
        for (i in 0 until children.length) {
            val node = children.item(i)
            if (node is Element && node.tagName == "boolean" && node.getAttribute("name") == name) {
                matches.add(node)
            }
        }
        if (matches.isEmpty()) {
            val el = doc.createElement("boolean")
            el.setAttribute("name", name)
            el.setAttribute("value", value.toString())
            root.appendChild(el)
        } else {
            matches.first().setAttribute("value", value.toString())
            for (idx in 1 until matches.size) {
                root.removeChild(matches[idx])
            }
        }
    }

    private fun serializeXmlDocument(doc: Document): Result<String> = runCatching {
        // Strip blank formatting text nodes under <map> so repeated DOM round-trips stay byte-for-byte idempotent
        val root = doc.documentElement
        val toRemove = mutableListOf<org.w3c.dom.Node>()
        val children = root.childNodes
        for (i in 0 until children.length) {
            val n = children.item(i)
            if (n.nodeType == org.w3c.dom.Node.TEXT_NODE && n.textContent.isNullOrBlank()) {
                toRemove.add(n)
            }
        }
        toRemove.forEach { root.removeChild(it) }

        val tf = TransformerFactory.newInstance()
        val transformer = tf.newTransformer()
        transformer.setOutputProperty(OutputKeys.ENCODING, "UTF-8")
        transformer.setOutputProperty(OutputKeys.INDENT, "yes")
        transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes")
        val writer = StringWriter()
        transformer.transform(DOMSource(doc), StreamResult(writer))
        val body = writer.toString().replace("\r\n", "\n").trimStart('\n')
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n$body"
    }
}

object HostsHelper {
    private val BLOCKING_IPS = setOf("127.0.0.1", "0.0.0.0", "::1", "::", "0:0:0:0:0:0:0:0", "0:0:0:0:0:0:0:1")

    /**
     * 解析 hosts 文件，返回所有被**实际映射到回环/拦截地址**（127.0.0.1 / 0.0.0.0 / ::1 / ::）的小写域名集合。
     * 自动忽略注释行与非拦截 IP 映射（修复 P1-07）。
     */
    fun extractBlockedDomains(hostsContent: String): Set<String> {
        val blocked = hashSetOf<String>()
        hostsContent.lineSequence().forEach { raw ->
            val effective = raw.substringBefore('#').trim()
            if (effective.isEmpty()) return@forEach
            val parts = effective.split(Regex("""\s+"""))
            if (parts.size < 2) return@forEach
            val ip = parts[0].lowercase()
            if (ip !in BLOCKING_IPS) return@forEach
            for (i in 1 until parts.size) {
                blocked.add(parts[i].lowercase())
            }
        }
        return blocked
    }

    fun findMissingDomains(
        hostsContent: String,
        requiredDomains: List<String> = PrivacySpecs.EXTRA_HOSTS_DOMAINS
    ): List<String> {
        val blocked = extractBlockedDomains(hostsContent)
        return requiredDomains.filter { it.lowercase() !in blocked }
    }

    fun findBlockedProtectedDomains(hostsContent: String): List<String> {
        val blocked = extractBlockedDomains(hostsContent)
        return PrivacySpecs.PROTECTED_DOMAINS.filter { it.lowercase() in blocked }
    }

    /**
     * 纯 Kotlin 幂等追加缺失拦截域：确保前导换行、跳过已正确拦截的域、不被注释行误导。
     */
    fun appendMissingBlockingLines(
        existingHosts: String,
        requiredDomains: List<String> = PrivacySpecs.EXTRA_HOSTS_DOMAINS
    ): Pair<String, List<String>> {
        val missing = findMissingDomains(existingHosts, requiredDomains)
        if (missing.isEmpty()) return existingHosts to emptyList()
        val sb = StringBuilder(existingHosts)
        if (sb.isNotEmpty() && sb.last() != '\n') {
            sb.append('\n')
        }
        for (domain in missing) {
            sb.append("127.0.0.1 ").append(domain).append('\n')
        }
        return sb.toString() to missing
    }

    fun sha256Hex(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    /**
     * 生成安全可控的临时 Root 重启恢复脚本：
     * - P0-04：绝不盲目回放第三方 rules4.restore / rules6.restore，仅触发 AFWall+ 原生广播并校验结果；
     * - P1-11：绝不静默开启无线调试或禁用 ADB 授权超时；
     * - P1-08：不吞关键错误，出现 [ERR] 返回非零退出码；
     * - P1-06：通过 /proc/self/mountinfo 核验挂载来源并记录挂载标记。
     */
    fun buildGenericRestoreScript(): String = """#!/system/bin/sh
# 小米 / HyperOS 隐私向导 v1.1.0 · 临时 Root 重启恢复脚本
# 安全红线：不写只读系统分区、不碰 UID 1000、不盲目回放旧规则文件、不修改无线调试安全设置。

set -u
FAIL=0

if [ "${'$'}(id -u)" != "0" ]; then
  echo "[ERR] 需要 Root 权限：su -c 'sh ${PrivacySpecs.RESTORE_SCRIPT_PATH}'"
  exit 1
fi

echo "=========================================="
echo " HyperOS 隐私防护 · 重启安全恢复"
echo "=========================================="

# 1. 纯内存 mount --bind 恢复 Hosts（通过 /proc/self/mountinfo 精确核验）
HOSTS_SRC="${PrivacySpecs.HOSTS_SRC}"
HOSTS_DST="${PrivacySpecs.HOSTS_DST}"
if [ -f "${'$'}HOSTS_SRC" ]; then
  if grep -q " ${'$'}HOSTS_DST " /proc/self/mountinfo 2>/dev/null; then
    echo "[OK]  hosts 已处于内存挂载状态 (${'$'}(wc -l < "${'$'}HOSTS_DST") 行)"
  else
    chmod 644 "${'$'}HOSTS_SRC" || FAIL=1
    chcon u:object_r:system_file:s0 "${'$'}HOSTS_SRC" 2>/dev/null || true
    if mount --bind "${'$'}HOSTS_SRC" "${'$'}HOSTS_DST"; then
      mkdir -p "${PrivacySpecs.STATE_DIR}"
      stat -c '%d:%i' "${'$'}HOSTS_SRC" > "${PrivacySpecs.MOUNT_MARKER_PATH}" 2>/dev/null || true
      echo "[OK]  hosts 内存挂载恢复成功 (${'$'}(wc -l < "${'$'}HOSTS_DST") 行)"
    else
      echo "[ERR] hosts 内存挂载失败"
      FAIL=1
    fi
  fi
else
  echo "[WARN] 未找到 ${'$'}HOSTS_SRC，请先在向导步骤 4 生成并挂载 Hosts"
fi

# 2. 仅通过 AFWall+ 原生广播触发规则重加载（严禁绕过安全护栏盲目回放 rules*.restore）
has_v4() { iptables -S OUTPUT 2>/dev/null | grep -q -- "-j afwall"; }
has_v6() { ip6tables -S OUTPUT 2>/dev/null | grep -q -- "-j afwall"; }

if pm path ${PrivacySpecs.AFWALL_PACKAGE} >/dev/null 2>&1; then
  if has_v4 && has_v6; then
    echo "[OK]  AFWall+ IPv4/IPv6 规则已处于生效状态"
  else
    am broadcast -a android.intent.action.BOOT_COMPLETED -n ${PrivacySpecs.AFWALL_PACKAGE}/.broadcast.OnBootReceiver --user 0 >/dev/null 2>&1 || true
    i=0
    while [ "${'$'}i" -lt 6 ]; do
      if has_v4 && has_v6; then break; fi
      sleep 1
      i=${'$'}((i + 1))
    done
    if has_v4 && has_v6; then
      echo "[OK]  AFWall+ IPv4/IPv6 规则已通过原生机制恢复"
    else
      echo "[WARN] AFWall+ 双栈规则尚未完全生效，请手动打开 AFWall+ 点一次「应用规则」"
      FAIL=1
    fi
  fi
fi

# 3. 验收汇报（仅只读检查，不强改用户调试设置或未选包）
U1000_V4=${'$'}(iptables -S 2>/dev/null | grep -c -w 'uid-owner 1000' || true)
U1000_V6=${'$'}(ip6tables -S 2>/dev/null | grep -c -w 'uid-owner 1000' || true)
PROCS=${'$'}(ps -A -o NAME 2>/dev/null | grep -Fx -c 'com.miui.analytics' || true)
echo "------------------------------------------"
echo "[验收] hosts 行数      : ${'$'}(wc -l < "${'$'}HOSTS_DST" 2>/dev/null || echo UNKNOWN)"
echo "[验收] AFWall IPv4/v6  : ${'$'}(iptables -S 2>/dev/null | grep -c afwall || true) / ${'$'}(ip6tables -S 2>/dev/null | grep -c afwall || true)"
echo "[验收] UID 1000 防误伤 : ${'$'}U1000_V4 / ${'$'}U1000_V6 (期望 0/0)"
echo "[验收] analytics 进程  : ${'$'}PROCS 个 (期望 0)"
echo "=========================================="
if [ "${'$'}U1000_V4" != "0" ] || [ "${'$'}U1000_V6" != "0" ]; then
  echo "[ERR] 检测到 UID 1000 防火墙规则，请立即打开 AFWall+ 核查！"
  exit 2
fi
exit "${'$'}FAIL"
"""
}
