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
    const val STAGING_DIR = "$STATE_DIR/staging"
    const val SNAPSHOT_PATH = "$STATE_DIR/snapshot_v2.txt"
    const val AFWALL_TX_META_PATH = "$STATE_DIR/afwall_tx.meta"
    const val MOUNT_MARKER_PATH = "$STATE_DIR/hosts_mount.marker"
    const val RESTORE_SCRIPT_PATH = "$STATE_DIR/restore_privacy.sh"
    const val HOSTS_ORIG_BACKUP_PATH = "$BACKUP_DIR/hosts.orig.bak"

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

    val ALLOWED_SNAPSHOT_PACKAGES: Set<String> = TELEMETRY_PACKAGES.map { it.packageName }.toSet()

    val OTA_SETTING_KEYS: List<String> = listOf(
        "secure:auto_download",
        "secure:auto_update",
        "global:is_auto_update",
        "global:ota_disable_automatic_update"
    )

    val PRIVACY_SETTING_KEYS: List<String> = listOf(
        "global:wifi_scan_always_enabled",
        "system:wifi_assistant",
        "global:personalized_ad_enabled",
        "secure:upload_log_pref"
    )

    val ALLOWED_SNAPSHOT_SETTINGS: Set<String> = (OTA_SETTING_KEYS + PRIVACY_SETTING_KEYS).toSet()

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

data class PmUidParseResult(
    val pkgToUid: Map<String, Int>,
    val duplicateConflicts: Map<String, Set<Int>>,
    val malformedLines: List<String>
) {
    val isClean: Boolean get() = duplicateConflicts.isEmpty() && malformedLines.isEmpty()
}

data class AfwallProfileInspection(
    val blockMode: String,
    val blockedWifiUids: Set<Int>,
    val allUidKeyValues: Map<String, Set<Int>>,
    val protectedUidsFound: Set<Int>,
    val isEmptyMap: Boolean = false
)

data class AfwallGlobalInspection(
    val multiProfileEnabled: Boolean,
    val storedPosition: Int?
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

    val AFWALL_ALL_UID_KEYS = AFWALL_ACTIVE_UID_KEYS + listOf(
        "AllowedPKGTether_UIDS",
        "AllowedPKGTor_UIDS"
    )

    // AFWall+ special negative UIDs whose inclusion in blacklist mode blocks system-wide traffic
    private val DANGEROUS_BLACKLIST_SPECIAL_UIDS = setOf(-10, -11, -12)

    /**
     * 硬性红线：严禁封禁系统核心 UID 1000（含多用户映射如 99901000 / 1001000）以及任何 appId < 10000 的底层系统 UID。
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
     * 严格解析 `pm list packages -U --user <userId>` 输出（修复 H01）：
     * - 校验多用户 UID 前缀归属，跨用户记录划入 malformedLines；
     * - 捕获同一包名映射到不同 UID 的冲突记录（duplicateConflicts），绝不静默覆盖；
     * - 捕获格式异常的非空行（malformedLines）。
     */
    fun parsePmUidOutputStrict(output: String, userId: Int): PmUidParseResult {
        if (userId < 0) {
            return PmUidParseResult(emptyMap(), emptyMap(), listOf("invalid_userId:$userId"))
        }
        val result = linkedMapOf<String, Int>()
        val conflicts = linkedMapOf<String, MutableSet<Int>>()
        val malformed = mutableListOf<String>()

        output.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty()) return@forEach
            val match = PM_UID_REGEX.matchEntire(line)
            if (match == null) {
                malformed.add(line)
                return@forEach
            }
            val pkg = match.groupValues[1]
            val parsedUid = match.groupValues[2].toIntOrNull()
            if (parsedUid == null) {
                malformed.add(line)
                return@forEach
            }
            val normalizedUid = if (parsedUid >= 100000) {
                val parsedUser = parsedUid / 100000
                if (parsedUser != userId) {
                    malformed.add(line)
                    return@forEach
                }
                parsedUid
            } else {
                if (userId == 0) parsedUid else userId * 100000 + parsedUid
            }
            val prev = result[pkg]
            if (prev != null && prev != normalizedUid) {
                conflicts.getOrPut(pkg) { linkedSetOf(prev) }.add(normalizedUid)
            } else {
                result[pkg] = normalizedUid
            }
        }
        return PmUidParseResult(result, conflicts, malformed)
    }

    fun parsePmUidOutput(output: String, userId: Int): Map<String, Int> {
        val strict = parsePmUidOutputStrict(output, userId)
        return strict.pkgToUid.filterKeys { it !in strict.duplicateConflicts }
    }

    /**
     * 检测选中包所映射的 UID 是否与未选中的其他包共享同一 UID（sharedUserId 冲突防误伤）。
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
                    protectedUidsFound = emptySet(),
                    isEmptyMap = true
                )
            )
        }
        val doc = parseXmlDocument(trimmed).getOrElse { return Result.failure(it) }
        val root = doc.documentElement
        if (root.tagName != "map") {
            return Result.failure(IllegalArgumentException("AFWallPrefs.xml 根节点不是 <map>"))
        }

        val childElements = directChildElements(root)
        val blockModeNodes = childElements.filter { it.getAttribute("name") == "BlockMode" }
        if (blockModeNodes.size > 1) {
            return Result.failure(IllegalArgumentException("AFWallPrefs.xml 存在重复的 BlockMode 键"))
        }
        val blockModeNode = blockModeNodes.firstOrNull()
        if (blockModeNode != null && blockModeNode.tagName != "string") {
            return Result.failure(IllegalArgumentException("AFWallPrefs.xml 中 BlockMode 标签类型异常（${blockModeNode.tagName}）"))
        }
        val blockMode = blockModeNode?.textContent?.trim().orEmpty()

        val allMap = linkedMapOf<String, Set<Int>>()
        val protectedFound = linkedSetOf<Int>()

        for (key in AFWALL_ALL_UID_KEYS) {
            val matches = childElements.filter { it.getAttribute("name") == key }
            if (matches.size > 1) {
                return Result.failure(IllegalArgumentException("AFWallPrefs.xml 存在重复的键 $key"))
            }
            val node = matches.firstOrNull()
            if (node != null && node.tagName != "string") {
                return Result.failure(IllegalArgumentException("AFWallPrefs.xml 中 $key 标签类型异常（${node.tagName}）"))
            }
            val raw = node?.textContent.orEmpty()
            val tokens = parseRawUidTokens(raw)
            val parsed = mutableListOf<Int>()
            for (t in tokens) {
                val v = t.toIntOrNull()
                    ?: return Result.failure(IllegalArgumentException("AFWallPrefs.xml 中 $key 含非法 UID 项：$t"))
                parsed.add(v)
            }
            allMap[key] = parsed.toSet()
            parsed.filter { !isSafeToBlockUid(it) && it >= 0 }.forEach { protectedFound.add(it) }
        }

        return Result.success(
            AfwallProfileInspection(
                blockMode = blockMode,
                blockedWifiUids = allMap["AllowedPKGWifi_UIDS"].orEmpty(),
                allUidKeyValues = allMap,
                protectedUidsFound = protectedFound,
                isEmptyMap = childElements.isEmpty()
            )
        )
    }

    /**
     * 严格合并 AFWallPrefs.xml（修复 B03 / P0-03 / P1-02 / L01）：
     * - 拒绝畸形/截断/带 DTD XML、重复键、错误标签类型；
     * - 对于已有任何条目的非空配置，必须存在且唯一一个 <string name="BlockMode">blacklist</string>；
     *   缺失（AFWall+ 默认视作白名单）、空白、白名单、重复或错类型一律硬拒绝！
     * - 仅允许在文件为空或空 <map/> 时初始化为 blacklist；
     * - 拒绝非法 UID token 及黑名单中全局断网特殊负值（-10/-11/-12）；
     * - 清理全部 7 组列表中的受保护系统 UID（<10000 或 appId==1000）。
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
                return XmlMergeOutcome.Refused("现有 AFWallPrefs.xml 格式损坏或含非法结构：${parsed.exceptionOrNull()?.message}")
            }
            parsed.getOrThrow()
        }

        val root = doc.documentElement
        if (root.tagName != "map") {
            return XmlMergeOutcome.Refused("现有 AFWallPrefs.xml 根节点非法，已拒绝写入。")
        }

        val childElements = directChildElements(root)
        val blockModeNodes = childElements.filter { it.getAttribute("name") == "BlockMode" }
        if (blockModeNodes.size > 1) {
            return XmlMergeOutcome.Refused("检测到 AFWallPrefs.xml 存在重复的 BlockMode 定义，策略存在歧义，已拒绝写入。")
        }
        val modeNode = blockModeNodes.firstOrNull()
        if (modeNode != null) {
            if (modeNode.tagName != "string") {
                return XmlMergeOutcome.Refused("检测到 BlockMode 字段类型异常（<${modeNode.tagName}>），已拒绝写入。")
            }
            val currentMode = modeNode.textContent.trim()
            if (currentMode != "blacklist") {
                val label = currentMode.ifBlank { "空值" }
                return XmlMergeOutcome.Refused(
                    "检测到 AFWall+ 当前模式为「$label」（非 blacklist 黑名单）。直接切换可能反向封禁放行软件，已中止操作！请先在 AFWall+ 手动切为黑名单并清空旧列表后再试。"
                )
            }
        } else if (childElements.isNotEmpty()) {
            // AFWall+ treats missing BlockMode as whitelist by default!
            return XmlMergeOutcome.Refused(
                "检测到现有非空 AFWallPrefs.xml 未显式声明 BlockMode（AFWall+ 默认按白名单处理），为防止反转现有放行规则已中止写入！请先在 AFWall+ 手动切换并应用一次黑名单模式。"
            )
        }

        upsertDomString(doc, root, "BlockMode", "blacklist")

        // Validate and sanitize all 7 UID keys
        for (key in AFWALL_ALL_UID_KEYS) {
            val matches = childElements.filter { it.getAttribute("name") == key }
            if (matches.size > 1) {
                return XmlMergeOutcome.Refused("检测到 AFWallPrefs.xml 存在重复键 $key，已拒绝写入。")
            }
            val node = matches.firstOrNull()
            if (node != null && node.tagName != "string") {
                return XmlMergeOutcome.Refused("检测到 $key 标签类型异常（<${node.tagName}>），已拒绝写入。")
            }

            val raw = node?.textContent
            val existingTokens = parseRawUidTokens(raw.orEmpty())
            val sanitizedExisting = mutableListOf<String>()
            for (token in existingTokens) {
                val v = token.toIntOrNull()
                    ?: return XmlMergeOutcome.Refused("检测到 $key 含有非数字 UID 条目「$token」，已拒绝覆写以防破坏配置。")
                if (v in DANGEROUS_BLACKLIST_SPECIAL_UIDS) {
                    return XmlMergeOutcome.Refused("检测到 $key 含全局特殊规则 UID ($v)，黑名单模式可能影响整机联网，已拒绝自动覆写。")
                }
                if (v < 0 || isSafeToBlockUid(v)) {
                    sanitizedExisting.add(v.toString())
                }
            }
            val merged = if (key in AFWALL_ACTIVE_UID_KEYS) {
                (sanitizedExisting + safeAdd.map { it.toString() }).distinct().sortedBy { it.toInt() }
            } else {
                sanitizedExisting.distinct().sortedBy { it.toInt() }
            }
            if (key in AFWALL_ACTIVE_UID_KEYS || node != null) {
                upsertDomString(doc, root, key, merged.joinToString("|"))
            }
        }

        return serializeXmlDocument(doc).fold(
            onSuccess = { XmlMergeOutcome.Success(it) },
            onFailure = { XmlMergeOutcome.Refused("XML 序列化失败: ${it.message}") }
        )
    }

    fun inspectAfwallGlobalPrefsXml(xml: String?): Result<AfwallGlobalInspection> {
        val trimmed = xml?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            return Result.success(AfwallGlobalInspection(multiProfileEnabled = false, storedPosition = null))
        }
        val doc = parseXmlDocument(trimmed).getOrElse { return Result.failure(it) }
        val root = doc.documentElement
        if (root.tagName != "map") {
            return Result.failure(IllegalArgumentException("全局配置文件根节点不是 <map>"))
        }
        val children = directChildElements(root)
        val mpNodes = children.filter { it.getAttribute("name") == "enableMultiProfile" }
        if (mpNodes.size > 1) {
            return Result.failure(IllegalArgumentException("全局配置存在重复的 enableMultiProfile 键"))
        }
        val mpEnabled = mpNodes.firstOrNull()?.let { node ->
            if (node.tagName != "boolean") {
                return Result.failure(IllegalArgumentException("enableMultiProfile 类型异常"))
            }
            node.getAttribute("value").equals("true", ignoreCase = true)
        } ?: false

        val posNodes = children.filter { it.getAttribute("name") == "storedPosition" }
        val storedPos = posNodes.firstOrNull()?.getAttribute("value")?.toIntOrNull()
        return Result.success(AfwallGlobalInspection(multiProfileEnabled = mpEnabled, storedPosition = storedPos))
    }

    /**
     * 安全合并 AFWall+ 全局开关文件 dev.ukanth.ufirewall_preferences.xml（修复 P1-01 / H02）：
     * - 检测多配置文件模式（enableMultiProfile=true），若开启则拒绝写入防止改错未激活配置；
     * - 校验 5 项布尔开关无重复键或类型冲突。
     */
    fun mergeAfwallGlobalPrefsXml(existingXml: String?): XmlMergeOutcome {
        val doc: Document = if (existingXml.isNullOrBlank()) {
            createEmptyMapDocument()
        } else {
            val parsed = parseXmlDocument(existingXml)
            if (parsed.isFailure) {
                return XmlMergeOutcome.Refused("现有 dev.ukanth.ufirewall_preferences.xml 无法解析：${parsed.exceptionOrNull()?.message}")
            }
            parsed.getOrThrow()
        }
        val root = doc.documentElement
        if (root.tagName != "map") {
            return XmlMergeOutcome.Refused("全局配置文件根节点不是 <map>，已拒绝写入。")
        }

        val children = directChildElements(root)
        val mpNodes = children.filter { it.getAttribute("name") == "enableMultiProfile" }
        if (mpNodes.size > 1) {
            return XmlMergeOutcome.Refused("全局配置文件存在重复的 enableMultiProfile 键，已拒绝写入。")
        }
        if (mpNodes.firstOrNull()?.let { it.tagName == "boolean" && it.getAttribute("value").equals("true", ignoreCase = true) } == true) {
            return XmlMergeOutcome.Refused("检测到 AFWall+ 开启了多配置文件模式（enableMultiProfile=true），为防改错当前生效配置文件已中止！请先关闭多配置模式或在 AFWall+ 内手动配置。")
        }

        val targetKeys = listOf("enableIPv6", "enableVPN", "enableLAN", "enableRoam", "activeRules")
        for (key in targetKeys) {
            val matches = children.filter { it.getAttribute("name") == key }
            if (matches.size > 1) {
                return XmlMergeOutcome.Refused("全局配置文件存在重复键 $key，已拒绝写入。")
            }
            if (matches.firstOrNull()?.let { it.tagName != "boolean" } == true) {
                return XmlMergeOutcome.Refused("全局配置文件中 $key 类型不是 boolean，已拒绝写入。")
            }
        }

        for (key in targetKeys) {
            upsertDomBoolean(doc, root, key, true)
        }

        return serializeXmlDocument(doc).fold(
            onSuccess = { XmlMergeOutcome.Success(it) },
            onFailure = { XmlMergeOutcome.Refused("全局配置 XML 序列化失败: ${it.message}") }
        )
    }

    private fun parseRawUidTokens(raw: String): List<String> =
        raw.split('|').map { it.trim() }.filter { it.isNotEmpty() }

    private fun directChildElements(root: Element): List<Element> {
        val list = mutableListOf<Element>()
        val children = root.childNodes
        for (i in 0 until children.length) {
            val n = children.item(i)
            if (n is Element) list.add(n)
        }
        return list
    }

    private fun createEmptyMapDocument(): Document {
        val factory = secureDocBuilderFactory()
        val doc = factory.newDocumentBuilder().newDocument()
        doc.appendChild(doc.createElement("map"))
        return doc
    }

    private fun parseXmlDocument(xml: String): Result<Document> = runCatching {
        // Explicit DTD rejection even if an OEM Android XML parser ignores factory features (L01)
        if (Regex("""<!DOCTYPE\b|<!ENTITY\b""", RegexOption.IGNORE_CASE).containsMatchIn(xml)) {
            throw IllegalArgumentException("XML 包含禁止的 DOCTYPE/ENTITY 声明")
        }
        val factory = secureDocBuilderFactory()
        val builder = factory.newDocumentBuilder()
        val doc = builder.parse(InputSource(StringReader(xml)))
        if (doc.doctype != null) {
            throw IllegalArgumentException("XML 包含禁止的 DTD 节点")
        }
        doc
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

    private fun upsertDomString(doc: Document, root: Element, name: String, value: String) {
        val matches = directChildElements(root).filter { it.tagName == "string" && it.getAttribute("name") == name }
        if (matches.isEmpty()) {
            val el = doc.createElement("string")
            el.setAttribute("name", name)
            el.textContent = value
            root.appendChild(el)
        } else {
            matches.first().textContent = value
            for (idx in 1 until matches.size) {
                root.removeChild(matches[idx])
            }
        }
    }

    private fun upsertDomBoolean(doc: Document, root: Element, name: String, value: Boolean) {
        val matches = directChildElements(root).filter { it.tagName == "boolean" && it.getAttribute("name") == name }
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

/**
 * 纯 Kotlin 的 iptables / ip6tables `-S` 解析器（修复 H03）：
 * - 同时识别无条件 `-A OUTPUT -j afwall` 与条件挂钩 `-A OUTPUT -o wlan0 -j afwall`；
 * - 精确匹配 `afwall` / `afwall-*` 链（不匹配无关前缀链）；
 * - 仅将阻断动作（REJECT / DROP / *-reject / *-drop）计入封禁 UID 与受保护 UID 违规检查（忽略无关 ACCEPT 规则）；
 * - 支持单 UID 及 `start-end` 区间，O(1) 精确覆盖所有用户空间的 <10000 / appId==1000 受保护 UID（如 1000 / 1001000 / 99901000 / 999-1001）。
 */
data class FirewallParseResult(
    val hasOutputHook: Boolean,
    val afwallChainRuleCount: Int,
    val blockedUidSpecs: List<String>,
    val protectedUidViolations: List<String>
) {
    fun isUidBlocked(uid: Int): Boolean =
        blockedUidSpecs.any { FirewallRuleParser.uidMatchesSpec(uid, it) }
}

object FirewallRuleParser {
    private val WS = Regex("""\s+""")

    fun parseRules(rawOutput: String): FirewallParseResult {
        var hasOutputHook = false
        var afwallRuleCount = 0
        val blockedSpecs = mutableListOf<String>()
        val protectedViolations = mutableListOf<String>()

        rawOutput.lineSequence().forEach { raw ->
            val line = raw.trim()
            if (!line.startsWith("-A ")) return@forEach
            val tokens = line.split(WS)
            if (tokens.size < 4) return@forEach
            val chain = tokens[1]

            // 1. Check OUTPUT -> afwall hook (handles both `-A OUTPUT -j afwall` and `-A OUTPUT -o iface -j afwall`)
            if (chain == "OUTPUT") {
                for (i in 2 until tokens.size - 1) {
                    if ((tokens[i] == "-j" || tokens[i] == "-g") && tokens[i + 1] == "afwall") {
                        hasOutputHook = true
                        break
                    }
                }
            }

            // 2. Only inspect AFWall+ chains (`afwall` or `afwall-*`)
            if (chain != "afwall" && !chain.startsWith("afwall-")) return@forEach
            afwallRuleCount++

            // Determine jump target
            var jumpTarget: String? = null
            for (i in 2 until tokens.size - 1) {
                if (tokens[i] == "-j" || tokens[i] == "-g") {
                    jumpTarget = tokens[i + 1]
                    break
                }
            }
            val isBlockingAction = jumpTarget != null && (
                jumpTarget == "REJECT" ||
                    jumpTarget == "DROP" ||
                    jumpTarget.endsWith("-reject") ||
                    jumpTarget.endsWith("-drop")
                )
            if (!isBlockingAction) return@forEach

            // Extract `--uid-owner <spec>` (ignoring negated `! --uid-owner`)
            for (i in 2 until tokens.size - 1) {
                if (tokens[i] == "--uid-owner") {
                    val negated = i > 2 && tokens[i - 1] == "!"
                    if (negated) continue
                    val spec = tokens[i + 1]
                    blockedSpecs.add(spec)
                    if (uidSpecOverlapsProtected(spec)) {
                        protectedViolations.add("$chain:$spec->$jumpTarget")
                    }
                }
            }
        }

        return FirewallParseResult(
            hasOutputHook = hasOutputHook,
            afwallChainRuleCount = afwallRuleCount,
            blockedUidSpecs = blockedSpecs,
            protectedUidViolations = protectedViolations
        )
    }

    fun uidMatchesSpec(uid: Int, spec: String): Boolean {
        val dash = spec.indexOf('-')
        return if (dash < 0) {
            spec.toIntOrNull() == uid
        } else {
            val start = spec.substring(0, dash).toIntOrNull() ?: return false
            val end = spec.substring(dash + 1).toIntOrNull() ?: return false
            uid in start..end
        }
    }

    /**
     * 判断单个 UID 或 `start-end` 区间是否覆盖任何受保护系统 UID（<10000 或任意用户空间的 appId < 10000，含 1000/1001000/99901000）。
     */
    fun uidSpecOverlapsProtected(spec: String): Boolean {
        val dash = spec.indexOf('-')
        if (dash < 0) {
            val u = spec.toIntOrNull() ?: return true
            return !UidSafetyGuard.isSafeToBlockUid(u)
        }
        val start = spec.substring(0, dash).toIntOrNull() ?: return true
        val end = spec.substring(dash + 1).toIntOrNull() ?: return true
        if (start > end || start < 10000) return true
        val startUser = start / 100000
        val endUser = end / 100000
        if (start % 100000 < 10000) return true
        // Crossing any 100000 boundary includes (startUser + 1) * 100000 (appId == 0 < 10000)
        return endUser > startUser
    }
}

data class HostsAnalysis(
    val missingDomains: List<String>,
    val conflictingDomains: Map<String, Set<String>>,
    val blockedProtectedDomains: List<String>,
    val domainToIps: Map<String, Set<String>>
) {
    val isClean: Boolean
        get() = missingDomains.isEmpty() && conflictingDomains.isEmpty() && blockedProtectedDomains.isEmpty()
}

object HostsHelper {
    private val BLOCKING_IPS = setOf("127.0.0.1", "0.0.0.0", "::1", "::", "0:0:0:0:0:0:0:0", "0:0:0:0:0:0:0:1")

    /**
     * 完整解析 hosts（修复 P1-07 / H05）：
     * - 记录每个域名的全部非注释 IP 映射；
     * - 检测缺失域、非回环冲突映射（即使同时存在 127.0.0.1 也显式报冲突）、以及核心白名单误拦。
     */
    fun analyzeHosts(
        hostsContent: String,
        requiredDomains: List<String> = PrivacySpecs.EXTRA_HOSTS_DOMAINS,
        protectedDomains: List<String> = PrivacySpecs.PROTECTED_DOMAINS
    ): HostsAnalysis {
        val domainToIps = linkedMapOf<String, MutableSet<String>>()
        hostsContent.lineSequence().forEach { raw ->
            val effective = raw.substringBefore('#').trim()
            if (effective.isEmpty()) return@forEach
            val parts = effective.split(Regex("""\s+"""))
            if (parts.size < 2) return@forEach
            val ip = parts[0].lowercase()
            for (i in 1 until parts.size) {
                val dom = parts[i].lowercase()
                domainToIps.getOrPut(dom) { linkedSetOf() }.add(ip)
            }
        }

        val missing = mutableListOf<String>()
        val conflicts = linkedMapOf<String, Set<String>>()
        for (req in requiredDomains) {
            val ips = domainToIps[req.lowercase()].orEmpty()
            val hasBlocking = ips.any { it in BLOCKING_IPS }
            val nonBlocking = ips.filter { it !in BLOCKING_IPS }.toSet()
            if (!hasBlocking) {
                missing.add(req)
            }
            if (nonBlocking.isNotEmpty()) {
                conflicts[req] = nonBlocking
            }
        }

        val blockedProtected = protectedDomains.filter { prot ->
            domainToIps[prot.lowercase()].orEmpty().any { it in BLOCKING_IPS }
        }

        return HostsAnalysis(
            missingDomains = missing,
            conflictingDomains = conflicts,
            blockedProtectedDomains = blockedProtected,
            domainToIps = domainToIps
        )
    }

    fun extractBlockedDomains(hostsContent: String): Set<String> =
        analyzeHosts(hostsContent, emptyList(), emptyList()).domainToIps
            .filterValues { ips -> ips.any { it in BLOCKING_IPS } }
            .keys

    fun findMissingDomains(
        hostsContent: String,
        requiredDomains: List<String> = PrivacySpecs.EXTRA_HOSTS_DOMAINS
    ): List<String> = analyzeHosts(hostsContent, requiredDomains).missingDomains

    fun findBlockedProtectedDomains(hostsContent: String): List<String> =
        analyzeHosts(hostsContent, emptyList(), PrivacySpecs.PROTECTED_DOMAINS).blockedProtectedDomains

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
     * 生成安全可控的临时 Root 重启恢复脚本（修复 P0-04 / P1-11 / B02 / B10 / H03 / H04）：
     * - Hosts 挂载前先校验核心云域名未被误拦；记录 boot_id + mount_id + dev:ino 归属标记，标记写入失败立即反向 umount；
     * - AFWall+ 仅在存在经步骤 3 验证落盘的授权元数据且双 XML 哈希完全一致时触发原生恢复，严禁盲目激活未验证策略或回放 rules*.restore；
     * - 使用 awk 精确校验 IPv4/IPv6 OUTPUT -j afwall 挂钩及全范围受保护 UID（含单 UID 与 start-end 区间）。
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

# 1. 纯内存 mount --bind 恢复 Hosts（挂载前校验受保护域名 + 完整归属标记 + 失败补偿卸载）
HOSTS_SRC="${PrivacySpecs.HOSTS_SRC}"
HOSTS_DST="${PrivacySpecs.HOSTS_DST}"
if [ -f "${'$'}HOSTS_SRC" ] && [ ! -L "${'$'}HOSTS_SRC" ]; then
  PROT_HIT=${'$'}(awk '
    {
      sub(/#.*/, "")
      if (NF < 2) next
      ip = tolower(${'$'}1)
      if (ip != "127.0.0.1" && ip != "0.0.0.0" && ip != "::1" && ip != "::") next
      for (i = 2; i <= NF; i++) {
        d = tolower(${'$'}i)
        if (d == "account.xiaomi.com" || d == "i.mi.com" || d == "api.io.mi.com") {
          print d
          exit 0
        }
      }
    }
  ' "${'$'}HOSTS_SRC")
  if [ -n "${'$'}PROT_HIT" ]; then
    echo "[ERR] 检测到 ${'$'}HOSTS_SRC 误拦核心白名单域名 (${'$'}PROT_HIT)，已拒绝挂载！"
    FAIL=1
  elif awk '${'$'}5 == "${PrivacySpecs.HOSTS_DST}" { found=1 } END { exit !found }' /proc/self/mountinfo 2>/dev/null; then
    echo "[OK]  hosts 已处于内存挂载状态 (${'$'}(wc -l < "${'$'}HOSTS_DST") 行)"
  else
    chmod 644 "${'$'}HOSTS_SRC" || FAIL=1
    chown 0:0 "${'$'}HOSTS_SRC" || FAIL=1
    chcon u:object_r:system_file:s0 "${'$'}HOSTS_SRC" 2>/dev/null || true
    if mount --bind "${'$'}HOSTS_SRC" "${'$'}HOSTS_DST"; then
      BOOT_ID=${'$'}(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo "")
      MOUNT_ID=${'$'}(awk '${'$'}5 == "${PrivacySpecs.HOSTS_DST}" { id=${'$'}1 } END { print id }' /proc/self/mountinfo 2>/dev/null || echo "")
      DEV_INO=${'$'}(stat -c '%d:%i' "${'$'}HOSTS_SRC" 2>/dev/null || echo "")
      if [ -n "${'$'}BOOT_ID" ] && [ -n "${'$'}MOUNT_ID" ] && [ -n "${'$'}DEV_INO" ] && mkdir -p "${PrivacySpecs.STATE_DIR}" && chmod 700 "${PrivacySpecs.STATE_DIR}"; then
        if printf 'BOOT_ID=%s\nMOUNT_ID=%s\nDEV_INO=%s\nSRC=%s\nDST=%s\n' "${'$'}BOOT_ID" "${'$'}MOUNT_ID" "${'$'}DEV_INO" "${'$'}HOSTS_SRC" "${'$'}HOSTS_DST" > "${PrivacySpecs.MOUNT_MARKER_PATH}"; then
          chmod 600 "${PrivacySpecs.MOUNT_MARKER_PATH}"
          echo "[OK]  hosts 内存挂载恢复成功 (${'$'}(wc -l < "${'$'}HOSTS_DST") 行)"
        else
          echo "[ERR] 挂载归属标记写入失败，已执行补偿卸载"
          umount "${'$'}HOSTS_DST" 2>/dev/null || true
          FAIL=1
        fi
      else
        echo "[ERR] 无法采集完整挂载归属信息，已执行补偿卸载"
        umount "${'$'}HOSTS_DST" 2>/dev/null || true
        FAIL=1
      fi
    else
      echo "[ERR] hosts 内存挂载失败"
      FAIL=1
    fi
  fi
else
  echo "[WARN] 未找到常规文件 ${'$'}HOSTS_SRC，请先在向导步骤 4 生成并挂载 Hosts"
  FAIL=1
fi

# 2. AFWall+ 双栈精确检测与受权恢复（必须存在步骤 3 落盘元数据且双配置哈希一致）
has_hook() {
  "${'$'}1" -S OUTPUT 2>/dev/null | awk '
    ${'$'}1 == "-A" && ${'$'}2 == "OUTPUT" {
      for (i = 3; i < NF; i++) {
        if ((${'$'}i == "-j" || ${'$'}i == "-g") && ${'$'}(i+1) == "afwall") { found=1; exit }
      }
    }
    END { exit !found }
  '
}

check_protected_uids() {
  "${'$'}1" -S 2>/dev/null | awk '
    function is_prot_uid(u) { return (u < 10000 || (u % 100000) < 10000) }
    function overlaps_prot(spec,    n, a, s, e) {
      n = split(spec, a, "-")
      if (n == 1) {
        if (spec !~ /^[0-9]+${'$'}/) return 1
        return is_prot_uid(spec + 0)
      }
      if (n == 2 && a[1] ~ /^[0-9]+${'$'}/ && a[2] ~ /^[0-9]+${'$'}/) {
        s = a[1] + 0; e = a[2] + 0
        if (s > e || s < 10000) return 1
        if ((s % 100000) < 10000) return 1
        return (int(e / 100000) > int(s / 100000))
      }
      return 1
    }
    ${'$'}1 == "-A" && (${'$'}2 == "afwall" || index(${'$'}2, "afwall-") == 1) {
      tgt = ""
      for (i = 3; i < NF; i++) {
        if (${'$'}i == "-j" || ${'$'}i == "-g") { tgt = ${'$'}(i+1); break }
      }
      if (tgt != "REJECT" && tgt != "DROP" && tgt !~ /-reject${'$'}/ && tgt !~ /-drop${'$'}/) next
      for (i = 3; i < NF; i++) {
        if (${'$'}i == "--uid-owner" && (i == 3 || ${'$'}(i-1) != "!")) {
          if (overlaps_prot(${'$'}(i+1))) c++
        }
      }
    }
    END { print c + 0 }
  '
}

if pm path ${PrivacySpecs.AFWALL_PACKAGE} >/dev/null 2>&1; then
  if [ ! -f "${PrivacySpecs.AFWALL_TX_META_PATH}" ] || [ -L "${PrivacySpecs.AFWALL_TX_META_PATH}" ]; then
    echo "[WARN] 未检测到步骤 3 授权记录 (${PrivacySpecs.AFWALL_TX_META_PATH})，拒绝自动激活未验证的 AFWall+ 策略"
    FAIL=1
  else
    EXP_PROF=${'$'}(awk -F= '${'$'}1 == "PROF_SHA" { print ${'$'}2 }' "${PrivacySpecs.AFWALL_TX_META_PATH}")
    EXP_GLOB=${'$'}(awk -F= '${'$'}1 == "GLOB_SHA" { print ${'$'}2 }' "${PrivacySpecs.AFWALL_TX_META_PATH}")
    CUR_PROF=""
    CUR_GLOB=""
    if [ -f "${PrivacySpecs.AFWALL_PROFILE_PREFS}" ] && [ ! -L "${PrivacySpecs.AFWALL_PROFILE_PREFS}" ]; then
      CUR_PROF=${'$'}(sha256sum "${PrivacySpecs.AFWALL_PROFILE_PREFS}" 2>/dev/null | awk '{print ${'$'}1}')
    fi
    if [ -f "${PrivacySpecs.AFWALL_GLOBAL_PREFS}" ] && [ ! -L "${PrivacySpecs.AFWALL_GLOBAL_PREFS}" ]; then
      CUR_GLOB=${'$'}(sha256sum "${PrivacySpecs.AFWALL_GLOBAL_PREFS}" 2>/dev/null | awk '{print ${'$'}1}')
    fi
    if [ -z "${'$'}EXP_PROF" ] || [ -z "${'$'}EXP_GLOB" ] || [ "${'$'}CUR_PROF" != "${'$'}EXP_PROF" ] || [ "${'$'}CUR_GLOB" != "${'$'}EXP_GLOB" ]; then
      echo "[WARN] AFWall+ 配置文件已被外部修改或校验不匹配，已拒绝自动触发规则激活（请手动在 AFWall+ 核对）"
      FAIL=1
    elif has_hook iptables && has_hook ip6tables; then
      echo "[OK]  AFWall+ IPv4/IPv6 规则已处于生效状态且配置校验一致"
    else
      if ! am broadcast -a android.intent.action.BOOT_COMPLETED -n ${PrivacySpecs.AFWALL_PACKAGE}/.broadcast.OnBootReceiver --user 0 >/dev/null 2>&1; then
        echo "[WARN] 发送 AFWall+ 原生启动广播失败"
        FAIL=1
      else
        i=0
        while [ "${'$'}i" -lt 6 ]; do
          if has_hook iptables && has_hook ip6tables; then break; fi
          sleep 1
          i=${'$'}((i + 1))
        done
        if has_hook iptables && has_hook ip6tables; then
          echo "[OK]  AFWall+ IPv4/IPv6 规则已通过原生机制恢复"
        else
          echo "[WARN] AFWall+ 双栈规则尚未完全生效，请手动打开 AFWall+ 点一次「应用规则」"
          FAIL=1
        fi
      fi
    fi
  fi
fi

# 3. 验收汇报（独立捕获退出状态，不以管道掩盖失败）
V4_PROT=${'$'}(check_protected_uids iptables)
V6_PROT=${'$'}(check_protected_uids ip6tables)
if ! iptables -S >/dev/null 2>&1 || ! ip6tables -S >/dev/null 2>&1; then
  echo "[ERR] 读取 iptables/ip6tables 失败"
  FAIL=1
fi
PS_OUT=${'$'}(ps -A -o NAME 2>/dev/null)
if [ "${'$'}?" = "0" ]; then
  PROCS=${'$'}(printf '%s\n' "${'$'}PS_OUT" | grep -Fx -c 'com.miui.analytics' || true)
else
  PROCS="UNKNOWN"
  FAIL=1
fi
echo "------------------------------------------"
echo "[验收] hosts 行数      : ${'$'}(wc -l < "${'$'}HOSTS_DST" 2>/dev/null || echo UNKNOWN)"
echo "[验收] 受保护 UID 违规 : ${'$'}V4_PROT / ${'$'}V6_PROT (期望 0/0)"
echo "[验收] analytics 进程  : ${'$'}PROCS 个 (期望 0)"
echo "=========================================="
if [ "${'$'}V4_PROT" != "0" ] || [ "${'$'}V6_PROT" != "0" ]; then
  echo "[ERR] 检测到受保护系统 UID 防火墙阻断规则，请立即打开 AFWall+ 核查！"
  exit 2
fi
exit "${'$'}FAIL"
"""
}

/**
 * 严格版本化快照编解码器（修复 B06 / B08 / B09）：
 * - 强制要求首行 VERSION=2；
 * - 值全部经 UTF-8 十六进制编码（绝不会被多行文本、等号或特殊字符注入破坏）；
 * - 严格按白名单校验所有键名（仅允许 7 个遥测包、8 个系统开关及固定 AFWall/Hosts 事务元数据键）；
 * - 拒绝重复键、未知键、非法十六进制或损坏行，绝不静默降级为空映射。
 */
object SnapshotCodec {
    private const val HEADER = "VERSION=2"
    private val HEX_64 = Regex("""^[0-9a-f]{64}$""")
    private val SIMPLE_META_KEYS = setOf(
        "afwall.modified",
        "afwall.prof_had_original",
        "afwall.glob_had_original",
        "afwall.prof_orig_sha",
        "afwall.glob_orig_sha",
        "afwall.prof_applied_sha",
        "afwall.glob_applied_sha",
        "afwall.doze_was_whitelisted",
        "hosts.modified",
        "hosts.src_had_original",
        "hosts.src_orig_sha",
        "hosts.src_applied_sha"
    )

    fun isAllowedKey(key: String): Boolean {
        if (key in SIMPLE_META_KEYS) return true
        if (key.startsWith("pkg.u0.")) {
            return key.removePrefix("pkg.u0.") in PrivacySpecs.ALLOWED_SNAPSHOT_PACKAGES
        }
        if (key.startsWith("pkg.u999.")) {
            return key.removePrefix("pkg.u999.") in PrivacySpecs.ALLOWED_SNAPSHOT_PACKAGES
        }
        if (key.startsWith("set.")) {
            return key.removePrefix("set.") in PrivacySpecs.ALLOWED_SNAPSHOT_SETTINGS
        }
        return false
    }

    fun isAllowedEntry(key: String, value: String): Boolean {
        if (!isAllowedKey(key)) return false
        return when {
            key.startsWith("pkg.") -> value == "enabled"
            key.endsWith("_sha") -> value == "ABSENT" || HEX_64.matches(value)
            key in setOf("afwall.modified", "hosts.modified") -> value == "1"
            key in setOf(
                "afwall.prof_had_original",
                "afwall.glob_had_original",
                "afwall.doze_was_whitelisted",
                "hosts.src_had_original"
            ) -> value == "0" || value == "1"
            key.startsWith("set.") -> value == "__NULL__" || Regex("""^[a-zA-Z0-9._-]{1,64}$""").matches(value)
            else -> false
        }
    }

    fun encode(entries: Map<String, String>): Result<String> = runCatching {
        val sb = StringBuilder(HEADER).append('\n')
        for ((k, v) in entries.toSortedMap()) {
            require(isAllowedEntry(k, v)) { "快照包含非法键或非法值：$k" }
            sb.append(k).append('=').append(toHex(v)).append('\n')
        }
        sb.toString()
    }

    fun decodeStrict(content: String): Result<Map<String, String>> = runCatching {
        val lines = content.replace("\r\n", "\n")
            .lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toList()
        require(lines.isNotEmpty() && lines.first() == HEADER) { "快照文件缺失或版本不是 $HEADER" }

        val map = linkedMapOf<String, String>()
        for (idx in 1 until lines.size) {
            val line = lines[idx]
            val eq = line.indexOf('=')
            require(eq > 0) { "快照第 ${idx + 1} 行格式非法" }
            val key = line.substring(0, eq)
            val hexVal = line.substring(eq + 1)
            require(key !in map) { "快照存在重复键：$key" }
            val decoded = fromHex(hexVal)
            require(isAllowedEntry(key, decoded)) { "快照包含未授权键或非法值：$key" }
            map[key] = decoded
        }
        map
    }

    private fun toHex(text: String): String =
        text.toByteArray(Charsets.UTF_8).joinToString("") { "%02x".format(it) }

    private fun fromHex(hex: String): String {
        require(hex.length % 2 == 0 && Regex("""^[0-9a-f]*$""").matches(hex)) { "非法十六进制值" }
        val bytes = ByteArray(hex.length / 2)
        for (i in bytes.indices) {
            bytes[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return String(bytes, Charsets.UTF_8)
    }
}
