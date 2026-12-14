package io.github.hyperos.privacywizard.core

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
    const val BACKUP_DIR = "/data/adb/hyperos_privacy_wizard/backup"
    const val RESTORE_SCRIPT_PATH = "/data/adb/restore_privacy.sh"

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
            "保留离线打字，切断联网（注意：在线语音输入需联网）"
        ),
        FirewallTargetSpec(
            "com.iflytek.inputmethod",
            "讯飞输入法",
            FirewallCategory.IME,
            "保留离线打字，切断联网（注意：在线语音输入需联网）"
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

object UidSafetyGuard {
    private val PM_UID_REGEX = Regex("""^package:(\S+)\s+uid:(\d+)$""")

    /**
     * 硬性红线：严禁封禁系统核心 UID 1000（含多用户映射如 9991000 / 1001000）以及任何 <10000 的底层系统 UID。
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
     * 注意 Android 在不同版本中对 --user 999 的 pm 输出可能直接给 appId (10262) 或已带前缀 (99910262)，这里统一规范化。
     */
    fun parsePmUidOutput(output: String, userId: Int): Map<String, Int> {
        val result = linkedMapOf<String, Int>()
        output.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            val match = PM_UID_REGEX.matchEntire(line) ?: return@forEach
            val pkg = match.groupValues[1]
            val parsedUid = match.groupValues[2].toIntOrNull() ?: return@forEach
            val normalizedUid = if (userId == 0) {
                parsedUid
            } else if (parsedUid < 100000) {
                userId * 100000 + parsedUid
            } else {
                parsedUid
            }
            result[pkg] = normalizedUid
        }
        return result
    }

    private val AFWALL_UID_KEYS = listOf(
        "AllowedPKGWifi_UIDS",
        "AllowedPKG3G_UIDS",
        "AllowedPKGRoaming_UIDS",
        "AllowedPKGVPN_UIDS",
        "AllowedPKGLAN_UIDS"
    )

    /**
     * 安全合并 AFWallPrefs.xml：
     * 1) 强制设为黑名单模式 (BlockMode=blacklist) 并开启 IPv6/VPN/LAN/Roam/activeRules；
     * 2) 合并既有 UID 与本次选中的安全 UID，同时硬性剔除任何非法/UID 1000 条目。
     */
    fun mergeAfwallPrefsXml(existingXml: String?, uidsToAdd: Collection<Int>): String {
        val safeAdd = filterSafeUids(uidsToAdd)
        var xml = existingXml?.trim().orEmpty()
        if (xml.isBlank() || !xml.contains("<map")) {
            xml = """<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
</map>"""
        }

        // Handle self-closing <map />
        if (xml.contains("<map />") || xml.contains("<map/>")) {
            xml = xml.replace("<map />", "<map>\n</map>").replace("<map/>", "<map>\n</map>")
        }

        xml = upsertXmlString(xml, "BlockMode", "blacklist")
        xml = upsertXmlBoolean(xml, "enableIPv6", true)
        xml = upsertXmlBoolean(xml, "enableVPN", true)
        xml = upsertXmlBoolean(xml, "enableLAN", true)
        xml = upsertXmlBoolean(xml, "enableRoam", true)
        xml = upsertXmlBoolean(xml, "activeRules", true)

        for (key in AFWALL_UID_KEYS) {
            val existingRaw = extractXmlString(xml, key).orEmpty()
            val existingUids = existingRaw.split('|')
                .mapNotNull { it.trim().toIntOrNull() }
                .filter { isSafeToBlockUid(it) }
            val merged = (existingUids + safeAdd).distinct().sorted()
            xml = upsertXmlString(xml, key, merged.joinToString("|"))
        }

        return xml
    }

    fun extractXmlString(xml: String, key: String): String? {
        val pattern = Regex("""<string\s+name="${Regex.escape(key)}">([^<]*)</string>""")
        return pattern.find(xml)?.groupValues?.get(1)
    }

    private fun upsertXmlString(xml: String, key: String, value: String): String {
        val pattern = Regex("""<string\s+name="${Regex.escape(key)}">[^<]*</string>""")
        val replacement = """<string name="$key">$value</string>"""
        return if (pattern.containsMatchIn(xml)) {
            pattern.replace(xml, Regex.escapeReplacement(replacement))
        } else {
            xml.replace("</map>", "    $replacement\n</map>")
        }
    }

    private fun upsertXmlBoolean(xml: String, key: String, value: Boolean): String {
        val pattern = Regex("""<boolean\s+name="${Regex.escape(key)}"\s+value="(?:true|false)"\s*/>""")
        val replacement = """<boolean name="$key" value="$value" />"""
        return if (pattern.containsMatchIn(xml)) {
            pattern.replace(xml, Regex.escapeReplacement(replacement))
        } else {
            xml.replace("</map>", "    $replacement\n</map>")
        }
    }
}

object HostsHelper {
    fun findMissingDomains(hostsContent: String, requiredDomains: List<String> = PrivacySpecs.EXTRA_HOSTS_DOMAINS): List<String> {
        val present = hashSetOf<String>()
        hostsContent.lineSequence().forEach { raw ->
            val line = raw.substringBefore('#').trim()
            if (line.isEmpty()) return@forEach
            val parts = line.split(Regex("""\s+"""))
            if (parts.size >= 2) {
                for (i in 1 until parts.size) {
                    present.add(parts[i].lowercase())
                }
            }
        }
        return requiredDomains.filter { it.lowercase() !in present }
    }

    fun findBlockedProtectedDomains(hostsContent: String): List<String> {
        val missing = findMissingDomains(hostsContent, PrivacySpecs.PROTECTED_DOMAINS).toSet()
        return PrivacySpecs.PROTECTED_DOMAINS.filter { it !in missing }
    }

    fun buildGenericRestoreScript(): String = """#!/system/bin/sh
# 小米 / HyperOS 隐私向导 · 临时 Root 重启后 3 秒一键恢复脚本
# 遵守红线：不写只读系统分区、不碰 UID 1000、不重启手机。

set -u

if [ "${'$'}(id -u)" != "0" ]; then
  echo "[ERR] 需要 Root 权限：su -c 'sh /data/adb/restore_privacy.sh'"
  exit 1
fi

echo "=========================================="
echo " HyperOS 隐私防护 · 重启一键恢复"
echo "=========================================="

# 1. 纯内存 mount --bind 恢复 Hosts
HOSTS_SRC="/data/adb/hosts/hosts"
HOSTS_DST="/system/etc/hosts"
if [ -f "${'$'}HOSTS_SRC" ]; then
  if mount | grep -q " on ${'$'}HOSTS_DST "; then
    echo "[OK]  hosts 已处于内存挂载状态 (${'$'}(wc -l < "${'$'}HOSTS_DST") 行)"
  else
    chmod 644 "${'$'}HOSTS_SRC"
    chcon u:object_r:system_file:s0 "${'$'}HOSTS_SRC" 2>/dev/null || true
    mount --bind "${'$'}HOSTS_SRC" "${'$'}HOSTS_DST"
    if mount | grep -q " on ${'$'}HOSTS_DST "; then
      echo "[OK]  hosts 内存挂载恢复成功 (${'$'}(wc -l < "${'$'}HOSTS_DST") 行)"
    else
      echo "[ERR] hosts 挂载失败，请打开 AdAway 点一次刷新"
    fi
  fi
else
  echo "[WARN] 未找到 ${'$'}HOSTS_SRC，请先打开 AdAway 生成一次 hosts"
fi

# 2. 恢复 AFWall+ IPv4 / IPv6 规则（原生广播 + rules.restore 双保险）
AFWALL_R4="/data/data/dev.ukanth.ufirewall/files/rules4.restore"
AFWALL_R6="/data/data/dev.ukanth.ufirewall/files/rules6.restore"
has_v4() { iptables -S OUTPUT 2>/dev/null | grep -q -- "-j afwall"; }
has_v6() { ip6tables -S OUTPUT 2>/dev/null | grep -q -- "-j afwall"; }

if pm path dev.ukanth.ufirewall >/dev/null 2>&1; then
  if has_v4 && has_v6; then
    echo "[OK]  AFWall+ IPv4/IPv6 规则已处于生效状态"
  else
    am broadcast -a android.intent.action.BOOT_COMPLETED -n dev.ukanth.ufirewall/.broadcast.OnBootReceiver --user 0 >/dev/null 2>&1 || true
    i=0
    while [ "${'$'}i" -lt 6 ]; do
      if has_v4 && has_v6; then break; fi
      sleep 1
      i=${'$'}((i + 1))
    done
    if ! has_v4 && [ -f "${'$'}AFWALL_R4" ]; then
      iptables-restore --noflush < "${'$'}AFWALL_R4" 2>/dev/null || true
      iptables -w -C OUTPUT -j afwall 2>/dev/null || iptables -w -A OUTPUT -j afwall
    fi
    if ! has_v6 && [ -f "${'$'}AFWALL_R6" ]; then
      ip6tables-restore --noflush < "${'$'}AFWALL_R6" 2>/dev/null || true
      ip6tables -w -C OUTPUT -j afwall 2>/dev/null || ip6tables -w -A OUTPUT -j afwall
    fi
    if has_v4 && has_v6; then
      echo "[OK]  AFWall+ IPv4/IPv6 规则恢复成功"
    else
      echo "[WARN] 请手动打开 AFWall+ 点一次「应用规则」"
    fi
  fi
fi

# 3. 恢复无线调试、隐私开关与双开 analytics 禁用
settings put global adb_wifi_enabled 1 2>/dev/null || true
settings put global adb_allowed_connection_time 0 2>/dev/null || true
settings put system wifi_assistant 0 2>/dev/null || true
settings put global wifi_scan_always_enabled 0 2>/dev/null || true
pm disable-user --user 0 com.miui.analytics >/dev/null 2>&1 || true
if pm list users 2>/dev/null | grep -q "UserInfo{999:"; then
  pm disable-user --user 999 com.miui.analytics >/dev/null 2>&1 || true
  am force-stop --user 999 com.miui.analytics >/dev/null 2>&1 || true
fi

# 4. 验通汇报
echo "------------------------------------------"
echo "[验收] hosts 行数      : ${'$'}(wc -l < "${'$'}HOSTS_DST")"
echo "[验收] AFWall IPv4/v6  : ${'$'}(iptables -S 2>/dev/null | grep -c afwall) / ${'$'}(ip6tables -S 2>/dev/null | grep -c afwall)"
echo "[验收] UID 1000 防误伤 : ${'$'}(iptables -S 2>/dev/null | grep -c -w 'uid-owner 1000') / ${'$'}(ip6tables -S 2>/dev/null | grep -c -w 'uid-owner 1000') (期望 0/0)"
echo "[验收] analytics 进程  : ${'$'}(ps -A -o NAME 2>/dev/null | grep -c analytics) 个 (期望 0)"
echo "=========================================="
"""
}
