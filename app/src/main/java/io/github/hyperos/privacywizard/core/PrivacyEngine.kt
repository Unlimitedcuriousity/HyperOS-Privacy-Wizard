package io.github.hyperos.privacywizard.core

import android.content.Context
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

data class LogEntry(
    val time: String,
    val stepTitle: String,
    val ok: Boolean,
    val message: String
)

data class DeviceAuditState(
    val brand: String = Build.BRAND,
    val model: String = Build.MODEL,
    val androidVersion: String = Build.VERSION.RELEASE,
    val sdkInt: Int = Build.VERSION.SDK_INT,
    val hyperOsVersion: String = "",
    val isXiaomiRom: Boolean? = null,
    val securityPatch: String = Build.VERSION.SECURITY_PATCH,
    val hasRoot: Boolean = false,
    val hasUser999: Boolean? = null,
    val autoOtaLocked: Boolean? = null,
    val pendingOtaCount: Int? = null,
    val afwallInstalled: Boolean = false,
    val adawayInstalled: Boolean = false,
    val installerXInstalled: Boolean = false,
    val installerXIsDefault: Boolean? = null,
    val restoreScriptVerified: Boolean? = null,
    val wifiScanOff: Boolean? = null,
    val wifiAssistantOff: Boolean? = null,
    val adPersonalizedOff: Boolean? = null,
    val uploadLogOff: Boolean? = null,
    val audited: Boolean = false
)

data class TelemetryPkgStatus(
    val spec: PackageSpec,
    val installedU0: Boolean? = null,
    val disabledU0: Boolean? = null,
    val installedU999: Boolean? = null,
    val disabledU999: Boolean? = null,
    val selected: Boolean = true
)

data class FirewallTargetStatus(
    val spec: FirewallTargetSpec,
    val uidU0: Int? = null,
    val uidU999: Int? = null,
    val alreadyBlockedInBlacklist: Boolean = false,
    val selected: Boolean = spec.defaultSelected
) {
    val isInstalled: Boolean get() = uidU0 != null || uidU999 != null
    val allSafeUids: List<Int>
        get() = UidSafetyGuard.filterSafeUids(listOfNotNull(uidU0, uidU999))
}

data class FirewallAuditState(
    val afwallInstalled: Boolean = false,
    val blockMode: String = "",
    val profileXmlError: String? = null,
    val ipv4OutputHook: Boolean? = null,
    val ipv6OutputHook: Boolean? = null,
    val ipv4RuleCount: Int? = null,
    val ipv6RuleCount: Int? = null,
    val uid1000RuleCount: Int? = null,
    val targets: List<FirewallTargetStatus> = emptyList()
) {
    val isDualStackActiveAndSafe: Boolean
        get() = ipv4OutputHook == true &&
            ipv6OutputHook == true &&
            (ipv4RuleCount ?: 0) > 0 &&
            (ipv6RuleCount ?: 0) > 0 &&
            uid1000RuleCount == 0
}

data class HostsAuditState(
    val adawayInstalled: Boolean = false,
    val isMemoryMounted: Boolean? = null,
    val ownedByWizard: Boolean? = null,
    val hostsLineCount: Int? = null,
    val missingExtraDomains: List<String>? = null,
    val blockedProtectedDomains: List<String>? = null
)

enum class CheckState { PASS, FAIL, UNKNOWN }

data class VerificationItem(
    val label: String,
    val state: CheckState,
    val detail: String
)

class PrivacyEngine(private val context: Context) {

    private fun nowTime(): String =
        SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())

    private fun uniqueTempFile(prefix: String): File =
        File(context.cacheDir, "${prefix}_${UUID.randomUUID().toString().take(8)}.tmp")

    suspend fun runFullScan(): Triple<DeviceAuditState, List<TelemetryPkgStatus>, Pair<FirewallAuditState, HostsAuditState>> =
        withContext(Dispatchers.IO) {
            val idRes = ShellRunner.runRoot("id -u", timeoutSec = 8)
            val hasRoot = idRes.isSuccess && idRes.stdout.trim() == "0"

            val pm = context.packageManager
            fun isPkgInstalledLocally(pkg: String): Boolean = try {
                pm.getPackageInfo(pkg, 0)
                true
            } catch (_: Exception) {
                false
            }

            if (!hasRoot) {
                val baseAudit = DeviceAuditState(
                    hasRoot = false,
                    afwallInstalled = isPkgInstalledLocally(PrivacySpecs.AFWALL_PACKAGE),
                    adawayInstalled = isPkgInstalledLocally(PrivacySpecs.ADAWAY_PACKAGE),
                    installerXInstalled = isPkgInstalledLocally(PrivacySpecs.INSTALLERX_PACKAGE),
                    audited = true
                )
                val unknownPkgs = PrivacySpecs.TELEMETRY_PACKAGES.map { TelemetryPkgStatus(it, selected = false) }
                val unknownFw = FirewallAuditState(
                    afwallInstalled = baseAudit.afwallInstalled,
                    targets = PrivacySpecs.FIREWALL_TARGETS.map { FirewallTargetStatus(it, selected = false) }
                )
                val unknownHosts = HostsAuditState(adawayInstalled = baseAudit.adawayInstalled)
                return@withContext Triple(baseAudit, unknownPkgs, unknownFw to unknownHosts)
            }

            // 1. Device, ROM, OTA & privacy settings read-only audit (explicit UNKNOWN on probe error)
            val expectedScriptHash = HostsHelper.sha256Hex(HostsHelper.buildGenericRestoreScript())
            val auditCmd = """
                echo "OS=$(getprop ro.mi.os.version.incremental)"
                echo "MIUI=$(getprop ro.miui.ui.version.name)"
                echo "OS2=$(getprop ro.build.version.incremental)"
                USERS_OUT=$(pm list users 2>/dev/null)
                if [ "${'$'}?" = "0" ]; then
                  echo "U999=$(printf '%s\n' "${'$'}USERS_OUT" | grep -c 'UserInfo{999:')"
                else
                  echo "U999=UNKNOWN"
                fi
                echo "OTA_DL=$(settings get secure auto_download 2>/dev/null || echo UNKNOWN)"
                echo "OTA_UP=$(settings get secure auto_update 2>/dev/null || echo UNKNOWN)"
                echo "OTA_G=$(settings get global is_auto_update 2>/dev/null || echo UNKNOWN)"
                echo "OTA_STD=$(settings get global ota_disable_automatic_update 2>/dev/null || echo UNKNOWN)"
                if [ -d /data/ota_package ]; then
                  echo "OTA_FILES=$(ls -1 /data/ota_package 2>/dev/null | wc -l)"
                else
                  echo "OTA_FILES=0"
                fi
                echo "WSCAN=$(settings get global wifi_scan_always_enabled 2>/dev/null || echo UNKNOWN)"
                echo "WASST=$(settings get system wifi_assistant 2>/dev/null || echo UNKNOWN)"
                echo "AD_P=$(settings get global personalized_ad_enabled 2>/dev/null || echo UNKNOWN)"
                echo "UP_LOG=$(settings get secure upload_log_pref 2>/dev/null || echo UNKNOWN)"
                if [ -f '${PrivacySpecs.RESTORE_SCRIPT_PATH}' ] && [ ! -L '${PrivacySpecs.RESTORE_SCRIPT_PATH}' ]; then
                  echo "RSH_HASH=$(sha256sum '${PrivacySpecs.RESTORE_SCRIPT_PATH}' 2>/dev/null | awk '{print $1}')"
                  echo "RSH_OWN=$(stat -c '%u:%g' '${PrivacySpecs.RESTORE_SCRIPT_PATH}' 2>/dev/null || echo UNKNOWN)"
                else
                  echo "RSH_HASH=ABSENT"
                  echo "RSH_OWN=ABSENT"
                fi
                IX_OUT=$(cmd package resolve-activity -a android.intent.action.INSTALL_PACKAGE -t application/vnd.android.package-archive 2>/dev/null)
                if [ "${'$'}?" = "0" ]; then
                  echo "IX_DEF=$(printf '%s\n' "${'$'}IX_OUT" | grep -F -c '${PrivacySpecs.INSTALLERX_PACKAGE}')"
                else
                  echo "IX_DEF=UNKNOWN"
                fi
                echo "AFW_PKG=$(pm path ${PrivacySpecs.AFWALL_PACKAGE} 2>/dev/null | wc -l)"
                echo "ADA_PKG=$(pm path ${PrivacySpecs.ADAWAY_PACKAGE} 2>/dev/null | wc -l)"
                echo "IX_PKG=$(pm path ${PrivacySpecs.INSTALLERX_PACKAGE} 2>/dev/null | wc -l)"
            """.trimIndent()
            val auditMap = parseKeyValue(ShellRunner.runRoot(auditCmd).stdout)
            val osVer = auditMap["OS"].orEmpty().ifBlank { auditMap["MIUI"].orEmpty() }.ifBlank { auditMap["OS2"].orEmpty() }
            val isXiaomi = auditMap["OS"].orEmpty().isNotBlank() ||
                auditMap["MIUI"].orEmpty().isNotBlank() ||
                Build.BRAND.lowercase() in setOf("xiaomi", "redmi", "poco")

            val hasUser999: Boolean? = auditMap["U999"]?.toIntOrNull()?.let { it > 0 }
            val autoOtaLocked: Boolean? = if (
                listOf("OTA_DL", "OTA_UP", "OTA_G", "OTA_STD").any { auditMap[it] == "UNKNOWN" }
            ) {
                null
            } else {
                auditMap["OTA_DL"] == "0" &&
                    auditMap["OTA_UP"] == "0" &&
                    auditMap["OTA_G"] == "0" &&
                    auditMap["OTA_STD"] == "1"
            }

            val scriptVerified = auditMap["RSH_HASH"] == expectedScriptHash && auditMap["RSH_OWN"] == "0:0"

            val deviceState = DeviceAuditState(
                hyperOsVersion = osVer,
                isXiaomiRom = isXiaomi,
                hasRoot = true,
                hasUser999 = hasUser999,
                autoOtaLocked = autoOtaLocked,
                pendingOtaCount = auditMap["OTA_FILES"]?.toIntOrNull(),
                afwallInstalled = (auditMap["AFW_PKG"]?.toIntOrNull() ?: 0) > 0 || isPkgInstalledLocally(PrivacySpecs.AFWALL_PACKAGE),
                adawayInstalled = (auditMap["ADA_PKG"]?.toIntOrNull() ?: 0) > 0 || isPkgInstalledLocally(PrivacySpecs.ADAWAY_PACKAGE),
                installerXInstalled = (auditMap["IX_PKG"]?.toIntOrNull() ?: 0) > 0 || isPkgInstalledLocally(PrivacySpecs.INSTALLERX_PACKAGE),
                installerXIsDefault = auditMap["IX_DEF"]?.toIntOrNull()?.let { it > 0 },
                restoreScriptVerified = scriptVerified,
                wifiScanOff = when (auditMap["WSCAN"]) { "0" -> true; "1" -> false; else -> null },
                wifiAssistantOff = when (auditMap["WASST"]) { "0" -> true; "1" -> false; else -> null },
                adPersonalizedOff = when (auditMap["AD_P"]) { "0" -> true; "1" -> false; else -> null },
                uploadLogOff = when (auditMap["UP_LOG"]) { "0" -> true; "1" -> false; else -> null },
                audited = true
            )

            // 2. Scan User 0 & User 999 packages strictly (distinguish probe failure from empty)
            val u0eRes = ShellRunner.runRoot("pm list packages --user 0 -e")
            val u0dRes = ShellRunner.runRoot("pm list packages --user 0 -d")
            val u0Ok = u0eRes.isSuccess && u0dRes.isSuccess
            val u0Enabled = if (u0Ok) parsePackageSet(u0eRes.stdout) else emptySet()
            val u0Disabled = if (u0Ok) parsePackageSet(u0dRes.stdout) else emptySet()

            var u9Ok = false
            var u9Enabled = emptySet<String>()
            var u9Disabled = emptySet<String>()
            if (hasUser999 == true) {
                val u9eRes = ShellRunner.runRoot("pm list packages --user 999 -e")
                val u9dRes = ShellRunner.runRoot("pm list packages --user 999 -d")
                u9Ok = u9eRes.isSuccess && u9dRes.isSuccess
                if (u9Ok) {
                    u9Enabled = parsePackageSet(u9eRes.stdout)
                    u9Disabled = parsePackageSet(u9dRes.stdout)
                }
            }

            val pkgStatuses = PrivacySpecs.TELEMETRY_PACKAGES.map { spec ->
                val p = spec.packageName
                val inst0 = if (u0Ok) (p in u0Enabled || p in u0Disabled) else null
                val dis0 = if (u0Ok) (p in u0Disabled) else null
                val inst9 = when {
                    hasUser999 == false -> false
                    hasUser999 == true && u9Ok -> (p in u9Enabled || p in u9Disabled)
                    else -> null
                }
                val dis9 = when {
                    hasUser999 == false -> false
                    hasUser999 == true && u9Ok -> (p in u9Disabled)
                    else -> null
                }
                TelemetryPkgStatus(
                    spec = spec,
                    installedU0 = inst0,
                    disabledU0 = dis0,
                    installedU999 = inst9,
                    disabledU999 = dis9,
                    selected = (inst0 == true) || (inst9 == true)
                )
            }

            // 3. Scan Firewall dynamic UIDs & verify AFWall+ profile XML + IPv4/IPv6 active chains
            val uidMapU0 = ShellRunner.runRoot("pm list packages -U --user 0").let {
                if (it.isSuccess) UidSafetyGuard.parsePmUidOutput(it.stdout, userId = 0) else emptyMap()
            }
            val uidMapU999 = if (hasUser999 == true) {
                ShellRunner.runRoot("pm list packages -U --user 999").let {
                    if (it.isSuccess) UidSafetyGuard.parsePmUidOutput(it.stdout, userId = 999) else emptyMap()
                }
            } else {
                emptyMap()
            }

            val xmlProbe = ShellRunner.runRoot(
                "if [ -f '${PrivacySpecs.AFWALL_PROFILE_PREFS}' ]; then cat '${PrivacySpecs.AFWALL_PROFILE_PREFS}'; else echo '__MISSING__'; fi"
            )
            val profileInspection = if (!xmlProbe.isSuccess) {
                Result.failure(IllegalStateException("无法读取 AFWallPrefs.xml"))
            } else if (xmlProbe.stdout.trim() == "__MISSING__") {
                UidSafetyGuard.inspectAfwallProfileXml(null)
            } else {
                UidSafetyGuard.inspectAfwallProfileXml(xmlProbe.stdout)
            }

            val blockMode = profileInspection.getOrNull()?.blockMode.orEmpty()
            val blockedWifiUids = if (blockMode == "blacklist") {
                profileInspection.getOrNull()?.blockedWifiUids.orEmpty()
            } else {
                emptySet()
            }

            val iptCmd = """
                V4_OUT=$(iptables -S 2>/dev/null)
                if [ "${'$'}?" = "0" ]; then
                  echo "V4_HOOK=$(printf '%s\n' "${'$'}V4_OUT" | grep -E -c '^-A OUTPUT .* -j afwall$' || true)"
                  echo "V4_CNT=$(printf '%s\n' "${'$'}V4_OUT" | grep -E -c '^-A afwall' || true)"
                  echo "U1000_V4=$(printf '%s\n' "${'$'}V4_OUT" | grep -E -c 'uid-owner (1000|99901000)([[:space:]]|$)' || true)"
                else
                  echo "V4_HOOK=UNKNOWN"
                  echo "V4_CNT=UNKNOWN"
                  echo "U1000_V4=UNKNOWN"
                fi
                V6_OUT=$(ip6tables -S 2>/dev/null)
                if [ "${'$'}?" = "0" ]; then
                  echo "V6_HOOK=$(printf '%s\n' "${'$'}V6_OUT" | grep -E -c '^-A OUTPUT .* -j afwall$' || true)"
                  echo "V6_CNT=$(printf '%s\n' "${'$'}V6_OUT" | grep -E -c '^-A afwall' || true)"
                  echo "U1000_V6=$(printf '%s\n' "${'$'}V6_OUT" | grep -E -c 'uid-owner (1000|99901000)([[:space:]]|$)' || true)"
                else
                  echo "V6_HOOK=UNKNOWN"
                  echo "V6_CNT=UNKNOWN"
                  echo "U1000_V6=UNKNOWN"
                fi
            """.trimIndent()
            val iptMap = parseKeyValue(ShellRunner.runRoot(iptCmd).stdout)
            val u1000v4 = iptMap["U1000_V4"]?.toIntOrNull()
            val u1000v6 = iptMap["U1000_V6"]?.toIntOrNull()

            val fwTargets = PrivacySpecs.FIREWALL_TARGETS.map { spec ->
                val rawU0 = uidMapU0[spec.packageName]?.takeIf { UidSafetyGuard.isSafeToBlockUid(it) }
                val rawU999 = uidMapU999[spec.packageName]?.takeIf { UidSafetyGuard.isSafeToBlockUid(it) }
                val safeList = listOfNotNull(rawU0, rawU999)
                val already = blockMode == "blacklist" && safeList.isNotEmpty() && safeList.all { it in blockedWifiUids }
                FirewallTargetStatus(
                    spec = spec,
                    uidU0 = rawU0,
                    uidU999 = rawU999,
                    alreadyBlockedInBlacklist = already,
                    selected = safeList.isNotEmpty() && spec.defaultSelected
                )
            }

            val fwState = FirewallAuditState(
                afwallInstalled = deviceState.afwallInstalled,
                blockMode = blockMode,
                profileXmlError = profileInspection.exceptionOrNull()?.message,
                ipv4OutputHook = iptMap["V4_HOOK"]?.toIntOrNull()?.let { it > 0 },
                ipv6OutputHook = iptMap["V6_HOOK"]?.toIntOrNull()?.let { it > 0 },
                ipv4RuleCount = iptMap["V4_CNT"]?.toIntOrNull(),
                ipv6RuleCount = iptMap["V6_CNT"]?.toIntOrNull(),
                uid1000RuleCount = if (u1000v4 != null && u1000v6 != null) u1000v4 + u1000v6 else null,
                targets = fwTargets
            )

            // 4. Scan Hosts strictly via /proc/self/mountinfo + local file inspection (ZERO network probes)
            val hostsInfoCmd = """
                if [ -r /proc/self/mountinfo ]; then
                  echo "MOUNTED=$(grep -F -c ' ${PrivacySpecs.HOSTS_DST} ' /proc/self/mountinfo || true)"
                else
                  echo "MOUNTED=UNKNOWN"
                fi
                if [ -f '${PrivacySpecs.MOUNT_MARKER_PATH}' ] && [ -f '${PrivacySpecs.HOSTS_DST}' ]; then
                  CUR_ID=$(stat -c '%d:%i' '${PrivacySpecs.HOSTS_DST}' 2>/dev/null || echo "")
                  REC_ID=$(cat '${PrivacySpecs.MOUNT_MARKER_PATH}' 2>/dev/null || echo "")
                  if [ -n "${'$'}CUR_ID" ] && [ "${'$'}CUR_ID" = "${'$'}REC_ID" ]; then
                    echo "OWNED=1"
                  else
                    echo "OWNED=0"
                  fi
                else
                  echo "OWNED=0"
                fi
                if [ -r '${PrivacySpecs.HOSTS_DST}' ]; then
                  echo "LINES=$(wc -l < '${PrivacySpecs.HOSTS_DST}' 2>/dev/null || echo UNKNOWN)"
                else
                  echo "LINES=UNKNOWN"
                fi
            """.trimIndent()
            val hostsInfo = parseKeyValue(ShellRunner.runRoot(hostsInfoCmd).stdout)
            val domainRegex = (PrivacySpecs.EXTRA_HOSTS_DOMAINS + PrivacySpecs.PROTECTED_DOMAINS)
                .joinToString("|") { it.replace(".", "\\.") }
            val matchedHostsRes = ShellRunner.runRoot(
                "if [ -r '${PrivacySpecs.HOSTS_DST}' ]; then grep -i -E '($domainRegex)' '${PrivacySpecs.HOSTS_DST}' || true; else exit 2; fi"
            )
            val hostsState = HostsAuditState(
                adawayInstalled = deviceState.adawayInstalled,
                isMemoryMounted = hostsInfo["MOUNTED"]?.toIntOrNull()?.let { it > 0 },
                ownedByWizard = hostsInfo["OWNED"]?.toIntOrNull()?.let { it > 0 },
                hostsLineCount = hostsInfo["LINES"]?.toIntOrNull(),
                missingExtraDomains = if (matchedHostsRes.isSuccess) HostsHelper.findMissingDomains(matchedHostsRes.stdout) else null,
                blockedProtectedDomains = if (matchedHostsRes.isSuccess) HostsHelper.findBlockedProtectedDomains(matchedHostsRes.stdout) else null
            )

            Triple(deviceState, pkgStatuses, fwState to hostsState)
        }

    suspend fun lockAutoOta(): LogEntry = withContext(Dispatchers.IO) {
        snapshotSettingsIfAbsent(
            listOf(
                "secure:auto_download",
                "secure:auto_update",
                "global:is_auto_update",
                "global:ota_disable_automatic_update"
            )
        )
        val cmd = """
            set -e
            settings put secure auto_download 0
            settings put secure auto_update 0
            settings put global is_auto_update 0
            settings put global ota_disable_automatic_update 1
            echo "DL=$(settings get secure auto_download)"
            echo "UP=$(settings get secure auto_update)"
            echo "G=$(settings get global is_auto_update)"
            echo "STD=$(settings get global ota_disable_automatic_update)"
        """.trimIndent()
        val res = ShellRunner.runRoot(cmd)
        val kv = parseKeyValue(res.stdout)
        val verified = res.isSuccess && kv["DL"] == "0" && kv["UP"] == "0" && kv["G"] == "0" && kv["STD"] == "1"
        LogEntry(
            time = nowTime(),
            stepTitle = "步骤 1 · 锁死自动 OTA",
            ok = verified,
            message = if (verified) {
                "4 项自动更新标志均已写入并回读核验通过（保留 com.android.updater 防异常）。"
            } else {
                "写入或回读核验未完全通过（DL=${kv["DL"]}, UP=${kv["UP"]}, G=${kv["G"]}, STD=${kv["STD"]}）：${res.stderr}"
            }
        )
    }

    suspend fun disableSelectedTelemetry(selectedPackages: List<String>, hasUser999: Boolean): LogEntry =
        withContext(Dispatchers.IO) {
            val validPkgs = selectedPackages.filter { isValidPackageName(it) }
            if (validPkgs.isEmpty()) {
                return@withContext LogEntry(nowTime(), "步骤 2 · 禁用遥测组件", false, "未勾选任何已安装组件。")
            }

            // Record pre-change package state into snapshot BEFORE disabling
            val u0Enabled = parsePackageSet(ShellRunner.runRoot("pm list packages --user 0 -e").stdout)
            val u9Enabled = if (hasUser999) parsePackageSet(ShellRunner.runRoot("pm list packages --user 999 -e").stdout) else emptySet()
            val snapshotEntries = mutableMapOf<String, String>()
            for (pkg in validPkgs) {
                if (pkg in u0Enabled) snapshotEntries["pkg.u0.$pkg"] = "enabled"
                if (pkg in u9Enabled) snapshotEntries["pkg.u999.$pkg"] = "enabled"
            }
            recordSnapshotIfAbsent(snapshotEntries)

            val sb = StringBuilder()
            sb.append("FAIL=0\n")
            for (pkg in validPkgs) {
                sb.append("if pm list packages --user 0 2>/dev/null | grep -Fx -q 'package:").append(pkg).append("'; then\n")
                sb.append("  pm disable-user --user 0 ").append(pkg).append(" >/dev/null 2>&1 || FAIL=1\n")
                sb.append("  am force-stop --user 0 ").append(pkg).append(" >/dev/null 2>&1 || true\n")
                sb.append("fi\n")
                if (hasUser999) {
                    sb.append("if pm list packages --user 999 2>/dev/null | grep -Fx -q 'package:").append(pkg).append("'; then\n")
                    sb.append("  pm disable-user --user 999 ").append(pkg).append(" >/dev/null 2>&1 || FAIL=1\n")
                    sb.append("  am force-stop --user 999 ").append(pkg).append(" >/dev/null 2>&1 || true\n")
                    sb.append("fi\n")
                }
            }
            sb.append("echo \"FAIL=${'$'}FAIL\"\n")
            sb.append("echo \"ANALYTICS_PROCS=$(ps -A -o NAME 2>/dev/null | grep -Fx -c 'com.miui.analytics' || true)\"\n")

            val res = ShellRunner.runRoot(sb.toString(), timeoutSec = 25)
            val kv = parseKeyValue(res.stdout)
            val failed = kv["FAIL"] != "0" || !res.isSuccess
            val procs = kv["ANALYTICS_PROCS"] ?: "UNKNOWN"
            LogEntry(
                time = nowTime(),
                stepTitle = "步骤 2 · 禁用遥测 + 双开补刀",
                ok = !failed,
                message = if (!failed) {
                    "已禁用 ${validPkgs.size} 个选中组件（含 User 999 精确核查），当前 com.miui.analytics 活跃进程：$procs 个。"
                } else {
                    "部分组件禁用返回错误（analytics 进程=$procs）：${res.stderr}"
                }
            )
        }

    /**
     * P0-02, P0-03, P1-01, P1-02, P1-03 全面修复版：
     * - 接收包名列表并在写入前实时重查 `pm list packages -U`（拒绝过时缓存 UID）；
     * - 检查 sharedUserId 冲突，防止误封未选中的共 UID 应用；
     * - 先 force-stop AFWall+ 再原子备份并读取两个上游 XML 文件（AFWallPrefs.xml + dev.ukanth.ufirewall_preferences.xml）；
     * - 拒绝覆盖白名单模式或损坏 XML，绝不吞失败；
     * - 写入后强制校验 IPv4/IPv6 OUTPUT hook 且 uid-owner 1000 为 0。
     */
    suspend fun applyAfwallBlacklist(selectedPackages: List<String>, hasUser999: Boolean): LogEntry =
        withContext(Dispatchers.IO) {
            val selectedSet = selectedPackages.filter { isValidPackageName(it) }.toSet()
            if (selectedSet.isEmpty()) {
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "未勾选任何防火墙目标应用。")
            }

            // 1. Fresh live package->UID resolution right before mutation (P1-03)
            val u0Res = ShellRunner.runRoot("pm list packages -U --user 0")
            if (!u0Res.isSuccess) {
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "实时读取本机 UID 映射失败，已中止：${u0Res.stderr}")
            }
            val mapU0 = UidSafetyGuard.parsePmUidOutput(u0Res.stdout, userId = 0)
            val conflictsU0 = UidSafetyGuard.findSharedUidConflicts(selectedSet, mapU0)
            if (conflictsU0.isNotEmpty()) {
                val desc = conflictsU0.entries.joinToString("; ") { (uid, others) -> "UID $uid 共享于 ${others.joinToString(",")}" }
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "检测到共享 UID 冲突，为防误伤未选应用已中止：$desc")
            }

            val mapU999 = if (hasUser999) {
                val u9Res = ShellRunner.runRoot("pm list packages -U --user 999")
                if (!u9Res.isSuccess) {
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "实时读取双开 User 999 UID 失败，已中止：${u9Res.stderr}")
                }
                val parsed = UidSafetyGuard.parsePmUidOutput(u9Res.stdout, userId = 999)
                val conflictsU9 = UidSafetyGuard.findSharedUidConflicts(selectedSet, parsed)
                if (conflictsU9.isNotEmpty()) {
                    val desc = conflictsU9.entries.joinToString("; ") { (uid, others) -> "UID $uid 共享于 ${others.joinToString(",")}" }
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "双开空间存在共享 UID 冲突，已中止：$desc")
                }
                parsed
            } else {
                emptyMap()
            }

            val resolvedUids = UidSafetyGuard.filterSafeUids(
                selectedSet.mapNotNull { mapU0[it] } + selectedSet.mapNotNull { mapU999[it] }
            )
            if (resolvedUids.isEmpty()) {
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "未解析到可安全封禁的合法 UID（已强制排除 UID 1000 及 <10000 系统 UID）。")
            }

            // 2. Force-stop AFWall+ FIRST, verify data dir & owner, take consistent backups (fail closed, NO `|| true`!)
            val profPath = PrivacySpecs.AFWALL_PROFILE_PREFS
            val globPath = PrivacySpecs.AFWALL_GLOBAL_PREFS
            val profBak = "${PrivacySpecs.BACKUP_DIR}/AFWallPrefs.xml.bak"
            val globBak = "${PrivacySpecs.BACKUP_DIR}/ufirewall_preferences.xml.bak"

            val prepCmd = """
                set -e
                OWNER=$(stat -c '%u:%g' /data/data/${PrivacySpecs.AFWALL_PACKAGE})
                [ -n "${'$'}OWNER" ]
                am force-stop ${PrivacySpecs.AFWALL_PACKAGE}
                mkdir -p '${PrivacySpecs.BACKUP_DIR}'
                if [ -f '$profPath' ] && [ ! -f '$profBak' ]; then
                  cp -p '$profPath' '$profBak'
                fi
                if [ -f '$globPath' ] && [ ! -f '$globBak' ]; then
                  cp -p '$globPath' '$globBak'
                fi
                echo "OWNER=${'$'}OWNER"
                echo "PROF_EXISTS=$( [ -f '$profPath' ] && echo 1 || echo 0 )"
                echo "GLOB_EXISTS=$( [ -f '$globPath' ] && echo 1 || echo 0 )"
            """.trimIndent()
            val prepRes = ShellRunner.runRoot(prepCmd)
            if (!prepRes.isSuccess) {
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "停止 AFWall+ 或备份原配置失败，已安全中止：${prepRes.combined}")
            }
            val prepKv = parseKeyValue(prepRes.stdout)
            val owner = prepKv["OWNER"].orEmpty()
            if (!Regex("""^\d+:\d+$""").matches(owner)) {
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "无法确定 AFWall+ 目录属主（$owner），已中止。")
            }

            val existingProfXml: String? = if (prepKv["PROF_EXISTS"] == "1") {
                val r = ShellRunner.runRoot("cat '$profPath'")
                if (!r.isSuccess) {
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "无法读取现有 AFWallPrefs.xml，已拒绝覆盖：${r.stderr}")
                }
                r.stdout
            } else null

            val existingGlobXml: String? = if (prepKv["GLOB_EXISTS"] == "1") {
                val r = ShellRunner.runRoot("cat '$globPath'")
                if (!r.isSuccess) {
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "无法读取现有全局配置 XML，已拒绝覆盖：${r.stderr}")
                }
                r.stdout
            } else null

            // 3. Real XML DOM merge with strict whitelist refusal & UID 1000 scrubbing
            val mergedProf = when (val out = UidSafetyGuard.mergeAfwallProfileXml(existingProfXml, resolvedUids)) {
                is XmlMergeOutcome.Success -> out.xml
                is XmlMergeOutcome.Refused -> return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, out.reason)
            }
            val mergedGlob = when (val out = UidSafetyGuard.mergeAfwallGlobalPrefsXml(existingGlobXml)) {
                is XmlMergeOutcome.Success -> out.xml
                is XmlMergeOutcome.Refused -> return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, out.reason)
            }

            val tmpProf = uniqueTempFile("afwall_prof")
            val tmpGlob = uniqueTempFile("afwall_glob")
            try {
                tmpProf.writeText(mergedProf, Charsets.UTF_8)
                tmpGlob.writeText(mergedGlob, Charsets.UTF_8)

                // Record snapshot markers
                recordSnapshotIfAbsent(
                    mapOf(
                        "afwall.modified" to "1",
                        "afwall.prof_had_original" to (prepKv["PROF_EXISTS"] ?: "0"),
                        "afwall.glob_had_original" to (prepKv["GLOB_EXISTS"] ?: "0")
                    )
                )

                // Atomic replace inside shared_prefs/ with strict error checks + read-back verification
                val writeCmd = """
                    set -e
                    SP_DIR="/data/data/${PrivacySpecs.AFWALL_PACKAGE}/shared_prefs"
                    mkdir -p "${'$'}SP_DIR"
                    chown '$owner' "${'$'}SP_DIR"
                    chmod 771 "${'$'}SP_DIR"

                    cp '${tmpProf.absolutePath}' "${'$'}SP_DIR/AFWallPrefs.xml.new"
                    chown '$owner' "${'$'}SP_DIR/AFWallPrefs.xml.new"
                    chmod 660 "${'$'}SP_DIR/AFWallPrefs.xml.new"
                    rm -f "${'$'}SP_DIR/AFWallPrefs.xml.bak" 2>/dev/null || true
                    mv -f "${'$'}SP_DIR/AFWallPrefs.xml.new" '$profPath'
                    restorecon '$profPath' 2>/dev/null || true

                    cp '${tmpGlob.absolutePath}' "${'$'}SP_DIR/global.xml.new"
                    chown '$owner' "${'$'}SP_DIR/global.xml.new"
                    chmod 660 "${'$'}SP_DIR/global.xml.new"
                    rm -f "${'$'}SP_DIR/${PrivacySpecs.AFWALL_PACKAGE}_preferences.xml.bak" 2>/dev/null || true
                    mv -f "${'$'}SP_DIR/global.xml.new" '$globPath'
                    restorecon '$globPath' 2>/dev/null || true

                    dumpsys deviceidle whitelist +${PrivacySpecs.AFWALL_PACKAGE} >/dev/null 2>&1 || true
                    am broadcast -a android.intent.action.BOOT_COMPLETED -n ${PrivacySpecs.AFWALL_PACKAGE}/.broadcast.OnBootReceiver --user 0 >/dev/null 2>&1 || true
                    sleep 2
                """.trimIndent()
                val writeRes = ShellRunner.runRoot(writeCmd, timeoutSec = 25)
                if (!writeRes.isSuccess) {
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "写入 AFWall+ 配置失败：${writeRes.combined}")
                }
            } finally {
                tmpProf.delete()
                tmpGlob.delete()
            }

            // 4. Independent post-write verification (both IPv4 & IPv6 + UID 1000 == 0)
            val verifyCmd = """
                V4=$(iptables -S 2>/dev/null)
                V6=$(ip6tables -S 2>/dev/null)
                echo "V4_HOOK=$(printf '%s\n' "${'$'}V4" | grep -E -c '^-A OUTPUT .* -j afwall$' || true)"
                echo "V6_HOOK=$(printf '%s\n' "${'$'}V6" | grep -E -c '^-A OUTPUT .* -j afwall$' || true)"
                echo "V4_CNT=$(printf '%s\n' "${'$'}V4" | grep -E -c '^-A afwall' || true)"
                echo "V6_CNT=$(printf '%s\n' "${'$'}V6" | grep -E -c '^-A afwall' || true)"
                echo "U1000=$(( $(printf '%s\n' "${'$'}V4" | grep -E -c 'uid-owner (1000|99901000)([[:space:]]|$)' || true) + $(printf '%s\n' "${'$'}V6" | grep -E -c 'uid-owner (1000|99901000)([[:space:]]|$)' || true) ))"
            """.trimIndent()
            val vMap = parseKeyValue(ShellRunner.runRoot(verifyCmd).stdout)
            val v4Hook = (vMap["V4_HOOK"]?.toIntOrNull() ?: 0) > 0
            val v6Hook = (vMap["V6_HOOK"]?.toIntOrNull() ?: 0) > 0
            val v4Cnt = vMap["V4_CNT"]?.toIntOrNull() ?: 0
            val v6Cnt = vMap["V6_CNT"]?.toIntOrNull() ?: 0
            val u1000 = vMap["U1000"]?.toIntOrNull() ?: -1

            val bothActive = v4Hook && v6Hook && v4Cnt > 0 && v6Cnt > 0 && u1000 == 0
            val msg = when {
                u1000 != 0 -> "警告：检测到 UID 1000 异常规则数 ($u1000)，请立即打开 AFWall+ 核查！"
                bothActive -> "已安全写入 AFWallPrefs.xml 与全局开关文件，封禁 ${resolvedUids.size} 个 UID（${resolvedUids.joinToString(",")}）；IPv4($v4Cnt) / IPv6($v6Cnt) 双栈规则已生效，UID 1000=0。"
                else -> "配置已写入两个 XML 文件（封禁 ${resolvedUids.size} 个 UID），但当前双栈规则尚未完全加载（IPv4=$v4Cnt, IPv6=$v6Cnt）——请点右侧「AFWall+」手动点右上角「启用防火墙 / 应用规则」完成激活。"
            }
            LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", bothActive, msg)
        }

    /**
     * P0-01, P0-05, P1-06, P1-07 全面修复版：
     * - 绝不直接改写 AdAway SQLite app.db（零 WAL 损坏风险）；
     * - 绝不调用 ping 发起任何网络/DNS 请求（100% 纯离线）；
     * - 纯 Kotlin 解析与原子更新 /data/adb/hosts/hosts + 纯内存 mount --bind + 记录挂载所有权标记。
     */
    suspend fun applyHostsMemoryMount(): LogEntry = withContext(Dispatchers.IO) {
        val readCmd = """
            if [ -f '${PrivacySpecs.HOSTS_SRC}' ]; then
              cat '${PrivacySpecs.HOSTS_SRC}'
            elif [ -f '${PrivacySpecs.HOSTS_DST}' ]; then
              cat '${PrivacySpecs.HOSTS_DST}'
            else
              echo "127.0.0.1 localhost"
            fi
        """.trimIndent()
        val readRes = ShellRunner.runRoot(readCmd, timeoutSec = 20)
        if (!readRes.isSuccess) {
            return@withContext LogEntry(nowTime(), "步骤 4 · 内存 Hosts 挂载", false, "读取现有 hosts 失败：${readRes.stderr}")
        }

        val (updatedContent, addedDomains) = HostsHelper.appendMissingBlockingLines(readRes.stdout)
        val tmpHosts = uniqueTempFile("hosts_merged")
        try {
            tmpHosts.writeText(updatedContent, Charsets.UTF_8)

            val mountCmd = """
                set -e
                mkdir -p /data/adb/hosts '${PrivacySpecs.STATE_DIR}'
                if [ ! -f '${PrivacySpecs.HOSTS_SRC}' ]; then
                  cp '${tmpHosts.absolutePath}' '${PrivacySpecs.HOSTS_SRC}'
                else
                  # Keep inode stable if already bind-mounted so active mount immediately sees updated bytes
                  cat '${tmpHosts.absolutePath}' > '${PrivacySpecs.HOSTS_SRC}'
                fi
                chmod 644 '${PrivacySpecs.HOSTS_SRC}'
                chcon u:object_r:system_file:s0 '${PrivacySpecs.HOSTS_SRC}' 2>/dev/null || true

                if ! grep -F -q ' ${PrivacySpecs.HOSTS_DST} ' /proc/self/mountinfo 2>/dev/null; then
                  mount --bind '${PrivacySpecs.HOSTS_SRC}' '${PrivacySpecs.HOSTS_DST}'
                  stat -c '%d:%i' '${PrivacySpecs.HOSTS_SRC}' > '${PrivacySpecs.MOUNT_MARKER_PATH}'
                fi
                echo "MOUNTED=$(grep -F -c ' ${PrivacySpecs.HOSTS_DST} ' /proc/self/mountinfo || true)"
                echo "LINES=$(wc -l < '${PrivacySpecs.HOSTS_DST}')"
            """.trimIndent()
            val res = ShellRunner.runRoot(mountCmd, timeoutSec = 20)
            if (!res.isSuccess) {
                return@withContext LogEntry(nowTime(), "步骤 4 · 内存 Hosts 挂载", false, "写入或挂载内存 Hosts 失败：${res.combined}")
            }

            // Pure offline local verification of effective /system/etc/hosts
            val domainRegex = (PrivacySpecs.EXTRA_HOSTS_DOMAINS + PrivacySpecs.PROTECTED_DOMAINS)
                .joinToString("|") { it.replace(".", "\\.") }
            val verifyRes = ShellRunner.runRoot("grep -i -E '($domainRegex)' '${PrivacySpecs.HOSTS_DST}' || true")
            val stillMissing = HostsHelper.findMissingDomains(verifyRes.stdout)
            val blockedProtected = HostsHelper.findBlockedProtectedDomains(verifyRes.stdout)
            val kv = parseKeyValue(res.stdout)
            val mounted = (kv["MOUNTED"]?.toIntOrNull() ?: 0) > 0
            val ok = mounted && stillMissing.isEmpty() && blockedProtected.isEmpty()

            LogEntry(
                time = nowTime(),
                stepTitle = "步骤 4 · 内存 Hosts 挂载（纯离线）",
                ok = ok,
                message = "纯内存挂载=${if (mounted) "已生效" else "未挂载"}（共 ${kv["LINES"] ?: "?"} 行，本次补入 ${addedDomains.size} 域）；7 域缺失=${stillMissing.size}，核心云误伤=${blockedProtected.size}。如需持久化到 AdAway，点「复制 7 域」粘入 AdAway 阻止列表即可。"
            )
        } finally {
            tmpHosts.delete()
        }
    }

    /**
     * P1-10, P1-11, P1-12 修复版：
     * - 绝不静默修改 adb_wifi_enabled 或 adb_allowed_connection_time；
     * - 先做原值快照再写入 4 项隐私开关，并回读验证；
     * - 将恢复脚本原子写入本应用专属目录 /data/adb/hyperos_privacy_wizard/restore_privacy.sh 并校验 SHA-256。
     */
    suspend fun applyPrivacySwitchesAndRestoreScript(): LogEntry = withContext(Dispatchers.IO) {
        snapshotSettingsIfAbsent(
            listOf(
                "global:wifi_scan_always_enabled",
                "system:wifi_assistant",
                "global:personalized_ad_enabled",
                "secure:upload_log_pref"
            )
        )

        val scriptContent = HostsHelper.buildGenericRestoreScript()
        val expectedHash = HostsHelper.sha256Hex(scriptContent)
        val tmpScript = uniqueTempFile("restore_privacy")
        try {
            tmpScript.writeBytes(scriptContent.replace("\r\n", "\n").toByteArray(Charsets.UTF_8))

            val cmd = """
                set -e
                settings put global wifi_scan_always_enabled 0
                settings put system wifi_assistant 0
                settings put global personalized_ad_enabled 0
                settings put secure upload_log_pref 0
                mkdir -p '${PrivacySpecs.STATE_DIR}'
                chmod 700 '${PrivacySpecs.STATE_DIR}'
                rm -f '${PrivacySpecs.RESTORE_SCRIPT_PATH}'
                cp '${tmpScript.absolutePath}' '${PrivacySpecs.RESTORE_SCRIPT_PATH}.new'
                chown 0:0 '${PrivacySpecs.RESTORE_SCRIPT_PATH}.new'
                chmod 755 '${PrivacySpecs.RESTORE_SCRIPT_PATH}.new'
                mv -f '${PrivacySpecs.RESTORE_SCRIPT_PATH}.new' '${PrivacySpecs.RESTORE_SCRIPT_PATH}'
                echo "WSCAN=$(settings get global wifi_scan_always_enabled)"
                echo "WASST=$(settings get system wifi_assistant)"
                echo "AD_P=$(settings get global personalized_ad_enabled)"
                echo "UP_LOG=$(settings get secure upload_log_pref)"
                echo "HASH=$(sha256sum '${PrivacySpecs.RESTORE_SCRIPT_PATH}' | awk '{print $1}')"
            """.trimIndent()
            val res = ShellRunner.runRoot(cmd)
            val kv = parseKeyValue(res.stdout)
            val ok = res.isSuccess &&
                kv["WSCAN"] == "0" &&
                kv["WASST"] == "0" &&
                kv["AD_P"] == "0" &&
                kv["UP_LOG"] == "0" &&
                kv["HASH"] == expectedHash

            LogEntry(
                time = nowTime(),
                stepTitle = "步骤 5 · 隐私收口与恢复脚本",
                ok = ok,
                message = if (ok) {
                    "4 项隐私开关已回读核验关闭（未触碰无线调试安全策略），已部署并校验恢复脚本 ${PrivacySpecs.RESTORE_SCRIPT_PATH}。"
                } else {
                    "执行或回读核验失败：${res.combined}"
                }
            )
        } finally {
            tmpScript.delete()
        }
    }

    /**
     * P1-12 修复版：执行前校验文件为普通非符号链接文件、属主 root:root、SHA-256 与本应用内建脚本一致。
     * 若尚未部署则仅部署验证，绝不静默修改未选设置。
     */
    suspend fun runRestoreScriptNow(): LogEntry = withContext(Dispatchers.IO) {
        val expectedHash = HostsHelper.sha256Hex(HostsHelper.buildGenericRestoreScript())
        val checkCmd = """
            if [ -f '${PrivacySpecs.RESTORE_SCRIPT_PATH}' ] && [ ! -L '${PrivacySpecs.RESTORE_SCRIPT_PATH}' ]; then
              echo "OWN=$(stat -c '%u:%g' '${PrivacySpecs.RESTORE_SCRIPT_PATH}' 2>/dev/null)"
              echo "HASH=$(sha256sum '${PrivacySpecs.RESTORE_SCRIPT_PATH}' 2>/dev/null | awk '{print $1}')"
            else
              echo "OWN=ABSENT"
              echo "HASH=ABSENT"
            fi
        """.trimIndent()
        val chk = parseKeyValue(ShellRunner.runRoot(checkCmd).stdout)
        if (chk["OWN"] == "ABSENT") {
            return@withContext LogEntry(nowTime(), "重启安全恢复", false, "尚未部署恢复脚本：请先完成步骤 5 部署后再使用「重启恢复」。")
        }
        if (chk["OWN"] != "0:0" || chk["HASH"] != expectedHash) {
            return@withContext LogEntry(nowTime(), "重启安全恢复", false, "安全拦截：${PrivacySpecs.RESTORE_SCRIPT_PATH} 的属主或 SHA-256 与本应用预期不符，已拒绝以 Root 执行！请重新执行步骤 5 覆盖。")
        }

        val res = ShellRunner.runRoot("sh '${PrivacySpecs.RESTORE_SCRIPT_PATH}'", timeoutSec = 25)
        LogEntry(
            time = nowTime(),
            stepTitle = "重启安全恢复",
            ok = res.isSuccess,
            message = res.combined.ifBlank { "执行完成" }
        )
    }

    suspend fun runFullVerification(): List<VerificationItem> = withContext(Dispatchers.IO) {
        val (dev, pkgs, fwHosts) = runFullScan()
        val (fw, hosts) = fwHosts
        val analyticsProcs: Int? = if (dev.hasRoot) {
            val pRes = ShellRunner.runRoot("ps -A -o NAME 2>/dev/null")
            if (pRes.isSuccess) {
                pRes.stdout.lineSequence().count { it.trim() == "com.miui.analytics" }
            } else null
        } else null

        val installedU0 = pkgs.filter { it.installedU0 == true }
        val disabledU0 = installedU0.count { it.disabledU0 == true }
        val u999Leaks = pkgs.filter { it.installedU999 == true && it.disabledU999 == false }

        listOf(
            VerificationItem(
                "Root 权限环境",
                if (dev.hasRoot) CheckState.PASS else CheckState.FAIL,
                if (dev.hasRoot) "已获取 uid=0(root)" else "未授权 Root，请在 KernelSU / Magisk 放行"
            ),
            VerificationItem(
                "4 项自动 OTA 标志锁死",
                when (dev.autoOtaLocked) {
                    true -> CheckState.PASS
                    false -> CheckState.FAIL
                    null -> CheckState.UNKNOWN
                },
                when (dev.autoOtaLocked) {
                    true -> "全部 4 项 OTA 标志已锁死（挂起包 ${dev.pendingOtaCount ?: "未知"} 个）"
                    false -> "存在未关闭的 OTA 标志，请执行步骤 1"
                    null -> "状态未知（需 Root 或系统不支持读取）"
                }
            ),
            VerificationItem(
                "应用层遥测禁用 + 全双开核查",
                when {
                    !dev.hasRoot || analyticsProcs == null -> CheckState.UNKNOWN
                    installedU0.isNotEmpty() && disabledU0 == installedU0.size && u999Leaks.isEmpty() && analyticsProcs == 0 -> CheckState.PASS
                    else -> CheckState.FAIL
                },
                "机主禁用 $disabledU0/${installedU0.size}，User 999 活跃漏网=${u999Leaks.size}，com.miui.analytics 进程=${analyticsProcs ?: "未知"}"
            ),
            VerificationItem(
                "AFWall+ IPv4/IPv6 双栈 & UID 1000=0",
                when {
                    !dev.hasRoot || fw.ipv4OutputHook == null || fw.ipv6OutputHook == null || fw.uid1000RuleCount == null -> CheckState.UNKNOWN
                    fw.isDualStackActiveAndSafe -> CheckState.PASS
                    else -> CheckState.FAIL
                },
                "模式=${fw.blockMode.ifBlank { "未知" }}，IPv4=${fw.ipv4RuleCount ?: "?"}(hook=${fw.ipv4OutputHook})，IPv6=${fw.ipv6RuleCount ?: "?"}(hook=${fw.ipv6OutputHook})，UID 1000=${fw.uid1000RuleCount ?: "?"}"
            ),
            VerificationItem(
                "纯内存 Hosts 挂载 & 7 域 + 云放行",
                when {
                    !dev.hasRoot || hosts.isMemoryMounted == null || hosts.missingExtraDomains == null -> CheckState.UNKNOWN
                    hosts.isMemoryMounted && hosts.missingExtraDomains.isEmpty() && hosts.blockedProtectedDomains.orEmpty().isEmpty() -> CheckState.PASS
                    else -> CheckState.FAIL
                },
                "挂载=${hosts.isMemoryMounted ?: "未知"}（${hosts.hostsLineCount ?: "?"} 行），缺域=${hosts.missingExtraDomains?.size ?: "?"}，核心云误伤=${hosts.blockedProtectedDomains?.size ?: "?"}"
            ),
            VerificationItem(
                "隐私开关 & 恢复脚本完整性",
                when {
                    !dev.hasRoot || dev.wifiScanOff == null || dev.wifiAssistantOff == null -> CheckState.UNKNOWN
                    dev.wifiScanOff && dev.wifiAssistantOff && dev.adPersonalizedOff == true && dev.uploadLogOff == true && dev.restoreScriptVerified == true -> CheckState.PASS
                    else -> CheckState.FAIL
                },
                "WLAN扫描关=${dev.wifiScanOff}，弱网切关=${dev.wifiAssistantOff}，广告/日志关=${dev.adPersonalizedOff}/${dev.uploadLogOff}，脚本校验=${dev.restoreScriptVerified}"
            )
        )
    }

    /**
     * P1-13 修复版：基于 snapshot.properties 精确回滚由本工具做出的改动，并校验每项还原状态。
     */
    suspend fun rollbackAll(): LogEntry = withContext(Dispatchers.IO) {
        val snapRes = ShellRunner.runRoot("if [ -f '${PrivacySpecs.SNAPSHOT_PATH}' ]; then cat '${PrivacySpecs.SNAPSHOT_PATH}'; fi")
        val snap = parseKeyValue(snapRes.stdout)
        val notes = mutableListOf<String>()
        var allOk = true

        // 1. Restore ONLY packages that were recorded as enabled before this tool disabled them
        val pkgRestores = snap.filterKeys { it.startsWith("pkg.u0.") || it.startsWith("pkg.u999.") }
        if (pkgRestores.isNotEmpty()) {
            val sb = StringBuilder("FAIL=0\n")
            for ((k, v) in pkgRestores) {
                if (v != "enabled") continue
                val isU999 = k.startsWith("pkg.u999.")
                val user = if (isU999) "999" else "0"
                val pkg = k.removePrefix(if (isU999) "pkg.u999." else "pkg.u0.")
                if (!isValidPackageName(pkg)) continue
                sb.append("pm enable --user ").append(user).append(' ').append(pkg).append(" >/dev/null 2>&1 || FAIL=1\n")
            }
            sb.append("echo FAIL=${'$'}FAIL\n")
            val r = ShellRunner.runRoot(sb.toString(), timeoutSec = 25)
            val ok = r.isSuccess && parseKeyValue(r.stdout)["FAIL"] == "0"
            if (!ok) allOk = false
            notes.add("系统包还原(${pkgRestores.size}项): ${if (ok) "成功" else "部分失败"}")
        } else {
            notes.add("系统包: 无本向导禁用快照，跳过")
        }

        // 2. Restore recorded settings back to pre-change values (or delete if originally null)
        val settingKeys = snap.filterKeys { it.startsWith("set.") }
        if (settingKeys.isNotEmpty()) {
            val sb = StringBuilder("FAIL=0\n")
            for ((k, origVal) in settingKeys) {
                val nsAndKey = k.removePrefix("set.")
                val ns = nsAndKey.substringBefore(':', "")
                val key = nsAndKey.substringAfter(':', "")
                if (ns !in setOf("global", "secure", "system") || !Regex("""^[a-zA-Z0-9_]+$""").matches(key)) continue
                if (origVal == "__NULL__" || origVal == "null" || origVal.isBlank()) {
                    sb.append("settings delete $ns $key >/dev/null 2>&1 || FAIL=1\n")
                } else if (Regex("""^[a-zA-Z0-9._-]+$""").matches(origVal)) {
                    sb.append("settings put $ns $key $origVal >/dev/null 2>&1 || FAIL=1\n")
                }
            }
            sb.append("echo FAIL=${'$'}FAIL\n")
            val r = ShellRunner.runRoot(sb.toString())
            val ok = r.isSuccess && parseKeyValue(r.stdout)["FAIL"] == "0"
            if (!ok) allOk = false
            notes.add("系统开关还原(${settingKeys.size}项): ${if (ok) "成功" else "部分失败"}")
        }

        // 3. Restore AFWall+ backups atomically if modified by wizard
        if (snap["afwall.modified"] == "1") {
            val profPath = PrivacySpecs.AFWALL_PROFILE_PREFS
            val globPath = PrivacySpecs.AFWALL_GLOBAL_PREFS
            val profBak = "${PrivacySpecs.BACKUP_DIR}/AFWallPrefs.xml.bak"
            val globBak = "${PrivacySpecs.BACKUP_DIR}/ufirewall_preferences.xml.bak"
            val r = ShellRunner.runRoot(
                """
                set -e
                OWNER=$(stat -c '%u:%g' /data/data/${PrivacySpecs.AFWALL_PACKAGE})
                am force-stop ${PrivacySpecs.AFWALL_PACKAGE}
                if [ -f '$profBak' ]; then
                  cp -p '$profBak' '${profPath}.rst' && chown "${'$'}OWNER" '${profPath}.rst' && chmod 660 '${profPath}.rst' && mv -f '${profPath}.rst' '$profPath'
                  restorecon '$profPath' 2>/dev/null || true
                fi
                if [ -f '$globBak' ]; then
                  cp -p '$globBak' '${globPath}.rst' && chown "${'$'}OWNER" '${globPath}.rst' && chmod 660 '${globPath}.rst' && mv -f '${globPath}.rst' '$globPath'
                  restorecon '$globPath' 2>/dev/null || true
                fi
                dumpsys deviceidle whitelist -${PrivacySpecs.AFWALL_PACKAGE} >/dev/null 2>&1 || true
                """.trimIndent()
            )
            if (!r.isSuccess) allOk = false
            notes.add("AFWall+ 备份还原: ${if (r.isSuccess) "成功（请在 AFWall+ 点重新应用）" else "失败"}")
        }

        // 4. Unmount /system/etc/hosts ONLY if owned by this wizard (verified via mount marker)
        val umountRes = ShellRunner.runRoot(
            """
            if [ -f '${PrivacySpecs.MOUNT_MARKER_PATH}' ]; then
              REC_ID=$(cat '${PrivacySpecs.MOUNT_MARKER_PATH}' 2>/dev/null || echo "")
              CUR_ID=$(stat -c '%d:%i' '${PrivacySpecs.HOSTS_DST}' 2>/dev/null || echo "")
              if [ -n "${'$'}REC_ID" ] && [ "${'$'}REC_ID" = "${'$'}CUR_ID" ] && grep -F -q ' ${PrivacySpecs.HOSTS_DST} ' /proc/self/mountinfo 2>/dev/null; then
                if umount '${PrivacySpecs.HOSTS_DST}'; then
                  rm -f '${PrivacySpecs.MOUNT_MARKER_PATH}'
                  echo "UMOUNT=OK"
                else
                  echo "UMOUNT=BUSY"
                fi
              else
                echo "UMOUNT=NOT_OWNED"
              fi
            else
              echo "UMOUNT=SKIP"
            fi
            rm -f '${PrivacySpecs.RESTORE_SCRIPT_PATH}'
            """.trimIndent()
        )
        val umStatus = parseKeyValue(umountRes.stdout)["UMOUNT"] ?: "ERR"
        if (umStatus == "BUSY" || umStatus == "ERR") allOk = false
        notes.add(
            when (umStatus) {
                "OK" -> "内存 Hosts 挂载: 已卸载"
                "BUSY" -> "内存 Hosts 挂载: 卸载失败（文件忙，重启即可清除）"
                "NOT_OWNED" -> "内存 Hosts 挂载: 非本向导创建，已保留防误伤"
                else -> "内存 Hosts 挂载: 无需卸载"
            }
        )

        if (allOk) {
            ShellRunner.runRoot("rm -f '${PrivacySpecs.SNAPSHOT_PATH}' '${PrivacySpecs.BACKUP_DIR}/AFWallPrefs.xml.bak' '${PrivacySpecs.BACKUP_DIR}/ufirewall_preferences.xml.bak'")
        }

        LogEntry(
            time = nowTime(),
            stepTitle = "按快照回滚本向导改动",
            ok = allOk,
            message = notes.joinToString("；")
        )
    }

    private suspend fun snapshotSettingsIfAbsent(nsKeys: List<String>) {
        val sb = StringBuilder()
        for (nk in nsKeys) {
            val ns = nk.substringBefore(':')
            val key = nk.substringAfter(':')
            sb.append("V=$(settings get $ns $key 2>/dev/null || echo '__ERR__')\n")
            sb.append("echo \"set.$nk=${'$'}V\"\n")
        }
        val kv = parseKeyValue(ShellRunner.runRoot(sb.toString()).stdout)
            .filterValues { it != "__ERR__" }
            .mapValues { (_, v) -> if (v == "null" || v.isBlank()) "__NULL__" else v }
        recordSnapshotIfAbsent(kv)
    }

    private suspend fun recordSnapshotIfAbsent(entries: Map<String, String>) {
        if (entries.isEmpty()) return
        val existing = parseKeyValue(
            ShellRunner.runRoot("if [ -f '${PrivacySpecs.SNAPSHOT_PATH}' ]; then cat '${PrivacySpecs.SNAPSHOT_PATH}'; fi").stdout
        ).toMutableMap()
        var changed = false
        for ((k, v) in entries) {
            if (k !in existing) {
                existing[k] = v
                changed = true
            }
        }
        if (!changed) return
        val content = existing.entries.sortedBy { it.key }.joinToString("\n") { "${it.key}=${it.value}" } + "\n"
        val tmp = uniqueTempFile("snapshot")
        try {
            tmp.writeText(content, Charsets.UTF_8)
            ShellRunner.runRoot(
                "mkdir -p '${PrivacySpecs.STATE_DIR}' && chmod 700 '${PrivacySpecs.STATE_DIR}' && cp '${tmp.absolutePath}' '${PrivacySpecs.SNAPSHOT_PATH}.new' && chown 0:0 '${PrivacySpecs.SNAPSHOT_PATH}.new' && chmod 600 '${PrivacySpecs.SNAPSHOT_PATH}.new' && mv -f '${PrivacySpecs.SNAPSHOT_PATH}.new' '${PrivacySpecs.SNAPSHOT_PATH}'"
            )
        } finally {
            tmp.delete()
        }
    }

    private fun parseKeyValue(output: String): Map<String, String> {
        val map = linkedMapOf<String, String>()
        output.lineSequence().forEach { line ->
            val idx = line.indexOf('=')
            if (idx > 0) {
                map[line.substring(0, idx).trim()] = line.substring(idx + 1).trim()
            }
        }
        return map
    }

    private fun parsePackageSet(output: String): Set<String> =
        output.lineSequence()
            .map { it.trim() }
            .filter { it.startsWith("package:") }
            .map { it.removePrefix("package:") }
            .toSet()

    private fun isValidPackageName(pkg: String): Boolean =
        Regex("""^[a-zA-Z0-9._]+$""").matches(pkg)
}
