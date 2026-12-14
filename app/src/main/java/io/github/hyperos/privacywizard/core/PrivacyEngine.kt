package io.github.hyperos.privacywizard.core

import android.content.Context
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

/**
 * 进程级串行操作锁（修复 H10）：
 * 无论创建多少个 Activity / ViewModel 实例，所有 Root 写入与快照事务都共享同一把互斥锁。
 */
object OperationCoordinator {
    val mutex = Mutex()
}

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
    val analyticsProcessCount: Int? = null,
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
    val activeInKernelRules: Boolean? = null,
    val selected: Boolean = spec.defaultSelected
) {
    val isInstalled: Boolean get() = uidU0 != null || uidU999 != null
    val allSafeUids: List<Int>
        get() = UidSafetyGuard.filterSafeUids(listOfNotNull(uidU0, uidU999))
}

data class FirewallAuditState(
    val afwallInstalled: Boolean = false,
    val blockMode: String = "",
    val multiProfileEnabled: Boolean = false,
    val profileXmlError: String? = null,
    val uidInventoryError: String? = null,
    val ipv4OutputHook: Boolean? = null,
    val ipv6OutputHook: Boolean? = null,
    val ipv4RuleCount: Int? = null,
    val ipv6RuleCount: Int? = null,
    val protectedUidViolations: Int? = null,
    val targets: List<FirewallTargetStatus> = emptyList()
) {
    val isDualStackActiveAndSafe: Boolean
        get() = ipv4OutputHook == true &&
            ipv6OutputHook == true &&
            (ipv4RuleCount ?: 0) > 0 &&
            (ipv6RuleCount ?: 0) > 0 &&
            protectedUidViolations == 0 &&
            !multiProfileEnabled
}

data class HostsAuditState(
    val adawayInstalled: Boolean = false,
    val isMemoryMounted: Boolean? = null,
    val ownedByWizard: Boolean? = null,
    val hostsLineCount: Int? = null,
    val missingExtraDomains: List<String>? = null,
    val conflictingDomains: Map<String, Set<String>>? = null,
    val blockedProtectedDomains: List<String>? = null
) {
    val isCleanAndMounted: Boolean
        get() = isMemoryMounted == true &&
            missingExtraDomains?.isEmpty() == true &&
            conflictingDomains?.isEmpty() == true &&
            blockedProtectedDomains?.isEmpty() == true
}

enum class CheckState { PASS, FAIL, UNKNOWN }

data class VerificationItem(
    val label: String,
    val state: CheckState,
    val detail: String
)

data class FullScanSnapshot(
    val device: DeviceAuditState,
    val telemetryPkgs: List<TelemetryPkgStatus>,
    val firewall: FirewallAuditState,
    val hosts: HostsAuditState
)

private data class OnDeviceHostsProbe(
    val exists: Boolean,
    val lineCount: Int,
    val byteSize: Long,
    val sha256: String,
    val analysis: HostsAnalysis
)

class PrivacyEngine(private val context: Context) {

    private fun nowTime(): String =
        SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())

    private fun uniqueTempFile(prefix: String): File =
        File(context.cacheDir, "${prefix}_${UUID.randomUUID().toString().take(8)}.tmp")

    private fun isDeviceXiaomiRom(osProp: String, miuiProp: String): Boolean =
        osProp.isNotBlank() ||
            miuiProp.isNotBlank() ||
            Build.BRAND.lowercase() in setOf("xiaomi", "redmi", "poco")

    suspend fun runFullScan(): FullScanSnapshot = withContext(Dispatchers.IO) {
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
            return@withContext FullScanSnapshot(baseAudit, unknownPkgs, unknownFw, unknownHosts)
        }

        // 1. Device, ROM, OTA, privacy settings & analytics process audit (explicit UNKNOWN on probe error)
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
            read_setting() {
              OUT=$(settings get "${'$'}1" "${'$'}2" 2>/dev/null)
              if [ "${'$'}?" = "0" ]; then
                echo "${'$'}3=${'$'}OUT"
              else
                echo "${'$'}3=UNKNOWN"
              fi
            }
            read_setting secure auto_download OTA_DL
            read_setting secure auto_update OTA_UP
            read_setting global is_auto_update OTA_G
            read_setting global ota_disable_automatic_update OTA_STD
            if [ -d /data/ota_package ]; then
              OTA_LS=$(ls -1 /data/ota_package 2>/dev/null)
              if [ "${'$'}?" = "0" ]; then
                echo "OTA_FILES=$(printf '%s\n' "${'$'}OTA_LS" | awk 'NF { c++ } END { print c + 0 }')"
              else
                echo "OTA_FILES=UNKNOWN"
              fi
            else
              echo "OTA_FILES=0"
            fi
            read_setting global wifi_scan_always_enabled WSCAN
            read_setting system wifi_assistant WASST
            read_setting global personalized_ad_enabled AD_P
            read_setting secure upload_log_pref UP_LOG
            if [ -f '${PrivacySpecs.RESTORE_SCRIPT_PATH}' ] && [ ! -L '${PrivacySpecs.RESTORE_SCRIPT_PATH}' ]; then
              H_OUT=$(sha256sum '${PrivacySpecs.RESTORE_SCRIPT_PATH}' 2>/dev/null)
              H_RC=${'$'}?
              O_OUT=$(stat -c '%u:%g:%a' '${PrivacySpecs.RESTORE_SCRIPT_PATH}' 2>/dev/null)
              O_RC=${'$'}?
              if [ "${'$'}H_RC" = "0" ] && [ "${'$'}O_RC" = "0" ]; then
                echo "RSH_HASH=$(printf '%s\n' "${'$'}H_OUT" | awk '{print $1}')"
                echo "RSH_OWN=${'$'}O_OUT"
              else
                echo "RSH_HASH=UNKNOWN"
                echo "RSH_OWN=UNKNOWN"
              fi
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
            PS_OUT=$(ps -A -o NAME 2>/dev/null)
            if [ "${'$'}?" = "0" ]; then
              echo "AN_PROCS=$(printf '%s\n' "${'$'}PS_OUT" | grep -Fx -c 'com.miui.analytics')"
            else
              echo "AN_PROCS=UNKNOWN"
            fi
            echo "AFW_PKG=$(pm path ${PrivacySpecs.AFWALL_PACKAGE} 2>/dev/null | wc -l)"
            echo "ADA_PKG=$(pm path ${PrivacySpecs.ADAWAY_PACKAGE} 2>/dev/null | wc -l)"
            echo "IX_PKG=$(pm path ${PrivacySpecs.INSTALLERX_PACKAGE} 2>/dev/null | wc -l)"
        """.trimIndent()
        val auditRes = ShellRunner.runRoot(auditCmd)
        val auditMap = if (auditRes.isSuccess) parseKeyValue(auditRes.stdout) else emptyMap()
        val osProp = auditMap["OS"].orEmpty()
        val miuiProp = auditMap["MIUI"].orEmpty()
        val osVer = osProp.ifBlank { miuiProp }.ifBlank { auditMap["OS2"].orEmpty() }
        val isXiaomi = if (auditRes.isSuccess) isDeviceXiaomiRom(osProp, miuiProp) else null

        val hasUser999: Boolean? = auditMap["U999"]?.toIntOrNull()?.let { it > 0 }
        val otaVals = listOf("OTA_DL", "OTA_UP", "OTA_G", "OTA_STD").map { auditMap[it] }
        val autoOtaLocked: Boolean? = when {
            !auditRes.isSuccess || otaVals.any { it == null || it == "UNKNOWN" } -> null
            isXiaomi == false -> null
            otaVals[0] == "0" && otaVals[1] == "0" && otaVals[2] == "0" && otaVals[3] == "1" -> true
            otaVals.any { it == "null" || it.isNullOrBlank() } -> null
            else -> false
        }

        val rshHash = auditMap["RSH_HASH"]
        val rshOwn = auditMap["RSH_OWN"]
        val scriptVerified: Boolean? = when {
            !auditRes.isSuccess || rshHash == "UNKNOWN" || rshOwn == "UNKNOWN" -> null
            rshHash == "ABSENT" -> false
            else -> rshHash == expectedScriptHash && (rshOwn == "0:0:700" || rshOwn == "0:0:755")
        }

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
            wifiScanOff = parseZeroOneNullable(auditMap["WSCAN"]),
            wifiAssistantOff = parseZeroOneNullable(auditMap["WASST"]),
            adPersonalizedOff = parseZeroOneNullable(auditMap["AD_P"]),
            uploadLogOff = parseZeroOneNullable(auditMap["UP_LOG"]),
            analyticsProcessCount = auditMap["AN_PROCS"]?.toIntOrNull(),
            audited = true
        )

        // 2. Scan User 0 & User 999 packages strictly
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

        // 3. Scan Firewall dynamic UIDs, AFWall+ dual XMLs, and exact Kotlin iptables/ip6tables parsing
        val uidU0Res = ShellRunner.runRoot("pm list packages -U --user 0")
        val strictU0 = if (uidU0Res.isSuccess) UidSafetyGuard.parsePmUidOutputStrict(uidU0Res.stdout, 0) else null
        val strictU999 = if (hasUser999 == true) {
            val r = ShellRunner.runRoot("pm list packages -U --user 999")
            if (r.isSuccess) UidSafetyGuard.parsePmUidOutputStrict(r.stdout, 999) else null
        } else null

        val uidInvErr = buildList {
            if (strictU0 == null) add("主空间 UID 清单读取失败")
            else if (!strictU0.isClean) add("主空间 UID 清单异常（冲突=${strictU0.duplicateConflicts.size}, 畸形=${strictU0.malformedLines.size}）")
            if (hasUser999 == true) {
                if (strictU999 == null) add("User 999 UID 清单读取失败")
                else if (!strictU999.isClean) add("User 999 UID 清单异常")
            }
        }.joinToString("；").ifBlank { null }

        val xmlProbe = ShellRunner.runRoot(
            "if [ -f '${PrivacySpecs.AFWALL_PROFILE_PREFS}' ] && [ ! -L '${PrivacySpecs.AFWALL_PROFILE_PREFS}' ]; then cat '${PrivacySpecs.AFWALL_PROFILE_PREFS}'; elif [ -L '${PrivacySpecs.AFWALL_PROFILE_PREFS}' ]; then echo '__SYMLINK__'; else echo '__MISSING__'; fi"
        )
        val profileInspection = when {
            !xmlProbe.isSuccess -> Result.failure(IllegalStateException("无法完整读取 AFWallPrefs.xml"))
            xmlProbe.stdout.trim() == "__SYMLINK__" -> Result.failure(IllegalStateException("AFWallPrefs.xml 为异常符号链接"))
            xmlProbe.stdout.trim() == "__MISSING__" -> UidSafetyGuard.inspectAfwallProfileXml(null)
            else -> UidSafetyGuard.inspectAfwallProfileXml(xmlProbe.stdout)
        }

        val globProbe = ShellRunner.runRoot(
            "if [ -f '${PrivacySpecs.AFWALL_GLOBAL_PREFS}' ] && [ ! -L '${PrivacySpecs.AFWALL_GLOBAL_PREFS}' ]; then cat '${PrivacySpecs.AFWALL_GLOBAL_PREFS}'; elif [ -L '${PrivacySpecs.AFWALL_GLOBAL_PREFS}' ]; then echo '__SYMLINK__'; else echo '__MISSING__'; fi"
        )
        val globalInspection = when {
            !globProbe.isSuccess -> Result.failure(IllegalStateException("无法完整读取 AFWall+ 全局配置"))
            globProbe.stdout.trim() == "__SYMLINK__" -> Result.failure(IllegalStateException("全局配置文件为异常符号链接"))
            globProbe.stdout.trim() == "__MISSING__" -> UidSafetyGuard.inspectAfwallGlobalPrefsXml(null)
            else -> UidSafetyGuard.inspectAfwallGlobalPrefsXml(globProbe.stdout)
        }

        val blockMode = profileInspection.getOrNull()?.blockMode.orEmpty()
        val multiProfileEnabled = globalInspection.getOrNull()?.multiProfileEnabled == true
        val blockedWifiUids = if (blockMode == "blacklist") {
            profileInspection.getOrNull()?.blockedWifiUids.orEmpty()
        } else emptySet()

        val v4Res = ShellRunner.runRoot("iptables -S", timeoutSec = 10)
        val v6Res = ShellRunner.runRoot("ip6tables -S", timeoutSec = 10)
        val v4Parsed = if (v4Res.isSuccess) FirewallRuleParser.parseRules(v4Res.stdout) else null
        val v6Parsed = if (v6Res.isSuccess) FirewallRuleParser.parseRules(v6Res.stdout) else null

        val uidMapU0 = strictU0?.pkgToUid.orEmpty()
        val uidMapU999 = strictU999?.pkgToUid.orEmpty()
        val fwTargets = PrivacySpecs.FIREWALL_TARGETS.map { spec ->
            val rawU0 = uidMapU0[spec.packageName]?.takeIf { UidSafetyGuard.isSafeToBlockUid(it) }
            val rawU999 = uidMapU999[spec.packageName]?.takeIf { UidSafetyGuard.isSafeToBlockUid(it) }
            val safeList = listOfNotNull(rawU0, rawU999)
            val already = blockMode == "blacklist" && safeList.isNotEmpty() && safeList.all { it in blockedWifiUids }
            val inKernel: Boolean? = if (v4Parsed != null && v6Parsed != null && safeList.isNotEmpty()) {
                safeList.all { u -> v4Parsed.isUidBlocked(u) && v6Parsed.isUidBlocked(u) }
            } else null
            FirewallTargetStatus(
                spec = spec,
                uidU0 = rawU0,
                uidU999 = rawU999,
                alreadyBlockedInBlacklist = already,
                activeInKernelRules = inKernel,
                selected = safeList.isNotEmpty() && spec.defaultSelected
            )
        }

        val xmlErrCombined = listOfNotNull(
            profileInspection.exceptionOrNull()?.message,
            globalInspection.exceptionOrNull()?.message
        ).joinToString("；").ifBlank { null }

        val fwState = FirewallAuditState(
            afwallInstalled = deviceState.afwallInstalled,
            blockMode = blockMode,
            multiProfileEnabled = multiProfileEnabled,
            profileXmlError = xmlErrCombined,
            uidInventoryError = uidInvErr,
            ipv4OutputHook = v4Parsed?.hasOutputHook,
            ipv6OutputHook = v6Parsed?.hasOutputHook,
            ipv4RuleCount = v4Parsed?.afwallChainRuleCount,
            ipv6RuleCount = v6Parsed?.afwallChainRuleCount,
            protectedUidViolations = if (v4Parsed != null && v6Parsed != null) {
                v4Parsed.protectedUidViolations.size + v6Parsed.protectedUidViolations.size
            } else null,
            targets = fwTargets
        )

        // 4. Scan Hosts via on-device mountinfo + boot_id/mount_id/dev:ino marker + on-device awk (ZERO truncation!)
        val mountCmd = """
            if [ -r /proc/self/mountinfo ]; then
              M_ID=$(awk '${'$'}5 == "${PrivacySpecs.HOSTS_DST}" { id=${'$'}1 } END { print id }' /proc/self/mountinfo)
              if [ -n "${'$'}M_ID" ]; then
                echo "MOUNTED=1"
                echo "CUR_MOUNT_ID=${'$'}M_ID"
              else
                echo "MOUNTED=0"
                echo "CUR_MOUNT_ID="
              fi
            else
              echo "MOUNTED=UNKNOWN"
            fi
            echo "CUR_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo '')"
            echo "CUR_DEV_INO=$(stat -c '%d:%i' '${PrivacySpecs.HOSTS_DST}' 2>/dev/null || echo '')"
            if [ -f '${PrivacySpecs.MOUNT_MARKER_PATH}' ] && [ ! -L '${PrivacySpecs.MOUNT_MARKER_PATH}' ]; then
              sed 's/^/MK_/' '${PrivacySpecs.MOUNT_MARKER_PATH}' 2>/dev/null || true
            fi
        """.trimIndent()
        val mountRes = ShellRunner.runRoot(mountCmd)
        val mountKv = if (mountRes.isSuccess) parseKeyValue(mountRes.stdout) else emptyMap()
        val isMounted: Boolean? = when (mountKv["MOUNTED"]) {
            "1" -> true
            "0" -> false
            else -> null
        }
        val ownedByWizard: Boolean? = if (!mountRes.isSuccess) {
            null
        } else {
            val curBoot = mountKv["CUR_BOOT_ID"].orEmpty()
            val curMid = mountKv["CUR_MOUNT_ID"].orEmpty()
            val curDev = mountKv["CUR_DEV_INO"].orEmpty()
            isMounted == true &&
                curBoot.isNotEmpty() && curBoot == mountKv["MK_BOOT_ID"] &&
                curMid.isNotEmpty() && curMid == mountKv["MK_MOUNT_ID"] &&
                curDev.isNotEmpty() && curDev == mountKv["MK_DEV_INO"]
        }

        val hostsProbe = inspectHostsFileOnDevice(PrivacySpecs.HOSTS_DST).getOrNull()
        val hostsState = HostsAuditState(
            adawayInstalled = deviceState.adawayInstalled,
            isMemoryMounted = isMounted,
            ownedByWizard = ownedByWizard,
            hostsLineCount = hostsProbe?.lineCount,
            missingExtraDomains = hostsProbe?.analysis?.missingDomains,
            conflictingDomains = hostsProbe?.analysis?.conflictingDomains,
            blockedProtectedDomains = hostsProbe?.analysis?.blockedProtectedDomains
        )

        FullScanSnapshot(deviceState, pkgStatuses, fwState, hostsState)
    }

    /**
     * 基于单次 FullScanSnapshot 生成验收清单（修复 H11 双重扫描与 H06/H07 误判）。
     */
    fun buildVerificationItems(
        scan: FullScanSnapshot,
        selectedTelemetryPkgs: Set<String>
    ): List<VerificationItem> {
        val dev = scan.device
        val pkgs = scan.telemetryPkgs
        val fw = scan.firewall
        val hosts = scan.hosts

        val targeted = pkgs.filter {
            it.spec.packageName in selectedTelemetryPkgs ||
                (selectedTelemetryPkgs.isEmpty() && (it.installedU0 == true || it.installedU999 == true))
        }
        val pkgProbeUnknown = pkgs.any { it.installedU0 == null } ||
            (dev.hasUser999 == null) ||
            (dev.hasUser999 == true && pkgs.any { it.installedU999 == null })
        val installedTargetU0 = targeted.filter { it.installedU0 == true }
        val disabledTargetU0 = installedTargetU0.count { it.disabledU0 == true }
        val u999Leaks = targeted.filter { it.installedU999 == true && it.disabledU999 == false }
        val anProcs = dev.analyticsProcessCount

        return listOf(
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
                when {
                    dev.isXiaomiRom == false -> "非小米/HyperOS 固件，不适用厂商 OTA 键（已跳过）"
                    dev.autoOtaLocked == true -> "全部 4 项 OTA 标志已锁死（挂起包 ${dev.pendingOtaCount ?: "未知"} 个）"
                    dev.autoOtaLocked == false -> "存在未关闭的 OTA 标志，请执行步骤 1"
                    else -> "状态未知（存在未初始化或系统不支持读取的键）"
                }
            ),
            VerificationItem(
                "应用层遥测禁用 + 全双开核查",
                when {
                    !dev.hasRoot || pkgProbeUnknown || anProcs == null -> CheckState.UNKNOWN
                    installedTargetU0.isEmpty() && u999Leaks.isEmpty() && anProcs == 0 -> CheckState.PASS
                    disabledTargetU0 == installedTargetU0.size && u999Leaks.isEmpty() && anProcs == 0 -> CheckState.PASS
                    else -> CheckState.FAIL
                },
                "目标包机主禁用 $disabledTargetU0/${installedTargetU0.size}，User 999 漏网=${if (pkgProbeUnknown) "未知" else u999Leaks.size}，analytics 进程=${anProcs ?: "未知"}"
            ),
            VerificationItem(
                "AFWall+ 双栈规则 & 零系统 UID 违规",
                when {
                    !dev.hasRoot || fw.ipv4OutputHook == null || fw.ipv6OutputHook == null || fw.protectedUidViolations == null -> CheckState.UNKNOWN
                    fw.isDualStackActiveAndSafe -> CheckState.PASS
                    else -> CheckState.FAIL
                },
                "模式=${fw.blockMode.ifBlank { "未知" }}，IPv4=${fw.ipv4RuleCount ?: "?"}(hook=${fw.ipv4OutputHook})，IPv6=${fw.ipv6RuleCount ?: "?"}(hook=${fw.ipv6OutputHook})，受保护UID违规=${fw.protectedUidViolations ?: "?"}"
            ),
            VerificationItem(
                "纯内存 Hosts 挂载 & 7 域零冲突",
                when {
                    !dev.hasRoot || hosts.isMemoryMounted == null || hosts.missingExtraDomains == null || hosts.conflictingDomains == null -> CheckState.UNKNOWN
                    hosts.isCleanAndMounted -> CheckState.PASS
                    else -> CheckState.FAIL
                },
                "挂载=${hosts.isMemoryMounted ?: "未知"}（${hosts.hostsLineCount ?: "?"} 行），缺域=${hosts.missingExtraDomains?.size ?: "?"}，冲突=${hosts.conflictingDomains?.size ?: "?"}，核心云误伤=${hosts.blockedProtectedDomains?.size ?: "?"}"
            ),
            VerificationItem(
                "隐私开关 & 恢复脚本完整性",
                when {
                    !dev.hasRoot || dev.isXiaomiRom == false || dev.restoreScriptVerified == null -> CheckState.UNKNOWN
                    dev.wifiScanOff == null || dev.wifiAssistantOff == null || dev.adPersonalizedOff == null || dev.uploadLogOff == null -> CheckState.UNKNOWN
                    dev.wifiScanOff && dev.wifiAssistantOff && dev.adPersonalizedOff && dev.uploadLogOff && dev.restoreScriptVerified -> CheckState.PASS
                    else -> CheckState.FAIL
                },
                "WLAN扫描关=${dev.wifiScanOff}，弱网切关=${dev.wifiAssistantOff}，广告/日志关=${dev.adPersonalizedOff}/${dev.uploadLogOff}，脚本校验=${dev.restoreScriptVerified}"
            )
        )
    }

    suspend fun lockAutoOta(isXiaomiRom: Boolean?): LogEntry = withContext(Dispatchers.IO) {
        if (isXiaomiRom != true) {
            return@withContext LogEntry(nowTime(), "步骤 1 · 锁死自动 OTA", false, "当前设备未识别为小米/HyperOS 固件，已阻止写入小米厂商 OTA 键值。")
        }
        val snapResult = snapshotSettingsIfAbsent(PrivacySpecs.OTA_SETTING_KEYS)
        if (snapResult.isFailure) {
            return@withContext LogEntry(nowTime(), "步骤 1 · 锁死自动 OTA", false, "写入前创建原值快照失败，已安全中止（未修改系统）：${snapResult.exceptionOrNull()?.message}")
        }

        val cmd = """
            if ! settings put secure auto_download 0; then echo "ERR=auto_download"; exit 1; fi
            if ! settings put secure auto_update 0; then echo "ERR=auto_update"; exit 1; fi
            if ! settings put global is_auto_update 0; then echo "ERR=is_auto_update"; exit 1; fi
            if ! settings put global ota_disable_automatic_update 1; then echo "ERR=ota_disable"; exit 1; fi
            echo "DL=$(settings get secure auto_download)"
            echo "UP=$(settings get secure auto_update)"
            echo "G=$(settings get global is_auto_update)"
            echo "STD=$(settings get global ota_disable_automatic_update)"
        """.trimIndent()
        val res = ShellRunner.runRoot(cmd)
        val kv = if (res.isSuccess) parseKeyValue(res.stdout) else emptyMap()
        val verified = res.isSuccess && kv["DL"] == "0" && kv["UP"] == "0" && kv["G"] == "0" && kv["STD"] == "1"
        LogEntry(
            time = nowTime(),
            stepTitle = "步骤 1 · 锁死自动 OTA",
            ok = verified,
            message = if (verified) {
                "已完成原值快照，4 项自动更新标志均已写入并回读核验通过（保留 com.android.updater 防异常）。"
            } else {
                "写入或回读核验未完全通过（DL=${kv["DL"]}, UP=${kv["UP"]}, G=${kv["G"]}, STD=${kv["STD"]}）：${res.stderr}"
            }
        )
    }

    suspend fun disableSelectedTelemetry(selectedPackages: List<String>, hasUser999: Boolean?): LogEntry =
        withContext(Dispatchers.IO) {
            val validPkgs = selectedPackages.filter { it in PrivacySpecs.ALLOWED_SNAPSHOT_PACKAGES }.distinct()
            if (validPkgs.isEmpty()) {
                return@withContext LogEntry(nowTime(), "步骤 2 · 禁用遥测组件", false, "未勾选任何受支持的目标组件。")
            }
            if (hasUser999 == null) {
                return@withContext LogEntry(nowTime(), "步骤 2 · 禁用遥测组件", false, "User 999 双开用户探测未知，已中止以防漏检。")
            }

            // Require strict pre-change package enumeration before touching anything (B06 / H06)
            val u0eRes = ShellRunner.runRoot("pm list packages --user 0 -e")
            val u0dRes = ShellRunner.runRoot("pm list packages --user 0 -d")
            if (!u0eRes.isSuccess || !u0dRes.isSuccess) {
                return@withContext LogEntry(nowTime(), "步骤 2 · 禁用遥测组件", false, "读取机主包清单失败，已安全中止：${u0eRes.stderr.ifBlank { u0dRes.stderr }}")
            }
            val u0Enabled = parsePackageSet(u0eRes.stdout)
            val u0All = u0Enabled + parsePackageSet(u0dRes.stdout)

            var u9Enabled = emptySet<String>()
            var u9All = emptySet<String>()
            if (hasUser999) {
                val u9eRes = ShellRunner.runRoot("pm list packages --user 999 -e")
                val u9dRes = ShellRunner.runRoot("pm list packages --user 999 -d")
                if (!u9eRes.isSuccess || !u9dRes.isSuccess) {
                    return@withContext LogEntry(nowTime(), "步骤 2 · 禁用遥测组件", false, "读取双开 User 999 包清单失败，已安全中止。")
                }
                u9Enabled = parsePackageSet(u9eRes.stdout)
                u9All = u9Enabled + parsePackageSet(u9dRes.stdout)
            }

            val targetsU0 = validPkgs.filter { it in u0All }
            val targetsU9 = if (hasUser999) validPkgs.filter { it in u9All } else emptyList()
            if (targetsU0.isEmpty() && targetsU9.isEmpty()) {
                return@withContext LogEntry(nowTime(), "步骤 2 · 禁用遥测组件", false, "所选组件在本机未安装。")
            }

            val snapshotEntries = linkedMapOf<String, String>()
            for (pkg in targetsU0) {
                if (pkg in u0Enabled) snapshotEntries["pkg.u0.$pkg"] = "enabled"
            }
            for (pkg in targetsU9) {
                if (pkg in u9Enabled) snapshotEntries["pkg.u999.$pkg"] = "enabled"
            }
            if (snapshotEntries.isNotEmpty()) {
                val snapRes = recordSnapshotEntries(snapshotEntries)
                if (snapRes.isFailure) {
                    return@withContext LogEntry(nowTime(), "步骤 2 · 禁用遥测组件", false, "写入前保存包状态快照失败，已中止：${snapRes.exceptionOrNull()?.message}")
                }
            }

            val sb = StringBuilder("FAIL=0\n")
            for (pkg in targetsU0) {
                sb.append("if ! pm disable-user --user 0 ").append(pkg).append(" >/dev/null 2>&1; then FAIL=1; fi\n")
                sb.append("am force-stop --user 0 ").append(pkg).append(" >/dev/null 2>&1 || true\n")
            }
            for (pkg in targetsU9) {
                sb.append("if ! pm disable-user --user 999 ").append(pkg).append(" >/dev/null 2>&1; then FAIL=1; fi\n")
                sb.append("am force-stop --user 999 ").append(pkg).append(" >/dev/null 2>&1 || true\n")
            }
            sb.append("echo \"FAIL=${'$'}FAIL\"\n")

            val execRes = ShellRunner.runRoot(sb.toString(), timeoutSec = 25)
            val execOk = execRes.isSuccess && parseKeyValue(execRes.stdout)["FAIL"] == "0"

            // Independent post-mutation read-back verification (H06)
            val postU0d = ShellRunner.runRoot("pm list packages --user 0 -d")
            val postU9d = if (hasUser999 && targetsU9.isNotEmpty()) ShellRunner.runRoot("pm list packages --user 999 -d") else null
            val postPs = ShellRunner.runRoot("ps -A -o NAME 2>/dev/null")

            val u0DisabledAfter = if (postU0d.isSuccess) parsePackageSet(postU0d.stdout) else null
            val u9DisabledAfter = if (postU9d != null) {
                if (postU9d.isSuccess) parsePackageSet(postU9d.stdout) else null
            } else emptySet()
            val u0Missing = u0DisabledAfter?.let { set -> targetsU0.filter { it !in set } }
            val u9Missing = u9DisabledAfter?.let { set -> targetsU9.filter { it !in set } }
            val anProcs = if (postPs.isSuccess) postPs.stdout.lineSequence().count { it.trim() == "com.miui.analytics" } else null

            val allVerified = execOk && u0Missing != null && u0Missing.isEmpty() && u9Missing != null && u9Missing.isEmpty()
            LogEntry(
                time = nowTime(),
                stepTitle = "步骤 2 · 禁用遥测 + 双开补刀",
                ok = allVerified,
                message = if (allVerified) {
                    "已禁用并回读确认 ${targetsU0.size} 个主空间组件 + ${targetsU9.size} 个 User 999 组件，当前 com.miui.analytics 进程=${anProcs ?: "未知"}。"
                } else {
                    "部分组件禁用或回读验证未通过（主空间未禁用=${u0Missing?.size ?: "未知"}，双开未禁用=${u9Missing?.size ?: "未知"}）：${execRes.stderr}"
                }
            )
        }

    /**
     * AFWall+ 事务级安全配置（修复 B03 / B04 / B05 / B06 / B07 / B10 / H01 / H02 / H03）：
     * 1. 实时严格解析全量 UID，拒绝重复映射、畸形行、未解析包及 sharedUserId 冲突；
     * 2. 校验 AFWall+ 数据目录与 shared_prefs 非符号链接且属主严格等于 pm 查得的 AFWall+ UID；
     * 3. 存在未恢复的 Android SharedPreferences `.bak` 文件时硬拒绝（不破坏待恢复状态）；
     * 4. force-stop 后先完成双 XML 的完整 DOM 校验与合并（含白名单/缺失 BlockMode/多配置文件模式硬拒绝），再落盘事务备份与快照；
     * 5. 在 root 专属 0700 staging 目录构建并校验双文件 SHA-256，双文件事务替换（第二文件失败自动回滚第一文件）；
     * 6. 仅在双文件校验一致后写入 afwall_tx.meta 授权供恢复脚本核验，并用纯 Kotlin 解析器核查 IPv4/IPv6 双栈实际规则与零受保护 UID 违规。
     */
    suspend fun applyAfwallBlacklist(selectedPackages: List<String>, hasUser999: Boolean?): LogEntry =
        withContext(Dispatchers.IO) {
            val selectedSet = selectedPackages.filter { isValidPackageName(it) }.toSet()
            if (selectedSet.isEmpty()) {
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "未勾选任何防火墙目标应用。")
            }
            if (hasUser999 == null) {
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "User 999 状态未知，已安全中止。")
            }

            // 1. Strict live UID resolution (H01)
            val u0Res = ShellRunner.runRoot("pm list packages -U --user 0")
            if (!u0Res.isSuccess) {
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "实时读取本机 UID 清单失败，已中止：${u0Res.stderr}")
            }
            val strictU0 = UidSafetyGuard.parsePmUidOutputStrict(u0Res.stdout, userId = 0)
            if (!strictU0.isClean) {
                return@withContext LogEntry(
                    nowTime(),
                    "步骤 3 · 配置 AFWall+",
                    false,
                    "本机 UID 清单存在冲突或异常行（冲突=${strictU0.duplicateConflicts.size}，畸形=${strictU0.malformedLines.size}），已中止以防误封。"
                )
            }
            val afwallUid = strictU0.pkgToUid[PrivacySpecs.AFWALL_PACKAGE]
                ?: return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "未在主空间查到 AFWall+ (${PrivacySpecs.AFWALL_PACKAGE}) UID，请确认已安装。")

            val conflictsU0 = UidSafetyGuard.findSharedUidConflicts(selectedSet, strictU0.pkgToUid)
            if (conflictsU0.isNotEmpty()) {
                val desc = conflictsU0.entries.joinToString("; ") { (uid, others) -> "UID $uid 共享于 ${others.joinToString(",")}" }
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "检测到共享 UID 冲突，为防误伤未选应用已中止：$desc")
            }

            val strictU999 = if (hasUser999) {
                val u9Res = ShellRunner.runRoot("pm list packages -U --user 999")
                if (!u9Res.isSuccess) {
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "实时读取双开 User 999 UID 清单失败，已中止。")
                }
                val parsed = UidSafetyGuard.parsePmUidOutputStrict(u9Res.stdout, userId = 999)
                if (!parsed.isClean) {
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "User 999 UID 清单存在冲突或异常行，已中止。")
                }
                val conflictsU9 = UidSafetyGuard.findSharedUidConflicts(selectedSet, parsed.pkgToUid)
                if (conflictsU9.isNotEmpty()) {
                    val desc = conflictsU9.entries.joinToString("; ") { (uid, others) -> "UID $uid 共享于 ${others.joinToString(",")}" }
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "双开空间存在共享 UID 冲突，已中止：$desc")
                }
                parsed
            } else null

            val unresolved = selectedSet.filter { it !in strictU0.pkgToUid && it !in (strictU999?.pkgToUid.orEmpty()) }
            if (unresolved.isNotEmpty()) {
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "部分已勾选包无法实时解析到 UID（${unresolved.joinToString(",")}），已中止。")
            }

            val resolvedUids = UidSafetyGuard.filterSafeUids(
                selectedSet.mapNotNull { strictU0.pkgToUid[it] } +
                    selectedSet.mapNotNull { strictU999?.pkgToUid?.get(it) }
            )
            if (resolvedUids.isEmpty()) {
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "未解析到可安全封禁的合法 UID（已强制排除 UID 1000 及 <10000 系统 UID）。")
            }

            // 2. Verify data dir ancestry, non-symlink objects, exact owner == afwallUid, NO pending .bak recovery files (B04 / B05)
            val dataDir = "/data/data/${PrivacySpecs.AFWALL_PACKAGE}"
            val spDir = "$dataDir/shared_prefs"
            val profPath = PrivacySpecs.AFWALL_PROFILE_PREFS
            val globPath = PrivacySpecs.AFWALL_GLOBAL_PREFS
            val prepCmd = """
                if [ ! -d '$dataDir' ] || [ -L '$dataDir' ]; then echo "ERR=DATA_DIR_INVALID"; exit 1; fi
                DIR_UID=$(stat -c '%u' '$dataDir')
                DIR_GID=$(stat -c '%g' '$dataDir')
                if [ "${'$'}DIR_UID" != "$afwallUid" ]; then echo "ERR=OWNER_MISMATCH:${'$'}DIR_UID!=$afwallUid"; exit 1; fi
                if [ -e '$spDir' ]; then
                  if [ ! -d '$spDir' ] || [ -L '$spDir' ]; then echo "ERR=SP_DIR_INVALID"; exit 1; fi
                  SP_UID=$(stat -c '%u' '$spDir')
                  if [ "${'$'}SP_UID" != "$afwallUid" ]; then echo "ERR=SP_OWNER_MISMATCH"; exit 1; fi
                fi
                if [ -e '${profPath}.bak' ] || [ -e '${globPath}.bak' ]; then
                  echo "ERR=PENDING_SHAREDPREFS_BAK"
                  exit 1
                fi
                if [ -L '$profPath' ] || [ -L '$globPath' ]; then echo "ERR=TARGET_SYMLINK"; exit 1; fi
                if ! am force-stop ${PrivacySpecs.AFWALL_PACKAGE}; then echo "ERR=FORCE_STOP_FAIL"; exit 1; fi
                DOZE_OUT=$(dumpsys deviceidle whitelist 2>/dev/null)
                if [ "${'$'}?" = "0" ]; then
                  if printf '%s\n' "${'$'}DOZE_OUT" | grep -F -q ',${PrivacySpecs.AFWALL_PACKAGE},'; then
                    echo "DOZE_WAS=1"
                  else
                    echo "DOZE_WAS=0"
                  fi
                else
                  echo "ERR=DOZE_PROBE_FAIL"
                  exit 1
                fi
                echo "OWNER=${'$'}DIR_UID:${'$'}DIR_GID"
                if [ -f '$profPath' ]; then
                  echo "PROF_EXISTS=1"
                  echo "PROF_ORIG_SHA=$(sha256sum '$profPath' | awk '{print $1}')"
                else
                  echo "PROF_EXISTS=0"
                  echo "PROF_ORIG_SHA=ABSENT"
                fi
                if [ -f '$globPath' ]; then
                  echo "GLOB_EXISTS=1"
                  echo "GLOB_ORIG_SHA=$(sha256sum '$globPath' | awk '{print $1}')"
                else
                  echo "GLOB_EXISTS=0"
                  echo "GLOB_ORIG_SHA=ABSENT"
                fi
            """.trimIndent()
            val prepRes = ShellRunner.runRoot(prepCmd)
            val prepKv = parseKeyValue(prepRes.stdout)
            if (!prepRes.isSuccess) {
                val errCode = prepKv["ERR"].orEmpty()
                val hint = when (errCode) {
                    "PENDING_SHAREDPREFS_BAK" -> "检测到 AFWall+ 存在未完成的 SharedPreferences .bak 恢复文件，请先手动打开一次 AFWall+ 让系统完成恢复后再试。"
                    else -> "AFWall+ 目录安全校验或停止进程失败（$errCode）：${prepRes.stderr}"
                }
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, hint)
            }
            val owner = prepKv["OWNER"].orEmpty()
            val profExists = prepKv["PROF_EXISTS"] == "1"
            val globExists = prepKv["GLOB_EXISTS"] == "1"
            val profOrigSha = prepKv["PROF_ORIG_SHA"].orEmpty()
            val globOrigSha = prepKv["GLOB_ORIG_SHA"].orEmpty()
            val dozeWasWhitelisted = prepKv["DOZE_WAS"] ?: "0"

            // 3. Read & validate BOTH XMLs BEFORE taking any backups or mutating disk (B03 / B07 / H02)
            val existingProfXml: String? = if (profExists) {
                val r = ShellRunner.runRoot("cat '$profPath'")
                if (!r.isSuccess) {
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "无法完整读取现有 AFWallPrefs.xml，已拒绝覆盖：${r.stderr}")
                }
                r.stdout
            } else null

            val existingGlobXml: String? = if (globExists) {
                val r = ShellRunner.runRoot("cat '$globPath'")
                if (!r.isSuccess) {
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "无法完整读取现有全局配置 XML，已拒绝覆盖：${r.stderr}")
                }
                r.stdout
            } else null

            val mergedProf = when (val out = UidSafetyGuard.mergeAfwallProfileXml(existingProfXml, resolvedUids)) {
                is XmlMergeOutcome.Success -> out.xml
                is XmlMergeOutcome.Refused -> return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, out.reason)
            }
            val mergedGlob = when (val out = UidSafetyGuard.mergeAfwallGlobalPrefsXml(existingGlobXml)) {
                is XmlMergeOutcome.Success -> out.xml
                is XmlMergeOutcome.Refused -> return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, out.reason)
            }

            val appliedProfSha = HostsHelper.sha256Hex(mergedProf)
            val appliedGlobSha = HostsHelper.sha256Hex(mergedGlob)
            val profBak = "${PrivacySpecs.BACKUP_DIR}/AFWallPrefs.xml.orig"
            val globBak = "${PrivacySpecs.BACKUP_DIR}/ufirewall_preferences.xml.orig"
            val stgProf = "${PrivacySpecs.STAGING_DIR}/AFWallPrefs.xml.staged"
            val stgGlob = "${PrivacySpecs.STAGING_DIR}/ufirewall_preferences.xml.staged"

            val tmpProf = uniqueTempFile("afwall_prof")
            val tmpGlob = uniqueTempFile("afwall_glob")
            try {
                tmpProf.writeBytes(mergedProf.toByteArray(Charsets.UTF_8))
                tmpGlob.writeBytes(mergedGlob.toByteArray(Charsets.UTF_8))

                // 4. Stage both files inside root-only 0700 dir + create first-time verified backups (B04 / B05 / B07)
                val stageAndBackupCmd = """
                    if ! mkdir -p '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.BACKUP_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi
                    if ! chmod 700 '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.BACKUP_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi
                    if ! chown 0:0 '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.BACKUP_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi
                    if [ "$profExists" = "true" ] && [ ! -f '$profBak' ]; then
                      if ! cp -p '$profPath' '$profBak'; then exit 1; fi
                      if ! chmod 600 '$profBak'; then exit 1; fi
                      BAK_P_SHA=$(sha256sum '$profBak' | awk '{print $1}')
                      if [ "${'$'}BAK_P_SHA" != "$profOrigSha" ]; then echo "ERR=BAK_PROF_SHA"; exit 1; fi
                    fi
                    if [ "$globExists" = "true" ] && [ ! -f '$globBak' ]; then
                      if ! cp -p '$globPath' '$globBak'; then exit 1; fi
                      if ! chmod 600 '$globBak'; then exit 1; fi
                      BAK_G_SHA=$(sha256sum '$globBak' | awk '{print $1}')
                      if [ "${'$'}BAK_G_SHA" != "$globOrigSha" ]; then echo "ERR=BAK_GLOB_SHA"; exit 1; fi
                    fi
                    if ! cp '${tmpProf.absolutePath}' '$stgProf'; then exit 1; fi
                    if ! cp '${tmpGlob.absolutePath}' '$stgGlob'; then exit 1; fi
                    if ! chown '$owner' '$stgProf' '$stgGlob'; then exit 1; fi
                    if ! chmod 660 '$stgProf' '$stgGlob'; then exit 1; fi
                    STG_P_SHA=$(sha256sum '$stgProf' | awk '{print $1}')
                    STG_G_SHA=$(sha256sum '$stgGlob' | awk '{print $1}')
                    if [ "${'$'}STG_P_SHA" != "$appliedProfSha" ] || [ "${'$'}STG_G_SHA" != "$appliedGlobSha" ]; then
                      echo "ERR=STAGED_SHA_MISMATCH"
                      exit 1
                    fi
                    echo "STAGE=OK"
                """.trimIndent()
                val stageRes = ShellRunner.runRoot(stageAndBackupCmd, timeoutSec = 20)
                if (!stageRes.isSuccess) {
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "备份原配置或校验暂存文件失败，未改动 AFWall+：${stageRes.combined}")
                }

                // 5. Persist versioned snapshot with read-back verification BEFORE mutating AFWall+ (B06 / B07)
                val snapRes = recordSnapshotEntries(
                    entries = mapOf(
                        "afwall.modified" to "1",
                        "afwall.prof_had_original" to if (profExists) "1" else "0",
                        "afwall.glob_had_original" to if (globExists) "1" else "0",
                        "afwall.prof_orig_sha" to profOrigSha,
                        "afwall.glob_orig_sha" to globOrigSha,
                        "afwall.prof_applied_sha" to appliedProfSha,
                        "afwall.glob_applied_sha" to appliedGlobSha,
                        "afwall.doze_was_whitelisted" to dozeWasWhitelisted
                    ),
                    allowOverwriteKeys = setOf("afwall.prof_applied_sha", "afwall.glob_applied_sha")
                )
                if (snapRes.isFailure) {
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "落盘事务快照失败，已中止且未改动 AFWall+：${snapRes.exceptionOrNull()?.message}")
                }

                // 6. Commit both files atomically with explicit SELinux context + rollback of file 1 if file 2 fails (B04)
                val commitCmd = """
                    if [ ! -d '$spDir' ]; then
                      if ! mkdir -p '$spDir'; then exit 1; fi
                      if ! chown '$owner' '$spDir'; then exit 1; fi
                      if ! chmod 771 '$spDir'; then exit 1; fi
                      restorecon '$spDir' 2>/dev/null || chcon --reference='$dataDir' '$spDir' 2>/dev/null || true
                    fi
                    if [ -L '$spDir' ] || [ -L '$profPath' ] || [ -L '$globPath' ]; then echo "ERR=SYMLINK_RACE"; exit 1; fi
                    if ! chcon --reference='$spDir' '$stgProf' 2>/dev/null; then
                      if ! restorecon '$stgProf' 2>/dev/null; then
                        echo "WARN=SELINUX_PROF_UNSET"
                      fi
                    fi
                    if ! chcon --reference='$spDir' '$stgGlob' 2>/dev/null; then
                      if ! restorecon '$stgGlob' 2>/dev/null; then
                        echo "WARN=SELINUX_GLOB_UNSET"
                      fi
                    fi
                    if ! mv -f '$stgProf' '$profPath'; then echo "ERR=MV_PROF_FAIL"; exit 1; fi
                    if ! mv -f '$stgGlob' '$globPath'; then
                      # Compensating rollback of file 1
                      if [ "$profExists" = "true" ] && [ -f '$profBak' ]; then
                        cp -p '$profBak' '$stgProf' && chown '$owner' '$stgProf' && chmod 660 '$stgProf' && mv -f '$stgProf' '$profPath' || true
                      else
                        rm -f '$profPath' || true
                      fi
                      echo "ERR=MV_GLOB_FAIL"
                      exit 1
                    fi
                    CUR_P=$(sha256sum '$profPath' | awk '{print $1}')
                    CUR_G=$(sha256sum '$globPath' | awk '{print $1}')
                    if [ "${'$'}CUR_P" != "$appliedProfSha" ] || [ "${'$'}CUR_G" != "$appliedGlobSha" ]; then
                      echo "ERR=POST_COMMIT_SHA_MISMATCH"
                      exit 1
                    fi
                    if ! printf 'PROF_SHA=%s\nGLOB_SHA=%s\n' "$appliedProfSha" "$appliedGlobSha" > '${PrivacySpecs.AFWALL_TX_META_PATH}.new'; then exit 1; fi
                    if ! chown 0:0 '${PrivacySpecs.AFWALL_TX_META_PATH}.new'; then exit 1; fi
                    if ! chmod 600 '${PrivacySpecs.AFWALL_TX_META_PATH}.new'; then exit 1; fi
                    if ! mv -f '${PrivacySpecs.AFWALL_TX_META_PATH}.new' '${PrivacySpecs.AFWALL_TX_META_PATH}'; then exit 1; fi
                    if ! dumpsys deviceidle whitelist +${PrivacySpecs.AFWALL_PACKAGE} >/dev/null 2>&1; then
                      echo "DOZE_ADD=FAIL"
                    else
                      echo "DOZE_ADD=OK"
                    fi
                    if ! am broadcast -a android.intent.action.BOOT_COMPLETED -n ${PrivacySpecs.AFWALL_PACKAGE}/.broadcast.OnBootReceiver --user 0 >/dev/null 2>&1; then
                      echo "BCAST=FAIL"
                    else
                      echo "BCAST=OK"
                    fi
                    sleep 2
                """.trimIndent()
                val commitRes = ShellRunner.runRoot(commitCmd, timeoutSec = 25)
                if (!commitRes.isSuccess) {
                    return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "原子替换 AFWall+ 配置失败：${commitRes.combined}")
                }
            } finally {
                tmpProf.delete()
                tmpGlob.delete()
                ShellRunner.runRoot("rm -f '$stgProf' '$stgGlob'")
            }

            // 7. Strict Kotlin dual-stack verification (H03)
            val v4Res = ShellRunner.runRoot("iptables -S", timeoutSec = 10)
            val v6Res = ShellRunner.runRoot("ip6tables -S", timeoutSec = 10)
            if (!v4Res.isSuccess || !v6Res.isSuccess) {
                return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "配置已写入并通过哈希校验，但读取 iptables/ip6tables 验收失败，请手动打开 AFWall+ 核查。")
            }
            val v4 = FirewallRuleParser.parseRules(v4Res.stdout)
            val v6 = FirewallRuleParser.parseRules(v6Res.stdout)
            val protViolations = v4.protectedUidViolations + v6.protectedUidViolations
            val uncoveredV4 = resolvedUids.filter { !v4.isUidBlocked(it) }
            val uncoveredV6 = resolvedUids.filter { !v6.isUidBlocked(it) }
            val bothActive = v4.hasOutputHook &&
                v6.hasOutputHook &&
                protViolations.isEmpty() &&
                uncoveredV4.isEmpty() &&
                uncoveredV6.isEmpty()

            val msg = when {
                protViolations.isNotEmpty() -> "警告：检测到受保护系统 UID 阻断规则（${protViolations.joinToString(",")}），请立即打开 AFWall+ 核查！"
                bothActive -> "已安全写入 AFWallPrefs.xml 与全局开关文件并记录事务哈希，封禁 ${resolvedUids.size} 个 UID（${resolvedUids.joinToString(",")}）；IPv4(${v4.afwallChainRuleCount}) / IPv6(${v6.afwallChainRuleCount}) 双栈全部命中，受保护 UID 违规=0。"
                else -> "双配置文件已校验写入（封禁 ${resolvedUids.size} 个 UID），但内核双栈规则尚未全部生效（v4Hook=${v4.hasOutputHook}, v6Hook=${v6.hasOutputHook}, 缺v4=${uncoveredV4.size}, 缺v6=${uncoveredV6.size}）——请点右侧「AFWall+」手动点一次「启用防火墙 / 应用规则」。"
            }
            LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", bothActive, msg)
        }

    /**
     * 纯内存 Hosts 挂载（修复 B01 / B02 / H05）：
     * - 绝不通过 ShellRunner stdout 搬运完整 hosts（无论 50 KB 还是 50 MB 均零截断风险）；
     * - 写入或挂载前先校验完整源文件：无核心云白名单误拦、无目标域非回环冲突；
     * - 全程在设备端 staging 文件复制并仅追加缺失 7 域，校验字节数 >= 原文件、落盘原文件备份与版本化快照后替换；
     * - 记录 BOOT_ID + MOUNT_ID + DEV_INO 归属标记，标记写入失败立即补偿 umount。
     */
    suspend fun applyHostsMemoryMount(): LogEntry = withContext(Dispatchers.IO) {
        val srcProbeCmd = """
            if [ -L '${PrivacySpecs.HOSTS_SRC}' ]; then echo "ERR=SRC_SYMLINK"; exit 1; fi
            if [ -f '${PrivacySpecs.HOSTS_SRC}' ]; then
              echo "PICK=${PrivacySpecs.HOSTS_SRC}"
              echo "SRC_EXISTED=1"
            elif [ -f '${PrivacySpecs.HOSTS_DST}' ]; then
              echo "PICK=${PrivacySpecs.HOSTS_DST}"
              echo "SRC_EXISTED=0"
            else
              echo "PICK=NONE"
              echo "SRC_EXISTED=0"
            fi
        """.trimIndent()
        val pickRes = ShellRunner.runRoot(srcProbeCmd)
        if (!pickRes.isSuccess) {
            return@withContext LogEntry(nowTime(), "步骤 4 · 内存 Hosts 挂载", false, "检测 Hosts 源文件失败：${pickRes.combined}")
        }
        val pickKv = parseKeyValue(pickRes.stdout)
        val pickPath = pickKv["PICK"].orEmpty()
        val srcExisted = pickKv["SRC_EXISTED"] == "1"

        val preProbe: OnDeviceHostsProbe = if (pickPath == "NONE") {
            OnDeviceHostsProbe(
                exists = false,
                lineCount = 1,
                byteSize = 0L,
                sha256 = "ABSENT",
                analysis = HostsHelper.analyzeHosts("127.0.0.1 localhost\n")
            )
        } else {
            inspectHostsFileOnDevice(pickPath).getOrElse {
                return@withContext LogEntry(nowTime(), "步骤 4 · 内存 Hosts 挂载", false, "预检 $pickPath 失败：${it.message}")
            }
        }

        // B02 & H05: Reject protected-domain block or non-blocking conflict BEFORE mutating or mounting!
        if (preProbe.analysis.blockedProtectedDomains.isNotEmpty()) {
            return@withContext LogEntry(
                nowTime(),
                "步骤 4 · 内存 Hosts 挂载",
                false,
                "安全拦截：现有 Hosts 已误拦核心小米云域名（${preProbe.analysis.blockedProtectedDomains.joinToString(",")}），请先在 AdAway 放行后再挂载。"
            )
        }
        if (preProbe.analysis.conflictingDomains.isNotEmpty()) {
            val desc = preProbe.analysis.conflictingDomains.entries.joinToString("; ") { (d, ips) -> "$d -> ${ips.joinToString(",")}" }
            return@withContext LogEntry(
                nowTime(),
                "步骤 4 · 内存 Hosts 挂载",
                false,
                "安全拦截：现有 Hosts 包含非回环冲突映射（$desc），已中止操作以防保留冲突解析。"
            )
        }

        val missingDomains = preProbe.analysis.missingDomains
        val stgHosts = "${PrivacySpecs.STAGING_DIR}/hosts.staged"
        val appendLinesBlock = missingDomains.joinToString("\n") { "127.0.0.1 $it" }

        // 1. Copy complete source on-device into staging & append missing lines WITHOUT routing whole file through stdout (B01!)
        val stageCmd = buildString {
            append("if ! mkdir -p /data/adb/hosts '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.BACKUP_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi\n")
            append("if ! chmod 700 '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.BACKUP_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi\n")
            append("if ! chown 0:0 '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.BACKUP_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi\n")
            if (pickPath == "NONE") {
                append("if ! printf '127.0.0.1 localhost\\n' > '$stgHosts'; then exit 1; fi\n")
            } else {
                append("if ! cp -p '$pickPath' '$stgHosts'; then exit 1; fi\n")
            }
            if (missingDomains.isNotEmpty()) {
                append("if [ -s '$stgHosts' ]; then\n")
                append("  LAST_NL=$(tail -c 1 '$stgHosts' | wc -l)\n")
                append("  if [ \"\${LAST_NL}\" = \"0\" ]; then printf '\\n' >> '$stgHosts'; fi\n")
                append("fi\n")
                for (dom in missingDomains) {
                    append("if ! printf '127.0.0.1 ").append(dom).append("\\n' >> '$stgHosts'; then exit 1; fi\n")
                }
            }
            append("if [ \"$srcExisted\" = \"true\" ] && [ ! -f '${PrivacySpecs.HOSTS_ORIG_BACKUP_PATH}' ]; then\n")
            append("  if ! cp -p '${PrivacySpecs.HOSTS_SRC}' '${PrivacySpecs.HOSTS_ORIG_BACKUP_PATH}'; then exit 1; fi\n")
            append("  if ! chmod 600 '${PrivacySpecs.HOSTS_ORIG_BACKUP_PATH}'; then exit 1; fi\n")
            append("fi\n")
            append("STG_BYTES=$(wc -c < '$stgHosts')\n")
            append("STG_SHA=$(sha256sum '$stgHosts' | awk '{print \$1}')\n")
            append("echo \"STG_BYTES=\${STG_BYTES}\"\n")
            append("echo \"STG_SHA=\${STG_SHA}\"\n")
        }
        val stageRes = ShellRunner.runRoot(stageCmd, timeoutSec = 25)
        if (!stageRes.isSuccess) {
            ShellRunner.runRoot("rm -f '$stgHosts'")
            return@withContext LogEntry(nowTime(), "步骤 4 · 内存 Hosts 挂载", false, "在设备端生成 Hosts 暂存文件失败：${stageRes.combined}")
        }
        val stgKv = parseKeyValue(stageRes.stdout)
        val stgBytes = stgKv["STG_BYTES"]?.toLongOrNull() ?: -1L
        val stgSha = stgKv["STG_SHA"].orEmpty()
        if (stgBytes < preProbe.byteSize || stgSha.length != 64) {
            ShellRunner.runRoot("rm -f '$stgHosts'")
            return@withContext LogEntry(nowTime(), "步骤 4 · 内存 Hosts 挂载", false, "安全拦截：暂存 Hosts 字节数异常（$stgBytes < ${preProbe.byteSize}），已中止以防截断用户数据。")
        }

        // Verify staged file before replacing HOSTS_SRC
        val stagedProbe = inspectHostsFileOnDevice(stgHosts).getOrElse {
            ShellRunner.runRoot("rm -f '$stgHosts'")
            return@withContext LogEntry(nowTime(), "步骤 4 · 内存 Hosts 挂载", false, "暂存 Hosts 复检失败：${it.message}")
        }
        if (!stagedProbe.analysis.isClean) {
            ShellRunner.runRoot("rm -f '$stgHosts'")
            return@withContext LogEntry(nowTime(), "步骤 4 · 内存 Hosts 挂载", false, "暂存 Hosts 校验未通过（缺=${stagedProbe.analysis.missingDomains.size}, 冲突=${stagedProbe.analysis.conflictingDomains.size}, 误伤=${stagedProbe.analysis.blockedProtectedDomains.size}），已中止。")
        }

        // Record snapshot BEFORE mutating HOSTS_SRC (B06)
        val snapRes = recordSnapshotEntries(
            entries = mapOf(
                "hosts.modified" to "1",
                "hosts.src_had_original" to if (srcExisted) "1" else "0",
                "hosts.src_orig_sha" to if (srcExisted) preProbe.sha256 else "ABSENT",
                "hosts.src_applied_sha" to stgSha
            ),
            allowOverwriteKeys = setOf("hosts.src_applied_sha")
        )
        if (snapRes.isFailure) {
            ShellRunner.runRoot("rm -f '$stgHosts'")
            return@withContext LogEntry(nowTime(), "步骤 4 · 内存 Hosts 挂载", false, "保存 Hosts 快照失败，已中止：${snapRes.exceptionOrNull()?.message}")
        }

        // 2. Commit staged hosts & mount with strict ownership marker + compensating unmount on error (B02)
        val commitMountCmd = """
            ALREADY_MOUNTED=0
            if awk '${'$'}5 == "${PrivacySpecs.HOSTS_DST}" { found=1 } END { exit !found }' /proc/self/mountinfo 2>/dev/null; then
              ALREADY_MOUNTED=1
            fi
            if [ "${'$'}ALREADY_MOUNTED" = "0" ]; then
              if ! mv -f '$stgHosts' '${PrivacySpecs.HOSTS_SRC}'; then exit 1; fi
            else
              if ! cat '$stgHosts' > '${PrivacySpecs.HOSTS_SRC}'; then exit 1; fi
              rm -f '$stgHosts'
            fi
            if ! chmod 644 '${PrivacySpecs.HOSTS_SRC}'; then exit 1; fi
            if ! chown 0:0 '${PrivacySpecs.HOSTS_SRC}'; then exit 1; fi
            chcon u:object_r:system_file:s0 '${PrivacySpecs.HOSTS_SRC}' 2>/dev/null || true
            CUR_SHA=$(sha256sum '${PrivacySpecs.HOSTS_SRC}' | awk '{print $1}')
            if [ "${'$'}CUR_SHA" != "$stgSha" ]; then echo "ERR=HOSTS_SHA_MISMATCH"; exit 1; fi

            if [ "${'$'}ALREADY_MOUNTED" = "0" ]; then
              if ! mount --bind '${PrivacySpecs.HOSTS_SRC}' '${PrivacySpecs.HOSTS_DST}'; then echo "ERR=MOUNT_FAIL"; exit 1; fi
              BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo "")
              MOUNT_ID=$(awk '${'$'}5 == "${PrivacySpecs.HOSTS_DST}" { id=${'$'}1 } END { print id }' /proc/self/mountinfo 2>/dev/null || echo "")
              DEV_INO=$(stat -c '%d:%i' '${PrivacySpecs.HOSTS_SRC}' 2>/dev/null || echo "")
              if [ -z "${'$'}BOOT_ID" ] || [ -z "${'$'}MOUNT_ID" ] || [ -z "${'$'}DEV_INO" ]; then
                umount '${PrivacySpecs.HOSTS_DST}' 2>/dev/null || true
                echo "ERR=MARKER_META_MISSING"
                exit 1
              fi
              if ! printf 'BOOT_ID=%s\nMOUNT_ID=%s\nDEV_INO=%s\nSRC=%s\nDST=%s\n' "${'$'}BOOT_ID" "${'$'}MOUNT_ID" "${'$'}DEV_INO" '${PrivacySpecs.HOSTS_SRC}' '${PrivacySpecs.HOSTS_DST}' > '${PrivacySpecs.MOUNT_MARKER_PATH}.new'; then
                umount '${PrivacySpecs.HOSTS_DST}' 2>/dev/null || true
                echo "ERR=MARKER_WRITE_FAIL"
                exit 1
              fi
              if ! chmod 600 '${PrivacySpecs.MOUNT_MARKER_PATH}.new' || ! mv -f '${PrivacySpecs.MOUNT_MARKER_PATH}.new' '${PrivacySpecs.MOUNT_MARKER_PATH}'; then
                umount '${PrivacySpecs.HOSTS_DST}' 2>/dev/null || true
                echo "ERR=MARKER_COMMIT_FAIL"
                exit 1
              fi
            fi
            echo "MOUNTED=$(awk '${'$'}5 == "${PrivacySpecs.HOSTS_DST}" { c++ } END { print c + 0 }' /proc/self/mountinfo)"
        """.trimIndent()
        val commitRes = ShellRunner.runRoot(commitMountCmd, timeoutSec = 25)
        if (!commitRes.isSuccess) {
            ShellRunner.runRoot("rm -f '$stgHosts'")
            return@withContext LogEntry(nowTime(), "步骤 4 · 内存 Hosts 挂载", false, "提交或挂载内存 Hosts 失败（已清理/补偿）：${commitRes.combined}")
        }

        // 3. Final pure-offline verification of effective /system/etc/hosts
        val postProbe = inspectHostsFileOnDevice(PrivacySpecs.HOSTS_DST).getOrNull()
        val mounted = (parseKeyValue(commitRes.stdout)["MOUNTED"]?.toIntOrNull() ?: 0) > 0
        val ok = mounted && postProbe != null && postProbe.analysis.isClean && postProbe.byteSize >= preProbe.byteSize

        LogEntry(
            time = nowTime(),
            stepTitle = "步骤 4 · 内存 Hosts 挂载（纯离线）",
            ok = ok,
            message = if (ok) {
                "纯内存挂载已生效（共 ${postProbe!!.lineCount} 行 / ${postProbe.byteSize} 字节，零截断，本次补入 ${missingDomains.size} 域）；7 域零缺失、零冲突、核心云零误伤。如需持久化到 AdAway，点「复制 7 域」粘入阻止列表即可。"
            } else {
                "挂载后复检异常（mounted=$mounted，lines=${postProbe?.lineCount ?: "?"}，缺=${postProbe?.analysis?.missingDomains?.size ?: "?"}，冲突=${postProbe?.analysis?.conflictingDomains?.size ?: "?"}）。"
            }
        )
    }

    /**
     * 步骤 5：隐私收口 + 原子部署恢复脚本（修复 B06 / H07 / H08 / P1-11）。
     */
    suspend fun applyPrivacySwitchesAndRestoreScript(isXiaomiRom: Boolean?): LogEntry = withContext(Dispatchers.IO) {
        if (isXiaomiRom != true) {
            return@withContext LogEntry(nowTime(), "步骤 5 · 隐私收口与恢复脚本", false, "当前设备未识别为小米/HyperOS 固件，已阻止写入厂商隐私开关。")
        }

        val snapRes = snapshotSettingsIfAbsent(PrivacySpecs.PRIVACY_SETTING_KEYS)
        if (snapRes.isFailure) {
            return@withContext LogEntry(nowTime(), "步骤 5 · 隐私收口与恢复脚本", false, "写入前保存原开关快照失败，已安全中止：${snapRes.exceptionOrNull()?.message}")
        }

        val scriptContent = HostsHelper.buildGenericRestoreScript()
        val expectedHash = HostsHelper.sha256Hex(scriptContent)
        val tmpScript = uniqueTempFile("restore_privacy")
        val stgScript = "${PrivacySpecs.STAGING_DIR}/restore_privacy.sh.staged"
        try {
            tmpScript.writeBytes(scriptContent.replace("\r\n", "\n").toByteArray(Charsets.UTF_8))

            // H08: Atomic install via staging dir — NEVER delete existing script before replacement is verified!
            val cmd = """
                if ! settings put global wifi_scan_always_enabled 0; then exit 1; fi
                if ! settings put system wifi_assistant 0; then exit 1; fi
                if ! settings put global personalized_ad_enabled 0; then exit 1; fi
                if ! settings put secure upload_log_pref 0; then exit 1; fi
                if ! mkdir -p '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi
                if ! chmod 700 '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi
                if ! chown 0:0 '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi
                if ! cp '${tmpScript.absolutePath}' '$stgScript'; then exit 1; fi
                if ! chown 0:0 '$stgScript'; then exit 1; fi
                if ! chmod 700 '$stgScript'; then exit 1; fi
                STG_H=$(sha256sum '$stgScript' | awk '{print $1}')
                if [ "${'$'}STG_H" != "$expectedHash" ]; then rm -f '$stgScript'; echo "ERR=STG_HASH"; exit 1; fi
                if ! mv -f '$stgScript' '${PrivacySpecs.RESTORE_SCRIPT_PATH}'; then rm -f '$stgScript'; exit 1; fi
                echo "WSCAN=$(settings get global wifi_scan_always_enabled)"
                echo "WASST=$(settings get system wifi_assistant)"
                echo "AD_P=$(settings get global personalized_ad_enabled)"
                echo "UP_LOG=$(settings get secure upload_log_pref)"
                echo "HASH=$(sha256sum '${PrivacySpecs.RESTORE_SCRIPT_PATH}' | awk '{print $1}')"
            """.trimIndent()
            val res = ShellRunner.runRoot(cmd)
            val kv = if (res.isSuccess) parseKeyValue(res.stdout) else emptyMap()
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
                    "4 项隐私开关已快照并回读核验关闭（未触碰无线调试安全策略），恢复脚本已原子部署并通过 SHA-256 校验。"
                } else {
                    "执行或回读核验失败：${res.combined}"
                }
            )
        } finally {
            tmpScript.delete()
        }
    }

    /**
     * 单进程校验并执行恢复脚本（修复 H08 / P1-12）：
     * 在同一次 Root Shell 内校验目录/文件非软链、属主 0:0、权限 700 与 SHA-256，校验失败立即退出，校验通过直接执行。
     */
    suspend fun runRestoreScriptNow(): LogEntry = withContext(Dispatchers.IO) {
        val expectedHash = HostsHelper.sha256Hex(HostsHelper.buildGenericRestoreScript())
        val verifyAndExecCmd = """
            if [ ! -d '${PrivacySpecs.STATE_DIR}' ] || [ -L '${PrivacySpecs.STATE_DIR}' ]; then
              echo "[ERR] 状态目录不存在或为异常符号链接，请先完成步骤 5"
              exit 11
            fi
            if [ ! -f '${PrivacySpecs.RESTORE_SCRIPT_PATH}' ] || [ -L '${PrivacySpecs.RESTORE_SCRIPT_PATH}' ]; then
              echo "[ERR] 尚未部署合法恢复脚本，请先完成步骤 5"
              exit 12
            fi
            OWN=$(stat -c '%u:%g' '${PrivacySpecs.RESTORE_SCRIPT_PATH}')
            if [ "${'$'}?" != "0" ] || [ "${'$'}OWN" != "0:0" ]; then
              echo "[ERR] 安全拦截：恢复脚本属主异常 (${'$'}OWN != 0:0)，已拒绝执行"
              exit 13
            fi
            H_OUT=$(sha256sum '${PrivacySpecs.RESTORE_SCRIPT_PATH}')
            if [ "${'$'}?" != "0" ]; then
              echo "[ERR] 计算恢复脚本 SHA-256 失败，已拒绝执行"
              exit 14
            fi
            CUR_H=$(printf '%s\n' "${'$'}H_OUT" | awk '{print $1}')
            if [ "${'$'}CUR_H" != "$expectedHash" ]; then
              echo "[ERR] 安全拦截：恢复脚本 SHA-256 与本应用内建脚本不符，已拒绝执行！请重新执行步骤 5 覆盖"
              exit 15
            fi
            exec /system/bin/sh '${PrivacySpecs.RESTORE_SCRIPT_PATH}'
        """.trimIndent()
        val res = ShellRunner.runRoot(verifyAndExecCmd, timeoutSec = 25)
        LogEntry(
            time = nowTime(),
            stepTitle = "重启安全恢复",
            ok = res.isSuccess,
            message = res.combined.ifBlank { "执行完成" }
        )
    }

    /**
     * 事务级精确回滚（修复 B07 / B08 / B09）：
     * - 严格解码 VERSION=2 快照（读取失败或格式损坏直接拒绝并保留证据）；
     * - 逐条检查还原退出码与回读结果（绝不使用 `&&` 链路在 `set -e` 下吞错）；
     * - 还原 AFWall+ 与 Hosts 前校验当前磁盘哈希仍等于本向导落盘哈希（若用户后续自行改过，拒绝覆写并保留备份）；
     * - 正确处理原文件不存在（删除本向导新建文件）及原 Doze 白名单状态；
     * - 仅在所有项 100% 核验还原后才清理快照与备份；任何一项失败或跳过均保留恢复证据！
     */
    suspend fun rollbackAll(): LogEntry = withContext(Dispatchers.IO) {
        val snapProbe = ShellRunner.runRoot(
            "if [ -L '${PrivacySpecs.SNAPSHOT_PATH}' ]; then echo '__SYMLINK__'; elif [ -f '${PrivacySpecs.SNAPSHOT_PATH}' ]; then cat '${PrivacySpecs.SNAPSHOT_PATH}'; else echo '__ABSENT__'; fi"
        )
        if (!snapProbe.isSuccess) {
            return@withContext LogEntry(nowTime(), "按快照回滚本向导改动", false, "无法读取恢复快照，已中止并保留全部备份证据：${snapProbe.stderr}")
        }
        val rawSnap = snapProbe.stdout.trim()
        if (rawSnap == "__SYMLINK__") {
            return@withContext LogEntry(nowTime(), "按快照回滚本向导改动", false, "安全拦截：快照路径为符号链接，已拒绝回滚。")
        }
        if (rawSnap == "__ABSENT__") {
            return@withContext LogEntry(nowTime(), "按快照回滚本向导改动", true, "未检测到本向导的修改快照（${PrivacySpecs.SNAPSHOT_PATH}），无需回滚。")
        }

        val snap = SnapshotCodec.decodeStrict(rawSnap).getOrElse {
            return@withContext LogEntry(nowTime(), "按快照回滚本向导改动", false, "快照校验失败，已中止回滚并保留原文件以防数据丢失：${it.message}")
        }

        val notes = mutableListOf<String>()
        var allOk = true

        // 1. Restore ONLY allowlisted packages recorded as enabled before wizard disabled them
        val pkgRestores = snap.filterKeys { it.startsWith("pkg.u0.") || it.startsWith("pkg.u999.") }
        if (pkgRestores.isNotEmpty()) {
            val sb = StringBuilder("FAIL=0\n")
            for ((k, _) in pkgRestores) {
                val isU999 = k.startsWith("pkg.u999.")
                val user = if (isU999) "999" else "0"
                val pkg = k.removePrefix(if (isU999) "pkg.u999." else "pkg.u0.")
                sb.append("if ! pm enable --user ").append(user).append(' ').append(pkg).append(" >/dev/null 2>&1; then FAIL=1; fi\n")
            }
            sb.append("echo FAIL=${'$'}FAIL\n")
            val r = ShellRunner.runRoot(sb.toString(), timeoutSec = 25)
            val cmdOk = r.isSuccess && parseKeyValue(r.stdout)["FAIL"] == "0"
            // Verify read-back
            val u0e = ShellRunner.runRoot("pm list packages --user 0 -e")
            val u0Set = if (u0e.isSuccess) parsePackageSet(u0e.stdout) else null
            val needU9 = pkgRestores.keys.any { it.startsWith("pkg.u999.") }
            val u9Set = if (needU9) {
                val u9e = ShellRunner.runRoot("pm list packages --user 999 -e")
                if (u9e.isSuccess) parsePackageSet(u9e.stdout) else null
            } else emptySet()
            val verified = cmdOk && u0Set != null && u9Set != null && pkgRestores.keys.all { k ->
                if (k.startsWith("pkg.u999.")) k.removePrefix("pkg.u999.") in u9Set
                else k.removePrefix("pkg.u0.") in u0Set
            }
            if (!verified) allOk = false
            notes.add("系统包还原(${pkgRestores.size}项): ${if (verified) "已回读确认" else "部分失败"}")
        }

        // 2. Restore ONLY allowlisted settings back to exact pre-change values & verify read-back
        val settingKeys = snap.filterKeys { it.startsWith("set.") }
        if (settingKeys.isNotEmpty()) {
            val sb = StringBuilder("FAIL=0\n")
            for ((k, origVal) in settingKeys) {
                val nsAndKey = k.removePrefix("set.")
                val ns = nsAndKey.substringBefore(':')
                val key = nsAndKey.substringAfter(':')
                if (origVal == "__NULL__") {
                    sb.append("if ! settings delete $ns $key >/dev/null 2>&1; then FAIL=1; fi\n")
                    sb.append("V=$(settings get $ns $key 2>/dev/null)\n")
                    sb.append("if [ \"\${V}\" != \"null\" ] && [ -n \"\${V}\" ]; then FAIL=1; fi\n")
                } else {
                    sb.append("if ! settings put $ns $key '$origVal' >/dev/null 2>&1; then FAIL=1; fi\n")
                    sb.append("V=$(settings get $ns $key 2>/dev/null)\n")
                    sb.append("if [ \"\${V}\" != \"$origVal\" ]; then FAIL=1; fi\n")
                }
            }
            sb.append("echo FAIL=${'$'}FAIL\n")
            val r = ShellRunner.runRoot(sb.toString())
            val ok = r.isSuccess && parseKeyValue(r.stdout)["FAIL"] == "0"
            if (!ok) allOk = false
            notes.add("系统开关还原(${settingKeys.size}项): ${if (ok) "已回读确认" else "部分失败"}")
        }

        // 3. Restore AFWall+ transactionally ONLY if current files still match our applied hashes (B07 / B08)
        if (snap["afwall.modified"] == "1") {
            val profPath = PrivacySpecs.AFWALL_PROFILE_PREFS
            val globPath = PrivacySpecs.AFWALL_GLOBAL_PREFS
            val profBak = "${PrivacySpecs.BACKUP_DIR}/AFWallPrefs.xml.orig"
            val globBak = "${PrivacySpecs.BACKUP_DIR}/ufirewall_preferences.xml.orig"
            val stgProf = "${PrivacySpecs.STAGING_DIR}/afwall_prof.rst"
            val stgGlob = "${PrivacySpecs.STAGING_DIR}/afwall_glob.rst"
            val profHadOrig = snap["afwall.prof_had_original"] == "1"
            val globHadOrig = snap["afwall.glob_had_original"] == "1"
            val profOrigSha = snap["afwall.prof_orig_sha"].orEmpty()
            val globOrigSha = snap["afwall.glob_orig_sha"].orEmpty()
            val profAppliedSha = snap["afwall.prof_applied_sha"].orEmpty()
            val globAppliedSha = snap["afwall.glob_applied_sha"].orEmpty()
            val dozeWas = snap["afwall.doze_was_whitelisted"] == "1"

            val r = ShellRunner.runRoot(
                """
                DATA_DIR="/data/data/${PrivacySpecs.AFWALL_PACKAGE}"
                SP_DIR="${'$'}DATA_DIR/shared_prefs"
                if [ ! -d "${'$'}DATA_DIR" ] || [ -L "${'$'}DATA_DIR" ]; then echo "RES=DIR_MISSING"; exit 1; fi
                OWNER=$(stat -c '%u:%g' "${'$'}DATA_DIR")
                if [ "${'$'}?" != "0" ] || [ -z "${'$'}OWNER" ]; then echo "RES=OWNER_FAIL"; exit 1; fi
                if ! am force-stop ${PrivacySpecs.AFWALL_PACKAGE}; then echo "RES=STOP_FAIL"; exit 1; fi

                # Verify drift BEFORE overwriting user's newer manual changes (B07)
                if [ -f '$profPath' ]; then
                  CUR_P=$(sha256sum '$profPath' | awk '{print $1}')
                  if [ "${'$'}CUR_P" != "$profAppliedSha" ]; then echo "RES=USER_DRIFT_PROF"; exit 1; fi
                fi
                if [ -f '$globPath' ]; then
                  CUR_G=$(sha256sum '$globPath' | awk '{print $1}')
                  if [ "${'$'}CUR_G" != "$globAppliedSha" ]; then echo "RES=USER_DRIFT_GLOB"; exit 1; fi
                fi

                if ! mkdir -p '${PrivacySpecs.STAGING_DIR}' || ! chmod 700 '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi

                if [ "$profHadOrig" = "true" ]; then
                  if [ ! -f '$profBak' ]; then echo "RES=BAK_PROF_MISSING"; exit 1; fi
                  BP_SHA=$(sha256sum '$profBak' | awk '{print $1}')
                  if [ "${'$'}BP_SHA" != "$profOrigSha" ]; then echo "RES=BAK_PROF_CORRUPT"; exit 1; fi
                  if ! cp -p '$profBak' '$stgProf'; then exit 1; fi
                  if ! chown "${'$'}OWNER" '$stgProf'; then exit 1; fi
                  if ! chmod 660 '$stgProf'; then exit 1; fi
                  chcon --reference="${'$'}SP_DIR" '$stgProf' 2>/dev/null || restorecon '$stgProf' 2>/dev/null || true
                  if ! mv -f '$stgProf' '$profPath'; then exit 1; fi
                  POST_P=$(sha256sum '$profPath' | awk '{print $1}')
                  if [ "${'$'}POST_P" != "$profOrigSha" ]; then echo "RES=POST_PROF_MISMATCH"; exit 1; fi
                else
                  if [ -f '$profPath' ]; then
                    if ! rm -f '$profPath'; then exit 1; fi
                  fi
                fi

                if [ "$globHadOrig" = "true" ]; then
                  if [ ! -f '$globBak' ]; then echo "RES=BAK_GLOB_MISSING"; exit 1; fi
                  BG_SHA=$(sha256sum '$globBak' | awk '{print $1}')
                  if [ "${'$'}BG_SHA" != "$globOrigSha" ]; then echo "RES=BAK_GLOB_CORRUPT"; exit 1; fi
                  if ! cp -p '$globBak' '$stgGlob'; then exit 1; fi
                  if ! chown "${'$'}OWNER" '$stgGlob'; then exit 1; fi
                  if ! chmod 660 '$stgGlob'; then exit 1; fi
                  chcon --reference="${'$'}SP_DIR" '$stgGlob' 2>/dev/null || restorecon '$stgGlob' 2>/dev/null || true
                  if ! mv -f '$stgGlob' '$globPath'; then exit 1; fi
                  POST_G=$(sha256sum '$globPath' | awk '{print $1}')
                  if [ "${'$'}POST_G" != "$globOrigSha" ]; then echo "RES=POST_GLOB_MISMATCH"; exit 1; fi
                else
                  if [ -f '$globPath' ]; then
                    if ! rm -f '$globPath'; then exit 1; fi
                  fi
                fi

                if [ "$dozeWas" = "false" ]; then
                  if ! dumpsys deviceidle whitelist -${PrivacySpecs.AFWALL_PACKAGE} >/dev/null 2>&1; then
                    echo "RES=DOZE_REVERT_FAIL"
                    exit 1
                  fi
                fi
                rm -f '${PrivacySpecs.AFWALL_TX_META_PATH}'
                echo "RES=OK"
                """.trimIndent(),
                timeoutSec = 25
            )
            val resCode = parseKeyValue(r.stdout)["RES"] ?: "ERR"
            val afwOk = r.isSuccess && resCode == "OK"
            if (!afwOk) allOk = false
            notes.add(
                when (resCode) {
                    "OK" -> "AFWall+ 配置还原: 已校验还原（请在 AFWall+ 点重新应用）"
                    "USER_DRIFT_PROF", "USER_DRIFT_GLOB" -> "AFWall+ 配置还原: 检测到用户事后修改过配置，已拒绝覆盖并保留原备份"
                    else -> "AFWall+ 配置还原: 失败（$resCode）"
                }
            )
        }

        // 4. Unmount /system/etc/hosts ONLY if BOOT_ID + MOUNT_ID + DEV_INO match, and restore HOSTS_SRC if unchanged (B02 / B08)
        val hostsModified = snap["hosts.modified"] == "1"
        val hostsHadOrig = snap["hosts.src_had_original"] == "1"
        val hostsOrigSha = snap["hosts.src_orig_sha"].orEmpty()
        val hostsAppliedSha = snap["hosts.src_applied_sha"].orEmpty()

        val hostsRbRes = ShellRunner.runRoot(
            """
            UM_STATUS="SKIP"
            if [ -f '${PrivacySpecs.MOUNT_MARKER_PATH}' ] && [ ! -L '${PrivacySpecs.MOUNT_MARKER_PATH}' ]; then
              MK_BOOT=$(awk -F= '${'$'}1 == "BOOT_ID" { print ${'$'}2 }' '${PrivacySpecs.MOUNT_MARKER_PATH}')
              MK_MID=$(awk -F= '${'$'}1 == "MOUNT_ID" { print ${'$'}2 }' '${PrivacySpecs.MOUNT_MARKER_PATH}')
              MK_DEV=$(awk -F= '${'$'}1 == "DEV_INO" { print ${'$'}2 }' '${PrivacySpecs.MOUNT_MARKER_PATH}')
              CUR_BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo "")
              CUR_MID=$(awk '${'$'}5 == "${PrivacySpecs.HOSTS_DST}" { id=${'$'}1 } END { print id }' /proc/self/mountinfo 2>/dev/null || echo "")
              CUR_DEV=$(stat -c '%d:%i' '${PrivacySpecs.HOSTS_DST}' 2>/dev/null || echo "")
              if [ -n "${'$'}MK_BOOT" ] && [ "${'$'}MK_BOOT" = "${'$'}CUR_BOOT" ] && [ -n "${'$'}MK_MID" ] && [ "${'$'}MK_MID" = "${'$'}CUR_MID" ] && [ -n "${'$'}MK_DEV" ] && [ "${'$'}MK_DEV" = "${'$'}CUR_DEV" ]; then
                if umount '${PrivacySpecs.HOSTS_DST}'; then
                  rm -f '${PrivacySpecs.MOUNT_MARKER_PATH}'
                  UM_STATUS="OK"
                else
                  UM_STATUS="BUSY"
                fi
              else
                UM_STATUS="NOT_OWNED"
              fi
            fi
            echo "UMOUNT=${'$'}UM_STATUS"

            SRC_STATUS="SKIP"
            if [ "$hostsModified" = "true" ] && [ "${'$'}UM_STATUS" != "BUSY" ]; then
              if [ -f '${PrivacySpecs.HOSTS_SRC}' ]; then
                CUR_H_SHA=$(sha256sum '${PrivacySpecs.HOSTS_SRC}' | awk '{print $1}')
                if [ "${'$'}CUR_H_SHA" != "$hostsAppliedSha" ]; then
                  SRC_STATUS="USER_DRIFT"
                elif [ "$hostsHadOrig" = "true" ]; then
                  if [ -f '${PrivacySpecs.HOSTS_ORIG_BACKUP_PATH}' ]; then
                    BK_H_SHA=$(sha256sum '${PrivacySpecs.HOSTS_ORIG_BACKUP_PATH}' | awk '{print $1}')
                    if [ "${'$'}BK_H_SHA" = "$hostsOrigSha" ]; then
                      if cp -p '${PrivacySpecs.HOSTS_ORIG_BACKUP_PATH}' '${PrivacySpecs.STAGING_DIR}/hosts.rst' && chmod 644 '${PrivacySpecs.STAGING_DIR}/hosts.rst' && chown 0:0 '${PrivacySpecs.STAGING_DIR}/hosts.rst' && mv -f '${PrivacySpecs.STAGING_DIR}/hosts.rst' '${PrivacySpecs.HOSTS_SRC}'; then
                        SRC_STATUS="RESTORED"
                      else
                        SRC_STATUS="ERR"
                      fi
                    else
                      SRC_STATUS="BAK_CORRUPT"
                    fi
                  else
                    SRC_STATUS="BAK_MISSING"
                  fi
                else
                  if [ "${'$'}UM_STATUS" = "OK" ] || [ "${'$'}UM_STATUS" = "SKIP" ]; then
                    if rm -f '${PrivacySpecs.HOSTS_SRC}'; then SRC_STATUS="REMOVED"; else SRC_STATUS="ERR"; fi
                  fi
                fi
              fi
            fi
            echo "HOSTS_SRC_RST=${'$'}SRC_STATUS"
            if [ -f '${PrivacySpecs.RESTORE_SCRIPT_PATH}' ]; then
              rm -f '${PrivacySpecs.RESTORE_SCRIPT_PATH}' || true
            fi
            """.trimIndent(),
            timeoutSec = 25
        )
        val hKv = if (hostsRbRes.isSuccess) parseKeyValue(hostsRbRes.stdout) else emptyMap()
        val umStatus = hKv["UMOUNT"] ?: "ERR"
        val srcStatus = hKv["HOSTS_SRC_RST"] ?: "ERR"
        if (umStatus in setOf("BUSY", "ERR") || srcStatus in setOf("ERR", "USER_DRIFT", "BAK_CORRUPT", "BAK_MISSING")) {
            allOk = false
        }
        notes.add(
            when (umStatus) {
                "OK" -> "内存 Hosts 挂载: 已卸载（源文件=$srcStatus）"
                "BUSY" -> "内存 Hosts 挂载: 卸载失败（文件忙，重启即可清除）"
                "NOT_OWNED" -> "内存 Hosts 挂载: 归属不匹配（非本向导当前挂载），已保留防误伤"
                else -> "内存 Hosts 挂载: 无需卸载（源文件=$srcStatus）"
            }
        )

        // B08: Retain recovery evidence unless EVERY recorded item reconciled cleanly!
        if (allOk) {
            ShellRunner.runRoot(
                "rm -f '${PrivacySpecs.SNAPSHOT_PATH}' '${PrivacySpecs.AFWALL_TX_META_PATH}' '${PrivacySpecs.BACKUP_DIR}/AFWallPrefs.xml.orig' '${PrivacySpecs.BACKUP_DIR}/ufirewall_preferences.xml.orig' '${PrivacySpecs.HOSTS_ORIG_BACKUP_PATH}'"
            )
        } else {
            notes.add("已完整保留快照与备份证据以供排查")
        }

        LogEntry(
            time = nowTime(),
            stepTitle = "按快照回滚本向导改动",
            ok = allOk,
            message = notes.joinToString("；")
        )
    }

    /**
     * 设备端零截断 Hosts 探测（修复 B01 / H05）：
     * 仅用 awk 在设备端筛出命中 7 个补漏域或 3 个受保护域的有效行，输出体积极小，绝不触发 256 KB 截断。
     */
    private suspend fun inspectHostsFileOnDevice(path: String): Result<OnDeviceHostsProbe> {
        val watchDomains = (PrivacySpecs.EXTRA_HOSTS_DOMAINS + PrivacySpecs.PROTECTED_DOMAINS)
            .joinToString(" ") { it.lowercase() }
        val cmd = """
            if [ ! -r '$path' ] || [ -L '$path' ]; then echo "__UNREADABLE__"; exit 1; fi
            LINES=$(wc -l < '$path')
            BYTES=$(wc -c < '$path')
            SHA=$(sha256sum '$path' | awk '{print $1}')
            echo "META_LINES=${'$'}LINES"
            echo "META_BYTES=${'$'}BYTES"
            echo "META_SHA=${'$'}SHA"
            echo "__HOSTS_LINES_BEGIN__"
            awk -v targets="$watchDomains" '
              BEGIN {
                n = split(targets, arr, " ")
                for (i = 1; i <= n; i++) want[arr[i]] = 1
              }
              {
                line = ${'$'}0
                sub(/#.*/, "", line)
                nf = split(line, f, /[[:space:]]+/)
                if (nf < 2) next
                for (i = 2; i <= nf; i++) {
                  if (tolower(f[i]) in want) {
                    print line
                    break
                  }
                }
              }
            ' '$path'
        """.trimIndent()
        val res = ShellRunner.runRoot(cmd, timeoutSec = 20)
        if (!res.isSuccess) {
            return Result.failure(IllegalStateException(res.stderr.ifBlank { "读取 $path 失败或输出被截断" }))
        }
        val marker = "__HOSTS_LINES_BEGIN__"
        val idx = res.stdout.indexOf(marker)
        if (idx < 0) return Result.failure(IllegalStateException("Hosts 探测输出格式异常"))
        val metaKv = parseKeyValue(res.stdout.substring(0, idx))
        val matchedLines = res.stdout.substring(idx + marker.length).trim()
        val lines = metaKv["META_LINES"]?.toIntOrNull()
            ?: return Result.failure(IllegalStateException("无法获取行数"))
        val bytes = metaKv["META_BYTES"]?.toLongOrNull()
            ?: return Result.failure(IllegalStateException("无法获取字节数"))
        val sha = metaKv["META_SHA"].orEmpty()
        if (sha.length != 64) return Result.failure(IllegalStateException("无法获取 SHA-256"))

        return Result.success(
            OnDeviceHostsProbe(
                exists = true,
                lineCount = lines,
                byteSize = bytes,
                sha256 = sha,
                analysis = HostsHelper.analyzeHosts(matchedLines)
            )
        )
    }

    private suspend fun snapshotSettingsIfAbsent(nsKeys: List<String>): Result<Unit> {
        val sb = StringBuilder()
        for (nk in nsKeys) {
            if (nk !in PrivacySpecs.ALLOWED_SNAPSHOT_SETTINGS) {
                return Result.failure(IllegalArgumentException("未授权的快照设置键：$nk"))
            }
            val ns = nk.substringBefore(':')
            val key = nk.substringAfter(':')
            sb.append("V=$(settings get $ns $key 2>/dev/null)\n")
            sb.append("if [ \"\${?}\" != \"0\" ]; then echo \"ERR=$nk\"; exit 1; fi\n")
            sb.append("echo \"set.$nk=\${V}\"\n")
        }
        val res = ShellRunner.runRoot(sb.toString())
        if (!res.isSuccess) {
            return Result.failure(IllegalStateException("读取设置原值失败：${res.combined}"))
        }
        val kv = parseKeyValue(res.stdout).mapValues { (_, v) ->
            if (v == "null" || v.isBlank()) "__NULL__" else v
        }
        if (kv.size != nsKeys.size) {
            return Result.failure(IllegalStateException("设置原值读取不完整（${kv.size}/${nsKeys.size}）"))
        }
        return recordSnapshotEntries(kv)
    }

    private suspend fun recordSnapshotEntries(
        entries: Map<String, String>,
        allowOverwriteKeys: Set<String> = emptySet()
    ): Result<Unit> {
        if (entries.isEmpty()) return Result.success(Unit)
        val probe = ShellRunner.runRoot(
            "if [ -L '${PrivacySpecs.SNAPSHOT_PATH}' ]; then echo '__SYMLINK__'; elif [ -f '${PrivacySpecs.SNAPSHOT_PATH}' ]; then cat '${PrivacySpecs.SNAPSHOT_PATH}'; else echo '__ABSENT__'; fi"
        )
        if (!probe.isSuccess) {
            return Result.failure(IllegalStateException("读取既有快照失败：${probe.stderr}"))
        }
        val raw = probe.stdout.trim()
        if (raw == "__SYMLINK__") {
            return Result.failure(IllegalStateException("快照路径为异常符号链接"))
        }
        val existing: MutableMap<String, String> = if (raw == "__ABSENT__") {
            linkedMapOf()
        } else {
            SnapshotCodec.decodeStrict(raw).getOrElse {
                return Result.failure(IllegalStateException("既有快照损坏无法追加：${it.message}"))
            }.toMutableMap()
        }

        var changed = false
        for ((k, v) in entries) {
            if (k !in existing || k in allowOverwriteKeys) {
                if (existing[k] != v) {
                    existing[k] = v
                    changed = true
                }
            }
        }
        if (!changed) return Result.success(Unit)

        val encoded = SnapshotCodec.encode(existing).getOrElse { return Result.failure(it) }
        val expectedSha = HostsHelper.sha256Hex(encoded)
        val tmp = uniqueTempFile("snapshot_v2")
        val stg = "${PrivacySpecs.STAGING_DIR}/snapshot_v2.staged"
        return try {
            tmp.writeBytes(encoded.toByteArray(Charsets.UTF_8))
            val writeCmd = """
                if ! mkdir -p '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi
                if ! chmod 700 '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi
                if ! chown 0:0 '${PrivacySpecs.STATE_DIR}' '${PrivacySpecs.STAGING_DIR}'; then exit 1; fi
                if ! cp '${tmp.absolutePath}' '$stg'; then exit 1; fi
                if ! chown 0:0 '$stg'; then exit 1; fi
                if ! chmod 600 '$stg'; then exit 1; fi
                if ! mv -f '$stg' '${PrivacySpecs.SNAPSHOT_PATH}'; then rm -f '$stg'; exit 1; fi
                echo "SHA=$(sha256sum '${PrivacySpecs.SNAPSHOT_PATH}' | awk '{print $1}')"
            """.trimIndent()
            val wRes = ShellRunner.runRoot(writeCmd)
            val actualSha = if (wRes.isSuccess) parseKeyValue(wRes.stdout)["SHA"] else null
            if (wRes.isSuccess && actualSha == expectedSha) {
                Result.success(Unit)
            } else {
                Result.failure(IllegalStateException("快照落盘或 SHA-256 回读核验失败：${wRes.combined}"))
            }
        } finally {
            tmp.delete()
        }
    }

    private fun parseZeroOneNullable(raw: String?): Boolean? = when (raw) {
        "0" -> true
        "1" -> false
        else -> null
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
