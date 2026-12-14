package io.github.hyperos.privacywizard.core

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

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
    val securityPatch: String = Build.VERSION.SECURITY_PATCH,
    val hasRoot: Boolean = false,
    val hasUser999: Boolean = false,
    val autoOtaLocked: Boolean = false,
    val pendingOtaCount: Int = 0,
    val afwallInstalled: Boolean = false,
    val adawayInstalled: Boolean = false,
    val installerXInstalled: Boolean = false,
    val installerXIsDefault: Boolean = false,
    val restoreScriptInstalled: Boolean = false,
    val wifiScanOff: Boolean = false,
    val wifiAssistantOff: Boolean = false,
    val audited: Boolean = false
)

data class TelemetryPkgStatus(
    val spec: PackageSpec,
    val installedU0: Boolean = false,
    val disabledU0: Boolean = false,
    val installedU999: Boolean = false,
    val disabledU999: Boolean = false,
    val selected: Boolean = true
)

data class FirewallTargetStatus(
    val spec: FirewallTargetSpec,
    val uidU0: Int? = null,
    val uidU999: Int? = null,
    val alreadyBlocked: Boolean = false,
    val selected: Boolean = spec.defaultSelected
) {
    val isInstalled: Boolean get() = uidU0 != null || uidU999 != null
    val allSafeUids: List<Int>
        get() = UidSafetyGuard.filterSafeUids(listOfNotNull(uidU0, uidU999))
}

data class FirewallAuditState(
    val afwallInstalled: Boolean = false,
    val blockMode: String = "",
    val ipv4RuleCount: Int = 0,
    val ipv6RuleCount: Int = 0,
    val uid1000RuleCount: Int = 0,
    val targets: List<FirewallTargetStatus> = emptyList()
)

data class HostsAuditState(
    val adawayInstalled: Boolean = false,
    val isMemoryMounted: Boolean = false,
    val hostsLineCount: Int = 0,
    val missingExtraDomains: List<String> = PrivacySpecs.EXTRA_HOSTS_DOMAINS,
    val blockedProtectedDomains: List<String> = emptyList(),
    val trackingPingToLoopback: Boolean? = null
)

data class VerificationItem(
    val label: String,
    val passed: Boolean,
    val detail: String
)

class PrivacyEngine(private val context: Context) {

    private fun nowTime(): String =
        SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())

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
                val emptyPkgs = PrivacySpecs.TELEMETRY_PACKAGES.map { TelemetryPkgStatus(it) }
                val emptyFw = FirewallAuditState(
                    afwallInstalled = baseAudit.afwallInstalled,
                    targets = PrivacySpecs.FIREWALL_TARGETS.map { FirewallTargetStatus(it) }
                )
                val emptyHosts = HostsAuditState(adawayInstalled = baseAudit.adawayInstalled)
                return@withContext Triple(baseAudit, emptyPkgs, emptyFw to emptyHosts)
            }

            // 1. Device & OTA / settings audit in one fast root shell
            val auditCmd = """
                echo "OS=$(getprop ro.mi.os.version.incremental)"
                echo "OS2=$(getprop ro.build.version.incremental)"
                echo "U999=$(pm list users 2>/dev/null | grep -c 'UserInfo{999:')"
                echo "OTA_DL=$(settings get secure auto_download 2>/dev/null)"
                echo "OTA_UP=$(settings get secure auto_update 2>/dev/null)"
                echo "OTA_G=$(settings get global is_auto_update 2>/dev/null)"
                echo "OTA_FILES=$(ls -1 /data/ota_package 2>/dev/null | wc -l)"
                echo "WSCAN=$(settings get global wifi_scan_always_enabled 2>/dev/null)"
                echo "WASST=$(settings get system wifi_assistant 2>/dev/null)"
                echo "RSH=$( [ -f ${PrivacySpecs.RESTORE_SCRIPT_PATH} ] && echo 1 || echo 0 )"
                echo "IX_DEF=$(cmd package resolve-activity -a android.intent.action.INSTALL_PACKAGE -t application/vnd.android.package-archive 2>/dev/null | grep -c '${PrivacySpecs.INSTALLERX_PACKAGE}')"
                echo "AFW_PKG=$(pm path ${PrivacySpecs.AFWALL_PACKAGE} 2>/dev/null | wc -l)"
                echo "ADA_PKG=$(pm path ${PrivacySpecs.ADAWAY_PACKAGE} 2>/dev/null | wc -l)"
                echo "IX_PKG=$(pm path ${PrivacySpecs.INSTALLERX_PACKAGE} 2>/dev/null | wc -l)"
            """.trimIndent()
            val auditMap = parseKeyValue(ShellRunner.runRoot(auditCmd).stdout)
            val osVer = auditMap["OS"].orEmpty().ifBlank { auditMap["OS2"].orEmpty() }
            val hasUser999 = (auditMap["U999"]?.toIntOrNull() ?: 0) > 0
            val autoOtaLocked = auditMap["OTA_DL"] == "0" &&
                (auditMap["OTA_UP"] == "0" || auditMap["OTA_G"] == "0")

            val deviceState = DeviceAuditState(
                hyperOsVersion = osVer,
                hasRoot = true,
                hasUser999 = hasUser999,
                autoOtaLocked = autoOtaLocked,
                pendingOtaCount = auditMap["OTA_FILES"]?.toIntOrNull() ?: 0,
                afwallInstalled = (auditMap["AFW_PKG"]?.toIntOrNull() ?: 0) > 0 || isPkgInstalledLocally(PrivacySpecs.AFWALL_PACKAGE),
                adawayInstalled = (auditMap["ADA_PKG"]?.toIntOrNull() ?: 0) > 0 || isPkgInstalledLocally(PrivacySpecs.ADAWAY_PACKAGE),
                installerXInstalled = (auditMap["IX_PKG"]?.toIntOrNull() ?: 0) > 0 || isPkgInstalledLocally(PrivacySpecs.INSTALLERX_PACKAGE),
                installerXIsDefault = (auditMap["IX_DEF"]?.toIntOrNull() ?: 0) > 0,
                restoreScriptInstalled = auditMap["RSH"] == "1",
                wifiScanOff = auditMap["WSCAN"] == "0",
                wifiAssistantOff = auditMap["WASST"] == "0",
                audited = true
            )

            // 2. Scan User 0 & User 999 packages
            val u0Enabled = parsePackageSet(ShellRunner.runRoot("pm list packages --user 0 -e").stdout)
            val u0Disabled = parsePackageSet(ShellRunner.runRoot("pm list packages --user 0 -d").stdout)
            val u999Enabled = if (hasUser999) parsePackageSet(ShellRunner.runRoot("pm list packages --user 999 -e").stdout) else emptySet()
            val u999Disabled = if (hasUser999) parsePackageSet(ShellRunner.runRoot("pm list packages --user 999 -d").stdout) else emptySet()

            val pkgStatuses = PrivacySpecs.TELEMETRY_PACKAGES.map { spec ->
                val p = spec.packageName
                val inst0 = p in u0Enabled || p in u0Disabled
                val dis0 = p in u0Disabled
                val inst9 = p in u999Enabled || p in u999Disabled
                val dis9 = p in u999Disabled
                TelemetryPkgStatus(
                    spec = spec,
                    installedU0 = inst0,
                    disabledU0 = dis0,
                    installedU999 = inst9,
                    disabledU999 = dis9,
                    selected = inst0 || inst9
                )
            }

            // 3. Scan Firewall dynamic UIDs & current AFWall+ status
            val uidMapU0 = UidSafetyGuard.parsePmUidOutput(
                ShellRunner.runRoot("pm list packages -U --user 0").stdout,
                userId = 0
            )
            val uidMapU999 = if (hasUser999) {
                UidSafetyGuard.parsePmUidOutput(
                    ShellRunner.runRoot("pm list packages -U --user 999").stdout,
                    userId = 999
                )
            } else {
                emptyMap()
            }

            val afwallXml = ShellRunner.runRoot("cat /data/data/${PrivacySpecs.AFWALL_PACKAGE}/shared_prefs/AFWallPrefs.xml 2>/dev/null").stdout
            val blockMode = UidSafetyGuard.extractXmlString(afwallXml, "BlockMode").orEmpty()
            val blockedUids = UidSafetyGuard.extractXmlString(afwallXml, "AllowedPKGWifi_UIDS")
                .orEmpty()
                .split('|')
                .mapNotNull { it.trim().toIntOrNull() }
                .toSet()

            val iptCmd = """
                echo "V4=$(iptables -S 2>/dev/null | grep -c afwall)"
                echo "V6=$(ip6tables -S 2>/dev/null | grep -c afwall)"
                echo "U1000_V4=$(iptables -S 2>/dev/null | grep -c -w 'uid-owner 1000')"
                echo "U1000_V6=$(ip6tables -S 2>/dev/null | grep -c -w 'uid-owner 1000')"
            """.trimIndent()
            val iptMap = parseKeyValue(ShellRunner.runRoot(iptCmd).stdout)

            val fwTargets = PrivacySpecs.FIREWALL_TARGETS.map { spec ->
                val rawU0 = uidMapU0[spec.packageName]?.takeIf { UidSafetyGuard.isSafeToBlockUid(it) }
                val rawU999 = uidMapU999[spec.packageName]?.takeIf { UidSafetyGuard.isSafeToBlockUid(it) }
                val safeList = listOfNotNull(rawU0, rawU999)
                val already = safeList.isNotEmpty() && safeList.all { it in blockedUids }
                FirewallTargetStatus(
                    spec = spec,
                    uidU0 = rawU0,
                    uidU999 = rawU999,
                    alreadyBlocked = already,
                    selected = safeList.isNotEmpty() && spec.defaultSelected
                )
            }

            val fwState = FirewallAuditState(
                afwallInstalled = deviceState.afwallInstalled,
                blockMode = blockMode,
                ipv4RuleCount = iptMap["V4"]?.toIntOrNull() ?: 0,
                ipv6RuleCount = iptMap["V6"]?.toIntOrNull() ?: 0,
                uid1000RuleCount = (iptMap["U1000_V4"]?.toIntOrNull() ?: 0) + (iptMap["U1000_V6"]?.toIntOrNull() ?: 0),
                targets = fwTargets
            )

            // 4. Scan Hosts status
            val hostsInfoCmd = """
                echo "MOUNTED=$(mount | grep -c ' on ${PrivacySpecs.HOSTS_DST} ')"
                echo "LINES=$(wc -l < ${PrivacySpecs.HOSTS_DST} 2>/dev/null || echo 0)"
            """.trimIndent()
            val hostsInfo = parseKeyValue(ShellRunner.runRoot(hostsInfoCmd).stdout)
            val grepDomainsPattern = (PrivacySpecs.EXTRA_HOSTS_DOMAINS + PrivacySpecs.PROTECTED_DOMAINS)
                .joinToString("|") { it.replace(".", "\\.") }
            val matchedHostsLines = ShellRunner.runRoot(
                "grep -E '($grepDomainsPattern)' ${PrivacySpecs.HOSTS_DST} 2>/dev/null || true"
            ).stdout

            val hostsState = HostsAuditState(
                adawayInstalled = deviceState.adawayInstalled,
                isMemoryMounted = (hostsInfo["MOUNTED"]?.toIntOrNull() ?: 0) > 0,
                hostsLineCount = hostsInfo["LINES"]?.toIntOrNull() ?: 0,
                missingExtraDomains = HostsHelper.findMissingDomains(matchedHostsLines),
                blockedProtectedDomains = HostsHelper.findBlockedProtectedDomains(matchedHostsLines)
            )

            Triple(deviceState, pkgStatuses, fwState to hostsState)
        }

    suspend fun lockAutoOta(): LogEntry {
        val cmd = """
            settings put secure auto_download 0
            settings put secure auto_update 0
            settings put global is_auto_update 0
            settings put global ota_disable_automatic_update 1
        """.trimIndent()
        val res = ShellRunner.runRoot(cmd)
        return LogEntry(
            time = nowTime(),
            stepTitle = "步骤 1 · 锁死自动 OTA",
            ok = res.isSuccess,
            message = if (res.isSuccess) {
                "已关闭自动下载与智能更新标志（保留 com.android.updater 防异常）。"
            } else {
                "执行失败：${res.combined}"
            }
        )
    }

    suspend fun disableSelectedTelemetry(selectedPackages: List<String>, hasUser999: Boolean): LogEntry {
        if (selectedPackages.isEmpty()) {
            return LogEntry(nowTime(), "步骤 2 · 禁用遥测组件", false, "未勾选任何已安装组件。")
        }
        val sb = StringBuilder()
        for (pkg in selectedPackages) {
            if (!isValidPackageName(pkg)) continue
            sb.append("pm disable-user --user 0 ").append(pkg).append(" 2>/dev/null || true\n")
            sb.append("am force-stop --user 0 ").append(pkg).append(" 2>/dev/null || true\n")
            if (hasUser999) {
                sb.append("if pm list packages --user 999 2>/dev/null | grep -q '^package:").append(pkg).append("$'; then\n")
                sb.append("  pm disable-user --user 999 ").append(pkg).append(" 2>/dev/null || true\n")
                sb.append("  am force-stop --user 999 ").append(pkg).append(" 2>/dev/null || true\n")
                sb.append("fi\n")
            }
        }
        sb.append("echo ANALYTICS_PROCS=$(ps -A -o NAME 2>/dev/null | grep -c analytics)\n")
        val res = ShellRunner.runRoot(sb.toString(), timeoutSec = 25)
        val procs = parseKeyValue(res.stdout)["ANALYTICS_PROCS"] ?: "?"
        return LogEntry(
            time = nowTime(),
            stepTitle = "步骤 2 · 禁用遥测 + 双开补刀",
            ok = res.isSuccess,
            message = "已处理 ${selectedPackages.size} 个组件（含 User 999 双开核查），当前 analytics 活跃进程：$procs 个。"
        )
    }

    suspend fun applyAfwallBlacklist(selectedUids: List<Int>): LogEntry = withContext(Dispatchers.IO) {
        val safeUids = UidSafetyGuard.filterSafeUids(selectedUids)
        if (safeUids.isEmpty()) {
            return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "没有可安全封禁的已装应用 UID（已自动排除 UID 1000 及底层系统 UID）。")
        }

        val prefsPath = "/data/data/${PrivacySpecs.AFWALL_PACKAGE}/shared_prefs/AFWallPrefs.xml"
        val backupPath = "${PrivacySpecs.BACKUP_DIR}/AFWallPrefs.xml.bak"

        // Read existing XML & backup first time
        val existingXml = ShellRunner.runRoot(
            "mkdir -p ${PrivacySpecs.BACKUP_DIR} && if [ -f $prefsPath ] && [ ! -f $backupPath ]; then cp -p $prefsPath $backupPath; fi && cat $prefsPath 2>/dev/null || true"
        ).stdout

        val mergedXml = UidSafetyGuard.mergeAfwallPrefsXml(existingXml, safeUids)
        val tmpFile = File(context.cacheDir, "afwall_prefs_merged.xml")
        tmpFile.writeText(mergedXml, Charsets.UTF_8)

        val applyCmd = """
            OWNER=$(stat -c '%u:%g' /data/data/${PrivacySpecs.AFWALL_PACKAGE} 2>/dev/null)
            if [ -z "${'$'}OWNER" ]; then
              echo "ERR_NO_AFWALL_DIR"
              exit 2
            fi
            mkdir -p /data/data/${PrivacySpecs.AFWALL_PACKAGE}/shared_prefs
            chown "${'$'}OWNER" /data/data/${PrivacySpecs.AFWALL_PACKAGE}/shared_prefs
            chmod 771 /data/data/${PrivacySpecs.AFWALL_PACKAGE}/shared_prefs
            am force-stop ${PrivacySpecs.AFWALL_PACKAGE} 2>/dev/null || true
            cp '${tmpFile.absolutePath}' '$prefsPath'
            chown "${'$'}OWNER" '$prefsPath'
            chmod 660 '$prefsPath'
            restorecon '$prefsPath' 2>/dev/null || true
            dumpsys deviceidle whitelist +${PrivacySpecs.AFWALL_PACKAGE} >/dev/null 2>&1 || true
            am broadcast -a android.intent.action.BOOT_COMPLETED -n ${PrivacySpecs.AFWALL_PACKAGE}/.broadcast.OnBootReceiver --user 0 >/dev/null 2>&1 || true
            sleep 2
            echo "V4=$(iptables -S 2>/dev/null | grep -c afwall)"
            echo "V6=$(ip6tables -S 2>/dev/null | grep -c afwall)"
            echo "U1000_V4=$(iptables -S 2>/dev/null | grep -c -w 'uid-owner 1000')"
            echo "U1000_V6=$(ip6tables -S 2>/dev/null | grep -c -w 'uid-owner 1000')"
        """.trimIndent()

        val res = ShellRunner.runRoot(applyCmd, timeoutSec = 25)
        tmpFile.delete()
        val kv = parseKeyValue(res.stdout)
        val v4 = kv["V4"]?.toIntOrNull() ?: 0
        val v6 = kv["V6"]?.toIntOrNull() ?: 0
        val u1000 = (kv["U1000_V4"]?.toIntOrNull() ?: 0) + (kv["U1000_V6"]?.toIntOrNull() ?: 0)

        if (!res.isSuccess || res.stdout.contains("ERR_NO_AFWALL_DIR")) {
            return@withContext LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", false, "未找到 AFWall+ 数据目录，请先安装并打开一次 AFWall+ 授予 Root 权限。")
        }

        val hint = if (v4 == 0) {
            "配置已写入并加入 Doze 白名单，但检测到规则尚未自动加载——请点下方「打开 AFWall+」手动点右上角「启用防火墙 / 应用规则」即可。"
        } else {
            "已精准封禁 ${safeUids.size} 个 UID（${safeUids.joinToString(",")}），IPv4 $v4 / IPv6 $v6 条规则已生效，UID 1000 拦截数：$u1000。"
        }
        LogEntry(nowTime(), "步骤 3 · 配置 AFWall+", u1000 == 0, hint)
    }

    suspend fun applyHostsAndExtraDomains(): LogEntry = withContext(Dispatchers.IO) {
        var dbNote = "未检测到 AdAway 数据库（仅更新内存 Hosts）"
        val dbPath = "/data/data/${PrivacySpecs.ADAWAY_PACKAGE}/databases/app.db"
        val localDb = File(context.cacheDir, "adaway_app_copy.db")
        val hasDb = ShellRunner.runRoot("[ -f '$dbPath' ] && echo YES || echo NO").stdout.trim() == "YES"

        if (hasDb) {
            val copyRes = ShellRunner.runRoot(
                "am force-stop ${PrivacySpecs.ADAWAY_PACKAGE} 2>/dev/null || true && cp '$dbPath' '${localDb.absolutePath}' && chmod 666 '${localDb.absolutePath}'"
            )
            if (copyRes.isSuccess && localDb.exists()) {
                try {
                    var inserted = 0
                    SQLiteDatabase.openDatabase(localDb.absolutePath, null, SQLiteDatabase.OPEN_READWRITE).use { db ->
                        val cols = mutableSetOf<String>()
                        db.rawQuery("PRAGMA table_info(hosts_lists)", null).use { c ->
                            while (c.moveToNext()) {
                                cols.add(c.getString(1))
                            }
                        }
                        if ("host" in cols && "type" in cols && "enabled" in cols && "source_id" in cols) {
                            db.beginTransaction()
                            try {
                                for (domain in PrivacySpecs.EXTRA_HOSTS_DOMAINS) {
                                    var exists = false
                                    db.rawQuery(
                                        "SELECT 1 FROM hosts_lists WHERE host = ? AND source_id = 1 LIMIT 1",
                                        arrayOf(domain)
                                    ).use { c ->
                                        exists = c.moveToFirst()
                                    }
                                    if (!exists) {
                                        db.execSQL(
                                            "INSERT INTO hosts_lists (host, type, enabled, source_id) VALUES (?, 0, 1, 1)",
                                            arrayOf(domain)
                                        )
                                        inserted++
                                    }
                                }
                                db.setTransactionSuccessful()
                            } finally {
                                db.endTransaction()
                            }
                        }
                    }
                    val restoreDbCmd = """
                        OWNER=$(stat -c '%u:%g' /data/data/${PrivacySpecs.ADAWAY_PACKAGE} 2>/dev/null)
                        cp '${localDb.absolutePath}' '$dbPath'
                        rm -f '${dbPath}-wal' '${dbPath}-shm' 2>/dev/null || true
                        chown "${'$'}OWNER" '$dbPath'
                        chmod 660 '$dbPath'
                        restorecon '$dbPath' 2>/dev/null || true
                    """.trimIndent()
                    val backRes = ShellRunner.runRoot(restoreDbCmd)
                    dbNote = if (backRes.isSuccess) "AdAway 持久化用户表新增 $inserted 域" else "AdAway 数据库回写跳过（仍生效于内存 Hosts）"
                } catch (e: Exception) {
                    dbNote = "AdAway 数据库跳过（${e.message}）"
                } finally {
                    localDb.delete()
                }
            }
        }

        // Ensure /data/adb/hosts/hosts exists, append missing 7 domains, bind-mount purely in memory
        val appendLines = PrivacySpecs.EXTRA_HOSTS_DOMAINS.joinToString("\n") { domain ->
            "grep -qE '(^|[[:space:]])${domain.replace(".", "\\.")}([[:space:]]|$)' '${PrivacySpecs.HOSTS_SRC}' || echo '127.0.0.1 $domain' >> '${PrivacySpecs.HOSTS_SRC}'"
        }
        val mountCmd = """
            mkdir -p /data/adb/hosts
            if [ ! -f '${PrivacySpecs.HOSTS_SRC}' ]; then
              cp '${PrivacySpecs.HOSTS_DST}' '${PrivacySpecs.HOSTS_SRC}'
            fi
            $appendLines
            chmod 644 '${PrivacySpecs.HOSTS_SRC}'
            chcon u:object_r:system_file:s0 '${PrivacySpecs.HOSTS_SRC}' 2>/dev/null || true
            if ! mount | grep -q ' on ${PrivacySpecs.HOSTS_DST} '; then
              mount --bind '${PrivacySpecs.HOSTS_SRC}' '${PrivacySpecs.HOSTS_DST}'
            fi
            echo "MOUNTED=$(mount | grep -c ' on ${PrivacySpecs.HOSTS_DST} ')"
            echo "LINES=$(wc -l < '${PrivacySpecs.HOSTS_DST}')"
            echo "PING_TRK=$(ping -c 1 -W 2 flash.sec.miui.com 2>/dev/null | grep -c '127.0.0.1')"
        """.trimIndent()

        val res = ShellRunner.runRoot(mountCmd, timeoutSec = 20)
        val kv = parseKeyValue(res.stdout)
        val mounted = (kv["MOUNTED"]?.toIntOrNull() ?: 0) > 0
        val lines = kv["LINES"] ?: "?"
        val pingOk = (kv["PING_TRK"]?.toIntOrNull() ?: 0) > 0
        LogEntry(
            time = nowTime(),
            stepTitle = "步骤 4 · Hosts 补漏与内存挂载",
            ok = res.isSuccess && mounted,
            message = "$dbNote；内存挂载=${if (mounted) "已生效" else "未挂载"}（$lines 行），实测 flash.sec.miui.com → 127.0.0.1：${if (pingOk) "命中" else "待验证"}。"
        )
    }

    suspend fun applyPrivacySwitchesAndRestoreScript(): LogEntry = withContext(Dispatchers.IO) {
        val scriptContent = HostsHelper.buildGenericRestoreScript()
        val tmpScript = File(context.cacheDir, "restore_privacy.sh")
        tmpScript.writeBytes(scriptContent.replace("\r\n", "\n").toByteArray(Charsets.UTF_8))

        val cmd = """
            settings put global wifi_scan_always_enabled 0 2>/dev/null || true
            settings put system wifi_assistant 0 2>/dev/null || true
            settings put global personalized_ad_enabled 0 2>/dev/null || true
            settings put secure upload_log_pref 0 2>/dev/null || true
            settings put global adb_allowed_connection_time 0 2>/dev/null || true
            mkdir -p /data/adb
            cp '${tmpScript.absolutePath}' '${PrivacySpecs.RESTORE_SCRIPT_PATH}'
            chown root:root '${PrivacySpecs.RESTORE_SCRIPT_PATH}'
            chmod 755 '${PrivacySpecs.RESTORE_SCRIPT_PATH}'
            echo "SCRIPT_OK=$( [ -x '${PrivacySpecs.RESTORE_SCRIPT_PATH}' ] && echo 1 || echo 0 )"
        """.trimIndent()
        val res = ShellRunner.runRoot(cmd)
        tmpScript.delete()
        val ok = res.isSuccess && parseKeyValue(res.stdout)["SCRIPT_OK"] == "1"
        LogEntry(
            time = nowTime(),
            stepTitle = "步骤 5 · 隐私收口与恢复脚本",
            ok = ok,
            message = if (ok) {
                "已关闭后台 WLAN 扫描 / 弱网切换 / 广告诊断开关，并部署 ${PrivacySpecs.RESTORE_SCRIPT_PATH}。"
            } else {
                "部署失败：${res.combined}"
            }
        )
    }

    suspend fun runRestoreScriptNow(): LogEntry {
        val exists = ShellRunner.runRoot("[ -f '${PrivacySpecs.RESTORE_SCRIPT_PATH}' ] && echo YES || echo NO").stdout.trim() == "YES"
        if (!exists) {
            applyPrivacySwitchesAndRestoreScript()
        }
        val res = ShellRunner.runRoot("sh '${PrivacySpecs.RESTORE_SCRIPT_PATH}'", timeoutSec = 25)
        return LogEntry(
            time = nowTime(),
            stepTitle = "重启后 3 秒一键恢复",
            ok = res.isSuccess,
            message = res.combined.ifBlank { "执行完成" }
        )
    }

    suspend fun runFullVerification(): List<VerificationItem> = withContext(Dispatchers.IO) {
        val (dev, pkgs, fwHosts) = runFullScan()
        val (fw, hosts) = fwHosts
        val analyticsProcs = if (dev.hasRoot) {
            ShellRunner.runRoot("ps -A -o NAME 2>/dev/null | grep -c analytics").stdout.trim().toIntOrNull() ?: -1
        } else -1

        val installedPkgs = pkgs.filter { it.installedU0 }
        val disabledPkgs = installedPkgs.count { it.disabledU0 }
        val u999AnalyticsLeak = pkgs.firstOrNull { it.spec.packageName == "com.miui.analytics" }
            ?.let { it.installedU999 && !it.disabledU999 } == true

        listOf(
            VerificationItem(
                "Root 权限环境",
                dev.hasRoot,
                if (dev.hasRoot) "已获取 uid=0(root)" else "未授权 Root，请在 KernelSU / Magisk 放行"
            ),
            VerificationItem(
                "自动 OTA 锁死",
                dev.autoOtaLocked,
                if (dev.autoOtaLocked) "自动下载与更新均已关闭（挂起包 ${dev.pendingOtaCount} 个）" else "尚未全部关闭，请执行步骤 1"
            ),
            VerificationItem(
                "应用层遥测禁用 + 双开清零",
                installedPkgs.isNotEmpty() && disabledPkgs == installedPkgs.size && !u999AnalyticsLeak && analyticsProcs == 0,
                "机主禁用 $disabledPkgs/${installedPkgs.size}，双开漏网=${if (u999AnalyticsLeak) "有!" else "无"}，analytics 进程=${if (analyticsProcs >= 0) analyticsProcs else "?"}"
            ),
            VerificationItem(
                "AFWall+ 双栈规则 & UID 1000 零误伤",
                fw.ipv4RuleCount > 0 && fw.uid1000RuleCount == 0,
                "IPv4 ${fw.ipv4RuleCount} / IPv6 ${fw.ipv6RuleCount} 条，UID 1000 拦截=${fw.uid1000RuleCount}（期望 0）"
            ),
            VerificationItem(
                "AdAway 内存 Hosts 挂载 & 补漏 7 域",
                hosts.isMemoryMounted && hosts.missingExtraDomains.isEmpty() && hosts.blockedProtectedDomains.isEmpty(),
                "挂载=${if (hosts.isMemoryMounted) "已生效" else "未挂载"}（${hosts.hostsLineCount} 行），缺域=${hosts.missingExtraDomains.size}，核心云误伤=${hosts.blockedProtectedDomains.size}"
            ),
            VerificationItem(
                "后台扫描/弱网切换 & 恢复脚本",
                dev.wifiScanOff && dev.wifiAssistantOff && dev.restoreScriptInstalled,
                "WLAN扫描=${if (dev.wifiScanOff) "关" else "开"}，弱网切换=${if (dev.wifiAssistantOff) "关" else "开"}，恢复脚本=${if (dev.restoreScriptInstalled) "就绪" else "未部署"}"
            )
        )
    }

    suspend fun rollbackAll(): LogEntry = withContext(Dispatchers.IO) {
        val sb = StringBuilder()
        // 1. Re-enable all 7 packages on u0 & u999
        for (spec in PrivacySpecs.TELEMETRY_PACKAGES) {
            sb.append("pm enable --user 0 ").append(spec.packageName).append(" 2>/dev/null || true\n")
            sb.append("pm enable --user 999 ").append(spec.packageName).append(" 2>/dev/null || true\n")
        }
        // 2. Restore AFWallPrefs.xml backup if exists
        val prefsPath = "/data/data/${PrivacySpecs.AFWALL_PACKAGE}/shared_prefs/AFWallPrefs.xml"
        val backupPath = "${PrivacySpecs.BACKUP_DIR}/AFWallPrefs.xml.bak"
        sb.append("""
            if [ -f '$backupPath' ]; then
              OWNER=$(stat -c '%u:%g' /data/data/${PrivacySpecs.AFWALL_PACKAGE} 2>/dev/null)
              am force-stop ${PrivacySpecs.AFWALL_PACKAGE} 2>/dev/null || true
              cp -p '$backupPath' '$prefsPath'
              [ -n "${'$'}OWNER" ] && chown "${'$'}OWNER" '$prefsPath'
              chmod 660 '$prefsPath'
              restorecon '$prefsPath' 2>/dev/null || true
            fi
            if mount | grep -q ' on ${PrivacySpecs.HOSTS_DST} '; then
              umount '${PrivacySpecs.HOSTS_DST}' 2>/dev/null || true
            fi
            settings put global wifi_scan_always_enabled 1 2>/dev/null || true
            settings put system wifi_assistant 1 2>/dev/null || true
        """.trimIndent())

        val res = ShellRunner.runRoot(sb.toString(), timeoutSec = 25)
        LogEntry(
            time = nowTime(),
            stepTitle = "一键全部回滚恢复",
            ok = res.isSuccess,
            message = if (res.isSuccess) {
                "已恢复启用 7 个系统组件（含双开）、还原 AFWall+ 备份配置、卸载内存 Hosts 挂载并恢复 WLAN 默认设置。"
            } else {
                "回滚过程中有提示：${res.combined}"
            }
        )
    }

    private fun parseKeyValue(output: String): Map<String, String> {
        val map = hashMapOf<String, String>()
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
