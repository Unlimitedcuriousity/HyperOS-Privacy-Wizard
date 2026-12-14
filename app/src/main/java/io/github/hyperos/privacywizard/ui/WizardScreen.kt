package io.github.hyperos.privacywizard.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Restore
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.hyperos.privacywizard.core.CheckState
import io.github.hyperos.privacywizard.core.FirewallCategory
import io.github.hyperos.privacywizard.core.PrivacySpecs

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WizardScreen(viewModel: WizardViewModel) {
    val ui by viewModel.ui.collectAsState()
    val context = LocalContext.current

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopHeaderBar(
                isBusy = ui.isBusy,
                hasRoot = ui.device.hasRoot,
                onRefresh = { viewModel.refreshAll() },
                onQuickRestore = { viewModel.executeQuickRestoreAfterReboot() }
            )
        },
        bottomBar = {
            BottomActionDeck(
                isBusy = ui.isBusy,
                logCount = ui.logs.size,
                onVerify = { viewModel.executeFullVerification() },
                onLogs = { viewModel.setLogsSheetVisible(true) },
                onRollback = { viewModel.setRollbackDialogVisible(true) }
            )
        }
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (ui.isBusy) {
                item {
                    Surface(
                        color = MaterialTheme.colorScheme.primaryContainer,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.2.dp,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Text(
                                text = ui.busyLabel.ifBlank { "执行中..." },
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                                fontWeight = FontWeight.Medium
                            )
                        }
                    }
                }
            }

            ui.bannerMessage?.let { msg ->
                item {
                    Surface(
                        color = MaterialTheme.colorScheme.surface,
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.Top,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Shield,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(18.dp).padding(top = 2.dp)
                            )
                            Text(
                                text = msg,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f),
                                lineHeight = 19.sp
                            )
                            TextButton(
                                onClick = { viewModel.dismissBanner() },
                                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp)
                            ) {
                                Text("知道了", fontSize = 12.sp)
                            }
                        }
                    }
                }
            }

            item {
                DeviceSummaryHero(ui = ui, onOpenKernelSu = { launchPackage(context, PrivacySpecs.KERNELSU_PACKAGE, "KernelSU") })
            }

            // Step 1: Audit & Lock Auto-OTA
            item {
                val d = ui.device
                val stepDone = d.hasRoot && d.autoOtaLocked == true
                WizardStepCard(
                    stepNumber = 1,
                    title = "设备体检 & 锁死自动更新",
                    subtitle = "关闭 4 项自动更新标志，保留更新组件防异常",
                    badgeText = when {
                        !d.hasRoot -> "需 Root"
                        stepDone -> "已锁死"
                        d.autoOtaLocked == null -> "未知"
                        else -> "待执行"
                    },
                    badgeDone = stepDone,
                    expanded = ui.expandedStep == 1,
                    onToggle = { viewModel.selectStep(1) }
                ) {
                    if (d.isXiaomiRom == false) {
                        WarningBox("当前非小米 HyperOS / MIUI 系统，部分小米专属包名和设置键可能不适用，请谨慎执行。")
                        Spacer(Modifier.height(8.dp))
                    }
                    InfoRow("机型 / 系统", "${d.brand} ${d.model} · Android ${d.androidVersion}")
                    if (d.hyperOsVersion.isNotBlank()) {
                        InfoRow("系统版本", d.hyperOsVersion)
                    }
                    InfoRow("安全补丁", d.securityPatch)
                    InfoRow(
                        "应用双开 (User 999)",
                        when (d.hasUser999) {
                            true -> "已开启（步骤 2 将自动补刀）"
                            false -> "未启用"
                            null -> "未知（需 Root 体检）"
                        }
                    )
                    InfoRow(
                        "后台挂起 OTA 包",
                        when (val cnt = d.pendingOtaCount) {
                            null -> "未知（需 Root 体检）"
                            0 -> "0 个（安全）"
                            else -> "$cnt 个（请先确认）"
                        }
                    )
                    InfoRow(
                        "配套神器检测",
                        "AFWall+ ${yesNo(d.afwallInstalled)} · AdAway ${yesNo(d.adawayInstalled)} · InstallerX ${yesNo(d.installerXInstalled)}"
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(
                            onClick = { viewModel.executeStep1LockOta() },
                            enabled = !ui.isBusy && d.isXiaomiRom == true,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("一键锁死自动 OTA")
                        }
                        OutlinedButton(
                            onClick = { openUpdaterSettings(context) },
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Icon(Icons.AutoMirrored.Outlined.OpenInNew, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("系统更新")
                        }
                    }
                }
            }

            // Step 2: Disable Telemetry + Dual App User 999
            item {
                val installed = ui.telemetryPkgs.filter { it.installedU0 == true || it.installedU999 == true }
                val allDisabled = installed.isNotEmpty() && installed.all {
                    (it.installedU0 != true || it.disabledU0 == true) &&
                        (it.installedU999 != true || it.disabledU999 == true)
                }
                val u999Leak = ui.telemetryPkgs.any { it.installedU999 == true && it.disabledU999 == false }
                WizardStepCard(
                    stepNumber = 2,
                    title = "禁用 7 遥测包 + 双开补刀",
                    subtitle = "不删系统分区，pm disable-user 跨重启永久生效",
                    badgeText = when {
                        !ui.device.hasRoot -> "需 Root"
                        u999Leak -> "双开有漏网!"
                        allDisabled -> "已全禁"
                        else -> "${installed.count { it.disabledU0 == true }}/${installed.size}"
                    },
                    badgeDone = allDisabled && !u999Leak,
                    badgeWarn = u999Leak,
                    expanded = ui.expandedStep == 2,
                    onToggle = { viewModel.selectStep(2) }
                ) {
                    if (u999Leak) {
                        WarningBox("检测到应用双开空间 (User 999) 存在未禁用的遥测包，点击下方按钮会自动在 User 0 与 User 999 同步禁用并强停。")
                        Spacer(Modifier.height(8.dp))
                    }
                    ui.telemetryPkgs.forEach { item ->
                        val present = item.installedU0 == true || item.installedU999 == true
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .clickable(enabled = present && !ui.isBusy) { viewModel.toggleTelemetryPkg(item.spec.packageName) }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = item.selected && present,
                                onCheckedChange = { if (present) viewModel.toggleTelemetryPkg(item.spec.packageName) },
                                enabled = present && !ui.isBusy
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        text = item.spec.label,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.Medium,
                                        color = if (present) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    val statusLabel = when {
                                        item.installedU0 == null -> "未知"
                                        !present -> "未安装"
                                        item.installedU999 == true && item.disabledU999 == false -> "双开活跃"
                                        item.disabledU0 == true -> "已禁用"
                                        else -> "运行中"
                                    }
                                    val statusColor = when {
                                        item.installedU0 == null || !present -> MaterialTheme.colorScheme.onSurfaceVariant
                                        item.installedU999 == true && item.disabledU999 == false -> MaterialTheme.colorScheme.error
                                        item.disabledU0 == true -> MaterialTheme.colorScheme.primary
                                        else -> WizardPalette.Amber
                                    }
                                    Text(
                                        text = statusLabel,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = statusColor
                                    )
                                }
                                Text(
                                    text = "${item.spec.packageName} · ${item.spec.description}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                    val selectedInstalled = installed.filter { it.selected }
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = { viewModel.executeStep2Disable() },
                        enabled = !ui.isBusy && selectedInstalled.isNotEmpty(),
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("一键禁用勾选组件（含双开空间补刀）")
                    }
                }
            }

            // Step 3: AFWall+ Dynamic UID Firewall
            item {
                val fw = ui.firewall
                val fwOk = fw.isDualStackActiveAndSafe
                val isWhitelistBlocked = (fw.blockMode.isNotBlank() && fw.blockMode != "blacklist") || fw.multiProfileEnabled
                WizardStepCard(
                    stepNumber = 3,
                    title = "AFWall+ 动态 UID 精准断网",
                    subtitle = "实时重查本机 UID，强制禁碰系统 UID 且不反转白名单",
                    badgeText = when {
                        fw.multiProfileEnabled -> "多配置保护"
                        isWhitelistBlocked -> "白名单保护"
                        fwOk -> "双栈生效"
                        !fw.afwallInstalled -> "未装 AFWall+"
                        !ui.device.hasRoot -> "需 Root"
                        else -> "待配置"
                    },
                    badgeDone = fwOk,
                    badgeWarn = isWhitelistBlocked || (fw.protectedUidViolations ?: 0) > 0,
                    expanded = ui.expandedStep == 3,
                    onToggle = { viewModel.selectStep(3) }
                ) {
                    WarningBox(
                        when {
                            fw.multiProfileEnabled -> "检测到 AFWall+ 开启了多配置文件模式（enableMultiProfile=true），已中止覆写以防改错当前生效配置。"
                            isWhitelistBlocked -> "检测到 AFWall+ 当前处于「${fw.blockMode}」模式，本向导已自动禁止覆写以防反向断网。如需使用黑名单方案，请先在 AFWall+ 手动切为黑名单并清空旧列表。"
                            else -> "安全硬红线：写入前实时按包名解析本机 UID 并校验共享 UID，代码层强制排除全部 <10000 及 UID 1000 系统身份；若常用某输入法在线语音转文字请取消勾选；写入后可点右侧 AFWall+ 确认菜单显示「禁用防火墙」并设省电为「无限制」。"
                        }
                    )
                    Spacer(Modifier.height(8.dp))
                    InfoRow("AFWall+ 状态", if (fw.afwallInstalled) "已安装（模式：${fw.blockMode.ifBlank { "未初始化" }}）" else "未安装，请先安装并打开一次")
                    InfoRow(
                        "双栈规则核验",
                        "IPv4 ${fw.ipv4RuleCount ?: "未知"}(hook=${fw.ipv4OutputHook ?: "?"}) · IPv6 ${fw.ipv6RuleCount ?: "未知"}(hook=${fw.ipv6OutputHook ?: "?"}) · 系统UID违规=${fw.protectedUidViolations ?: "未知"}"
                    )
                    fw.profileXmlError?.let { err ->
                        InfoRow("配置文件诊断", "异常：$err")
                    }
                    fw.uidInventoryError?.let { err ->
                        InfoRow("UID 清单诊断", "异常：$err")
                    }
                    Spacer(Modifier.height(6.dp))

                    val installedTargets = fw.targets.filter { it.isInstalled }
                    if (installedTargets.isEmpty() && ui.device.hasRoot) {
                        Text(
                            text = "本机未检测到待断网的目标组件或常用国产输入法。",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        FirewallCategory.entries.forEach { cat ->
                            val group = installedTargets.filter { it.spec.category == cat }
                            if (group.isNotEmpty()) {
                                Text(
                                    text = cat.title,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(top = 6.dp, bottom = 2.dp)
                                )
                                group.forEach { target ->
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clip(RoundedCornerShape(8.dp))
                                            .clickable(enabled = !ui.isBusy) { viewModel.toggleFirewallTarget(target.spec.packageName) }
                                            .padding(vertical = 3.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Checkbox(
                                            checked = target.selected,
                                            onCheckedChange = { viewModel.toggleFirewallTarget(target.spec.packageName) },
                                            enabled = !ui.isBusy
                                        )
                                        Column(modifier = Modifier.weight(1f)) {
                                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                                Text(target.spec.label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                                                Text(
                                                    text = "UID ${target.allSafeUids.joinToString("/")}",
                                                    fontSize = 11.sp,
                                                    fontFamily = FontFamily.Monospace,
                                                    color = MaterialTheme.colorScheme.tertiary
                                                )
                                                if (target.alreadyBlockedInBlacklist) {
                                                    Text("已在黑名单", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary)
                                                }
                                            }
                                            Text(
                                                text = target.spec.description,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    val selectedTargets = installedTargets.filter { it.selected }
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(
                            onClick = { viewModel.executeStep3Firewall() },
                            enabled = !ui.isBusy && fw.afwallInstalled && selectedTargets.isNotEmpty() && !isWhitelistBlocked && fw.uidInventoryError == null,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("写入黑名单并应用")
                        }
                        OutlinedButton(
                            onClick = { launchPackage(context, PrivacySpecs.AFWALL_PACKAGE, "AFWall+") },
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Icon(Icons.AutoMirrored.Outlined.OpenInNew, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("AFWall+")
                        }
                    }
                }
            }

            // Step 4: Pure-Memory Hosts Mount + Copy 7 Domains for AdAway (Zero DB corruption risk!)
            item {
                val h = ui.hosts
                val hostsOk = h.isCleanAndMounted
                val hasHostConflict = h.conflictingDomains?.isNotEmpty() == true || h.blockedProtectedDomains?.isNotEmpty() == true
                WizardStepCard(
                    stepNumber = 4,
                    title = "AdAway 补 7 域 & 内存 Hosts",
                    subtitle = "设备端零截断纯内存挂载，不改 AdAway 数据库零毁库风险",
                    badgeText = when {
                        !ui.device.hasRoot -> "需 Root"
                        hasHostConflict -> "存在冲突"
                        hostsOk -> "${h.hostsLineCount ?: "?"} 行生效"
                        h.missingExtraDomains == null -> "未知"
                        else -> "缺 ${h.missingExtraDomains.size} 域"
                    },
                    badgeDone = hostsOk,
                    badgeWarn = hasHostConflict,
                    expanded = ui.expandedStep == 4,
                    onToggle = { viewModel.selectStep(4) }
                ) {
                    WarningBox("未解 BL 推荐顺序：① 先点下方「纯内存挂载并补 7 域」让只读 hosts 变为内存可写 → ② 点「复制 7 域」并打开 AdAway（Root 模式）更新 87,700+ 在线源、粘入阻止列表持久保存 → ③ 绝不直接读写 AdAway 底层数据库，杜绝 WAL 损坏。")
                    Spacer(Modifier.height(8.dp))
                    InfoRow("AdAway 状态", if (h.adawayInstalled) "已安装" else "未安装（仍可独立使用纯内存 7 域挂载）")
                    InfoRow(
                        "内存挂载状态",
                        when (h.isMemoryMounted) {
                            true -> "已挂载（${h.hostsLineCount ?: "?"} 行${if (h.ownedByWizard == true) " · 本向导管理" else ""}）"
                            false -> "尚未挂载（当前 ${h.hostsLineCount ?: "?"} 行）"
                            null -> "未知（需 Root 体检）"
                        }
                    )
                    InfoRow(
                        "7 个补漏遥测域",
                        when (val miss = h.missingExtraDomains) {
                            null -> "未知（需 Root 体检）"
                            emptyList<String>() -> "全部 7/7 已映射至回环拦截"
                            else -> "缺失：${miss.joinToString(", ")}"
                        }
                    )
                    InfoRow(
                        "核心云白名单保护",
                        when (val bp = h.blockedProtectedDomains) {
                            null -> "未知（需 Root 体检）"
                            emptyList<String>() -> "正常放行（小米账号 / 小米云 / 米家）"
                            else -> "警告：误拦了 ${bp.joinToString(", ")}"
                        }
                    )
                    h.conflictingDomains?.takeIf { it.isNotEmpty() }?.let { conflicts ->
                        InfoRow(
                            "非回环冲突映射",
                            conflicts.entries.joinToString("；") { (dom, ips) -> "$dom -> ${ips.joinToString(",")}" }
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = { viewModel.executeStep4Hosts() },
                        enabled = !ui.isBusy,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("纯内存挂载 Hosts 并补 7 域")
                    }
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = {
                                val text = PrivacySpecs.EXTRA_HOSTS_DOMAINS.joinToString("\n")
                                val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cb.setPrimaryClip(ClipData.newPlainText("extra_hosts_domains", text))
                                Toast.makeText(context, "已复制 7 个补漏域名，可粘贴至 AdAway 阻止列表", Toast.LENGTH_SHORT).show()
                            },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Icon(Icons.Outlined.ContentCopy, null, modifier = Modifier.size(15.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("复制 7 域", fontSize = 12.sp)
                        }
                        OutlinedButton(
                            onClick = { launchPackage(context, PrivacySpecs.ADAWAY_PACKAGE, "AdAway") },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Icon(Icons.AutoMirrored.Outlined.OpenInNew, null, modifier = Modifier.size(15.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("打开 AdAway", fontSize = 12.sp)
                        }
                    }
                }
            }

            // Step 5: Privacy Switches + InstallerX + Verified Reboot Recovery Script
            item {
                val d = ui.device
                val step5Done = d.wifiScanOff == true &&
                    d.wifiAssistantOff == true &&
                    d.adPersonalizedOff == true &&
                    d.uploadLogOff == true &&
                    d.restoreScriptVerified == true
                WizardStepCard(
                    stepNumber = 5,
                    title = "隐私收口 · 装包 & 重启兜底",
                    subtitle = "关后台扫描/弱网切/广告诊断，部署校验版恢复脚本",
                    badgeText = when {
                        !d.hasRoot -> "需 Root"
                        step5Done -> "已就绪"
                        else -> "待完成"
                    },
                    badgeDone = step5Done,
                    expanded = ui.expandedStep == 5,
                    onToggle = { viewModel.selectStep(5) }
                ) {
                    InfoRow("后台 WLAN 随时扫描", boolUnknownText(d.wifiScanOff, "已关闭 (0)", "开启中"))
                    InfoRow("WLAN 弱网自动切换", boolUnknownText(d.wifiAssistantOff, "已关闭 (0)", "开启中"))
                    InfoRow("个性化广告 / 诊断日志", "${boolUnknownText(d.adPersonalizedOff, "关", "开")} / ${boolUnknownText(d.uploadLogOff, "关", "开")}")
                    InfoRow(
                        "InstallerX 离线装包",
                        when {
                            d.installerXIsDefault == true -> "已锁定为默认安装器 ✓（建议将小米省电设为无限制）"
                            d.installerXInstalled -> "已安装：请选 ROOT 授权 → 关「已启用 Xposed」→ 关网络访问 → 锁定默认"
                            else -> "未安装（建议安装以摆脱系统装包联网校验）"
                        }
                    )
                    InfoRow(
                        "重启安全恢复脚本",
                        when (d.restoreScriptVerified) {
                            true -> "已部署且 SHA-256 校验通过（不修改无线调试策略）"
                            false -> "尚未部署或版本需更新"
                            null -> "未知（需 Root 体检）"
                        }
                    )

                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = { viewModel.executeStep5PrivacyAndScript() },
                        enabled = !ui.isBusy && d.isXiaomiRom == true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("关闭隐私开关 + 部署校验版恢复脚本")
                    }
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = { launchPackage(context, PrivacySpecs.INSTALLERX_PACKAGE, "InstallerX-Revived") },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("打开 InstallerX", fontSize = 12.sp)
                        }
                        OutlinedButton(
                            onClick = { openPrivacySettings(context) },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("系统隐私/广告页", fontSize = 12.sp)
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(8.dp)) }
        }
    }

    // Verification Dialog
    ui.verificationItems?.let { items ->
        val passCount = items.count { it.state == CheckState.PASS }
        AlertDialog(
            onDismissRequest = { viewModel.dismissVerification() },
            icon = {
                Icon(
                    imageVector = Icons.Outlined.VerifiedUser,
                    contentDescription = null,
                    tint = if (passCount == items.size) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary
                )
            },
            title = { Text("全套验收结果 ($passCount/${items.size})") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items.forEach { item ->
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            val (icon, tint) = when (item.state) {
                                CheckState.PASS -> Icons.Outlined.CheckCircle to MaterialTheme.colorScheme.primary
                                CheckState.FAIL -> Icons.Outlined.ErrorOutline to MaterialTheme.colorScheme.error
                                CheckState.UNKNOWN -> Icons.AutoMirrored.Outlined.HelpOutline to MaterialTheme.colorScheme.onSurfaceVariant
                            }
                            Icon(
                                imageVector = icon,
                                contentDescription = null,
                                tint = tint,
                                modifier = Modifier.size(18.dp).padding(top = 2.dp)
                            )
                            Column {
                                Text(item.label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                                Text(item.detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = { viewModel.dismissVerification() }) {
                    Text("完成")
                }
            }
        )
    }

    // Rollback Confirmation Dialog (honest scope!)
    if (ui.showRollbackDialog) {
        AlertDialog(
            onDismissRequest = { viewModel.setRollbackDialogVisible(false) },
            icon = { Icon(Icons.Outlined.Restore, null, tint = MaterialTheme.colorScheme.error) },
            title = { Text("按快照回滚本向导改动？") },
            text = {
                Text(
                    "仅按版本化快照还原经由本向导修改过的项：重新启用被本向导禁用的组件、还原修改过的 OTA/WLAN/广告设置原值、在哈希未漂移时还原 AFWall+ 与 Hosts 备份、仅当启动 ID / 挂载 ID / 节点三项一致时卸载内存 Hosts 挂载。若任一项失败或检测到手动改动，将自动保留全部备份证据。",
                    style = MaterialTheme.typography.bodyMedium
                )
            },
            confirmButton = {
                Button(
                    onClick = { viewModel.executeRollbackAll() },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                ) {
                    Text("确认回滚")
                }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.setRollbackDialogVisible(false) }) {
                    Text("取消")
                }
            }
        )
    }

    // Execution Logs Sheet
    if (ui.showLogsSheet) {
        ModalBottomSheet(onDismissRequest = { viewModel.setLogsSheetVisible(false) }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp)
                    .padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("执行日志 (${ui.logs.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    TextButton(
                        onClick = {
                            val fullText = ui.logs.joinToString("\n\n") { "[${it.time}] ${it.stepTitle} (${if (it.ok) "OK" else "WARN"})\n${it.message}" }
                            val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cb.setPrimaryClip(ClipData.newPlainText("privacy_logs", fullText.ifBlank { "暂无日志" }))
                            Toast.makeText(context, "已复制执行日志", Toast.LENGTH_SHORT).show()
                        }
                    ) {
                        Icon(Icons.Outlined.ContentCopy, null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("复制全部")
                    }
                }
                if (ui.logs.isEmpty()) {
                    Text(
                        "尚未执行修改操作。按步骤 1 → 5 点击按钮即可在这里查看每一步实时返回。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    LazyColumn(
                        modifier = Modifier.height(300.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        items(ui.logs) { entry ->
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceVariant,
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                                        Text(
                                            entry.stepTitle,
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.Bold,
                                            color = if (entry.ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
                                        )
                                        Text(entry.time, fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                    Text(
                                        entry.message,
                                        fontSize = 12.sp,
                                        fontFamily = FontFamily.Monospace,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TopHeaderBar(
    isBusy: Boolean,
    hasRoot: Boolean,
    onRefresh: () -> Unit,
    onQuickRestore: () -> Unit
) {
    Surface(
        color = MaterialTheme.colorScheme.surface,
        tonalElevation = 0.dp,
        shadowElevation = 0.dp
    ) {
        Column(modifier = Modifier.fillMaxWidth().statusBarsPadding()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "小米隐私向导",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.ExtraBold
                    )
                    Text(
                        text = "纯离线 · 零联网权限 · 三层去遥测",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (hasRoot) {
                        OutlinedButton(
                            onClick = onQuickRestore,
                            enabled = !isBusy,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            shape = RoundedCornerShape(999.dp),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary)
                        ) {
                            Icon(Icons.Outlined.Bolt, null, modifier = Modifier.size(15.dp), tint = MaterialTheme.colorScheme.secondary)
                            Spacer(Modifier.width(3.dp))
                            Text("重启恢复", fontSize = 12.sp, color = MaterialTheme.colorScheme.secondary, fontWeight = FontWeight.SemiBold)
                        }
                    }
                    IconButton(onClick = onRefresh, enabled = !isBusy) {
                        Icon(Icons.Outlined.Refresh, contentDescription = "重新体检")
                    }
                }
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outline)
        }
    }
}

@Composable
private fun DeviceSummaryHero(
    ui: WizardUiState,
    onOpenKernelSu: () -> Unit
) {
    val d = ui.device
    Card(
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "${d.brand.uppercase()} ${d.model}",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = buildString {
                            append("Android ${d.androidVersion}")
                            if (d.hyperOsVersion.isNotBlank()) append(" · ${d.hyperOsVersion}")
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Surface(
                    color = if (d.hasRoot) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.secondaryContainer,
                    shape = RoundedCornerShape(999.dp)
                ) {
                    Text(
                        text = if (d.hasRoot) "Root 已就绪" else "未获 Root",
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = if (d.hasRoot) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary
                    )
                }
            }

            if (!d.hasRoot && d.audited) {
                WarningBox("请先在 KernelSU / Magisk 管理器中为「小米隐私向导」授予 Root 权限，再点击右上角刷新图标开始按步操作。")
                OutlinedButton(
                    onClick = onOpenKernelSu,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.AutoMirrored.Outlined.OpenInNew, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("打开 KernelSU 授权")
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    RedlineChip("零写 /system", Modifier.weight(1f))
                    RedlineChip("禁碰 UID 1000", Modifier.weight(1f))
                    RedlineChip("按快照可回滚", Modifier.weight(1f))
                }
            }
        }
    }
}

@Composable
private fun RedlineChip(text: String, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        color = MaterialTheme.colorScheme.surfaceVariant,
        shape = RoundedCornerShape(8.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
    ) {
        Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(vertical = 6.dp, horizontal = 4.dp)) {
            Text(text = text, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurface)
        }
    }
}

@Composable
private fun WizardStepCard(
    stepNumber: Int,
    title: String,
    subtitle: String,
    badgeText: String,
    badgeDone: Boolean,
    badgeWarn: Boolean = false,
    expanded: Boolean,
    onToggle: () -> Unit,
    content: @Composable () -> Unit
) {
    Card(
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(
            width = if (expanded) 1.5.dp else 1.dp,
            color = if (expanded) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline
        )
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onToggle)
                    .padding(horizontal = 14.dp, vertical = 13.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(28.dp)
                        .clip(CircleShape)
                        .background(
                            when {
                                badgeDone -> MaterialTheme.colorScheme.primary
                                badgeWarn -> MaterialTheme.colorScheme.error
                                else -> MaterialTheme.colorScheme.tertiary
                            }
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "$stepNumber",
                        color = Color.White,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                Surface(
                    color = when {
                        badgeDone -> MaterialTheme.colorScheme.primaryContainer
                        badgeWarn -> MaterialTheme.colorScheme.secondaryContainer
                        else -> MaterialTheme.colorScheme.surfaceVariant
                    },
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Text(
                        text = badgeText,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = when {
                            badgeDone -> MaterialTheme.colorScheme.primary
                            badgeWarn -> MaterialTheme.colorScheme.error
                            else -> MaterialTheme.colorScheme.onSurfaceVariant
                        }
                    )
                }
                Icon(
                    imageVector = if (expanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 14.dp, end = 14.dp, bottom = 14.dp)
                ) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline, modifier = Modifier.padding(bottom = 10.dp))
                    content()
                }
            }
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(end = 12.dp)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.weight(1f, fill = false)
        )
    }
}

@Composable
private fun WarningBox(text: String) {
    Surface(
        color = MaterialTheme.colorScheme.secondaryContainer,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.35f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.Top
        ) {
            Icon(
                imageVector = Icons.Outlined.WarningAmber,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.secondary,
                modifier = Modifier.size(16.dp).padding(top = 2.dp)
            )
            Text(
                text = text,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
                lineHeight = 18.sp
            )
        }
    }
}

@Composable
private fun BottomActionDeck(
    isBusy: Boolean,
    logCount: Int,
    onVerify: () -> Unit,
    onLogs: () -> Unit,
    onRollback: () -> Unit
) {
    Surface(
        color = MaterialTheme.colorScheme.surface,
        shadowElevation = 4.dp
    ) {
        Column(modifier = Modifier.fillMaxWidth().navigationBarsPadding()) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outline)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    onClick = onVerify,
                    enabled = !isBusy,
                    modifier = Modifier.weight(1.25f),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Outlined.VerifiedUser, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("全套验收")
                }
                OutlinedButton(
                    onClick = onLogs,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Outlined.Terminal, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("日志${if (logCount > 0) "($logCount)" else ""}", fontSize = 13.sp)
                }
                OutlinedButton(
                    onClick = onRollback,
                    enabled = !isBusy,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.6f)),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Outlined.Restore, null, modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.error)
                    Spacer(Modifier.width(3.dp))
                    Text("回滚", color = MaterialTheme.colorScheme.error, fontSize = 13.sp)
                }
            }
        }
    }
}

private fun yesNo(flag: Boolean): String = if (flag) "✓" else "✗"

private fun boolUnknownText(flag: Boolean?, yes: String, no: String): String = when (flag) {
    true -> yes
    false -> no
    null -> "未知"
}

private fun launchPackage(context: Context, packageName: String, label: String) {
    val intent = context.packageManager.getLaunchIntentForPackage(packageName)
    if (intent != null) {
        context.startActivity(intent)
    } else {
        Toast.makeText(context, "本机尚未安装 $label", Toast.LENGTH_SHORT).show()
    }
}

private fun openUpdaterSettings(context: Context) {
    val candidates = listOf(
        Intent().setComponent(ComponentName("com.android.updater", "com.android.updater.UpdateSettingActivity")),
        Intent().setComponent(ComponentName("com.android.updater", "com.android.updater.MainActivity")),
        Intent(Settings.ACTION_DEVICE_INFO_SETTINGS)
    )
    for (i in candidates) {
        try {
            context.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            return
        } catch (_: Exception) {
        }
    }
    Toast.makeText(context, "无法直接跳转，请到系统设置 → 我的设备 → 系统更新", Toast.LENGTH_SHORT).show()
}

private fun openPrivacySettings(context: Context) {
    val candidates = listOf(
        Intent().setComponent(ComponentName("com.android.settings", "com.android.settings.ad.AdServiceSettings")),
        Intent(Settings.ACTION_PRIVACY_SETTINGS),
        Intent(Settings.ACTION_SETTINGS)
    )
    for (i in candidates) {
        try {
            context.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            return
        } catch (_: Exception) {
        }
    }
}
