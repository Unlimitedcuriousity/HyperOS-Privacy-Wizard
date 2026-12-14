package io.github.hyperos.privacywizard.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.hyperos.privacywizard.core.DeviceAuditState
import io.github.hyperos.privacywizard.core.FirewallAuditState
import io.github.hyperos.privacywizard.core.FirewallTargetStatus
import io.github.hyperos.privacywizard.core.FullScanSnapshot
import io.github.hyperos.privacywizard.core.HostsAuditState
import io.github.hyperos.privacywizard.core.LogEntry
import io.github.hyperos.privacywizard.core.OperationCoordinator
import io.github.hyperos.privacywizard.core.PrivacyEngine
import io.github.hyperos.privacywizard.core.TelemetryPkgStatus
import io.github.hyperos.privacywizard.core.VerificationItem
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class WizardUiState(
    val isBusy: Boolean = false,
    val busyLabel: String = "",
    val expandedStep: Int = 1,
    val device: DeviceAuditState = DeviceAuditState(),
    val telemetryPkgs: List<TelemetryPkgStatus> = emptyList(),
    val firewall: FirewallAuditState = FirewallAuditState(),
    val hosts: HostsAuditState = HostsAuditState(),
    val logs: List<LogEntry> = emptyList(),
    val verificationItems: List<VerificationItem>? = null,
    val showLogsSheet: Boolean = false,
    val showRollbackDialog: Boolean = false,
    val bannerMessage: String? = null
)

class WizardViewModel(application: Application) : AndroidViewModel(application) {
    private val engine = PrivacyEngine(application)
    private val opMutex = OperationCoordinator.mutex

    // H11: Track explicit user toggles separately so pre-Root `selected=false` placeholders never overwrite discovered defaults!
    private val userTelemetryChoices = mutableMapOf<String, Boolean>()
    private val userFirewallChoices = mutableMapOf<String, Boolean>()

    private val _ui = MutableStateFlow(WizardUiState())
    val ui: StateFlow<WizardUiState> = _ui.asStateFlow()

    init {
        refreshAll()
    }

    fun selectStep(step: Int) {
        _ui.update { it.copy(expandedStep = if (it.expandedStep == step) 0 else step) }
    }

    fun toggleTelemetryPkg(packageName: String) {
        if (_ui.value.isBusy) return
        _ui.update { state ->
            state.copy(
                telemetryPkgs = state.telemetryPkgs.map {
                    if (it.spec.packageName == packageName) {
                        val next = !it.selected
                        userTelemetryChoices[packageName] = next
                        it.copy(selected = next)
                    } else it
                }
            )
        }
    }

    fun toggleFirewallTarget(packageName: String) {
        if (_ui.value.isBusy) return
        _ui.update { state ->
            state.copy(
                firewall = state.firewall.copy(
                    targets = state.firewall.targets.map {
                        if (it.spec.packageName == packageName) {
                            val next = !it.selected
                            userFirewallChoices[packageName] = next
                            it.copy(selected = next)
                        } else it
                    }
                )
            )
        }
    }

    fun setLogsSheetVisible(show: Boolean) {
        _ui.update { it.copy(showLogsSheet = show) }
    }

    fun setRollbackDialogVisible(show: Boolean) {
        _ui.update { it.copy(showRollbackDialog = show) }
    }

    fun dismissVerification() {
        _ui.update { it.copy(verificationItems = null) }
    }

    fun dismissBanner() {
        _ui.update { it.copy(bannerMessage = null) }
    }

    fun refreshAll() {
        viewModelScope.launch {
            if (!opMutex.tryLock()) return@launch
            try {
                _ui.update { it.copy(isBusy = true, busyLabel = "正在只读体检本机环境...") }
                refreshInternal()
            } catch (e: Exception) {
                _ui.update { it.copy(bannerMessage = "体检异常：${e.message}") }
            } finally {
                _ui.update { it.copy(isBusy = false, busyLabel = "") }
                opMutex.unlock()
            }
        }
    }

    /**
     * 必须在持有进程级 OperationCoordinator.mutex 时调用，保证单次扫描驱动一致状态（修复 H10 / H11）。
     */
    private suspend fun refreshInternal(): FullScanSnapshot {
        val scan = engine.runFullScan()

        val mergedPkgs = scan.telemetryPkgs.map { item ->
            val present = item.installedU0 == true || item.installedU999 == true
            val explicit = userTelemetryChoices[item.spec.packageName]
            if (explicit != null && present) item.copy(selected = explicit) else item
        }
        val mergedFwTargets: List<FirewallTargetStatus> = scan.firewall.targets.map { item ->
            val explicit = userFirewallChoices[item.spec.packageName]
            if (explicit != null && item.isInstalled) item.copy(selected = explicit) else item
        }
        val mergedScan = scan.copy(
            telemetryPkgs = mergedPkgs,
            firewall = scan.firewall.copy(targets = mergedFwTargets)
        )

        _ui.update {
            it.copy(
                device = mergedScan.device,
                telemetryPkgs = mergedScan.telemetryPkgs,
                firewall = mergedScan.firewall,
                hosts = mergedScan.hosts
            )
        }
        return mergedScan
    }

    fun executeStep1LockOta() = runSerializedAction("正在锁死自动 OTA...") {
        val log = engine.lockAutoOta(_ui.value.device.isXiaomiRom)
        appendLog(log, advanceToStep = if (log.ok) 2 else null)
    }

    fun executeStep2Disable() = runSerializedAction("正在禁用遥测组件并扫描双开空间...") {
        val selected = _ui.value.telemetryPkgs
            .filter { it.selected && (it.installedU0 == true || it.installedU999 == true) }
            .map { it.spec.packageName }
        val log = engine.disableSelectedTelemetry(selected, _ui.value.device.hasUser999)
        appendLog(log, advanceToStep = if (log.ok) 3 else null)
    }

    fun executeStep3Firewall() = runSerializedAction("正在实时重查 UID 并写入 AFWall+...") {
        val selectedPkgs = _ui.value.firewall.targets
            .filter { it.selected && it.isInstalled }
            .map { it.spec.packageName }
        val log = engine.applyAfwallBlacklist(selectedPkgs, _ui.value.device.hasUser999)
        appendLog(log, advanceToStep = if (log.ok) 4 else null)
    }

    fun executeStep4Hosts() = runSerializedAction("正在设备端校验补 7 域并纯内存挂载 Hosts...") {
        val log = engine.applyHostsMemoryMount()
        appendLog(log, advanceToStep = if (log.ok) 5 else null)
    }

    fun executeStep5PrivacyAndScript() = runSerializedAction("正在收紧隐私开关并原子部署恢复脚本...") {
        val log = engine.applyPrivacySwitchesAndRestoreScript(_ui.value.device.isXiaomiRom)
        appendLog(log, advanceToStep = null)
    }

    fun executeQuickRestoreAfterReboot() = runSerializedAction("正在校验并执行重启恢复脚本...") {
        val log = engine.runRestoreScriptNow()
        appendLog(log, advanceToStep = null)
    }

    /**
     * H11: 单次全量扫描同时刷新界面状态并生成验收弹窗，消除双重扫描竞态。
     */
    fun executeFullVerification() {
        viewModelScope.launch {
            if (!opMutex.tryLock()) return@launch
            try {
                _ui.update { it.copy(isBusy = true, busyLabel = "正在执行全链路只读验收...") }
                val scan = refreshInternal()
                val selectedTelemetry = scan.telemetryPkgs
                    .filter { it.selected && (it.installedU0 == true || it.installedU999 == true) }
                    .map { it.spec.packageName }
                    .toSet()
                val items = engine.buildVerificationItems(scan, selectedTelemetry)
                _ui.update { it.copy(verificationItems = items) }
            } catch (e: Exception) {
                _ui.update { it.copy(bannerMessage = "验收异常：${e.message}") }
            } finally {
                _ui.update { it.copy(isBusy = false, busyLabel = "") }
                opMutex.unlock()
            }
        }
    }

    fun executeRollbackAll() {
        _ui.update { it.copy(showRollbackDialog = false) }
        runSerializedAction("正在按版本化快照回滚本向导改动...") {
            val log = engine.rollbackAll()
            appendLog(log, advanceToStep = if (log.ok) 1 else null)
        }
    }

    private fun runSerializedAction(label: String, block: suspend () -> Unit) {
        if (!_ui.value.device.hasRoot) {
            _ui.update { it.copy(bannerMessage = "未检测到 Root 权限：请先在 KernelSU / Magisk 为「小米隐私向导」授予超级用户权限，再点右上角刷新。") }
            return
        }
        viewModelScope.launch {
            if (!opMutex.tryLock()) return@launch
            try {
                _ui.update { it.copy(isBusy = true, busyLabel = label, bannerMessage = null) }
                block()
                refreshInternal()
            } catch (e: Exception) {
                _ui.update { it.copy(bannerMessage = "执行异常：${e.message}") }
            } finally {
                _ui.update { it.copy(isBusy = false, busyLabel = "") }
                opMutex.unlock()
            }
        }
    }

    private fun appendLog(entry: LogEntry, advanceToStep: Int?) {
        _ui.update { state ->
            state.copy(
                logs = listOf(entry) + state.logs,
                bannerMessage = "${entry.stepTitle}：${entry.message}",
                expandedStep = advanceToStep ?: state.expandedStep
            )
        }
    }
}
