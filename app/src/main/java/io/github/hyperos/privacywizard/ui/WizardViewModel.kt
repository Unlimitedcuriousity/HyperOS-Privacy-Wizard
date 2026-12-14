package io.github.hyperos.privacywizard.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.hyperos.privacywizard.core.DeviceAuditState
import io.github.hyperos.privacywizard.core.FirewallAuditState
import io.github.hyperos.privacywizard.core.FirewallTargetStatus
import io.github.hyperos.privacywizard.core.HostsAuditState
import io.github.hyperos.privacywizard.core.LogEntry
import io.github.hyperos.privacywizard.core.PrivacyEngine
import io.github.hyperos.privacywizard.core.TelemetryPkgStatus
import io.github.hyperos.privacywizard.core.VerificationItem
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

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
    private val opMutex = Mutex()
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
                    if (it.spec.packageName == packageName) it.copy(selected = !it.selected) else it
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
                        if (it.spec.packageName == packageName) it.copy(selected = !it.selected) else it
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
     * 必须在持有 opMutex 时调用，保证绝不与任何写操作并发覆写状态（修复 P1-14）。
     */
    private suspend fun refreshInternal() {
        val prevPkgSel = _ui.value.telemetryPkgs.associate { it.spec.packageName to it.selected }
        val prevFwSel = _ui.value.firewall.targets.associate { it.spec.packageName to it.selected }

        val (dev, pkgs, fwHosts) = engine.runFullScan()
        val (fw, hosts) = fwHosts

        val mergedPkgs = pkgs.map { item ->
            val present = item.installedU0 == true || item.installedU999 == true
            val kept = prevPkgSel[item.spec.packageName]
            if (kept != null && present) item.copy(selected = kept) else item
        }
        val mergedFwTargets: List<FirewallTargetStatus> = fw.targets.map { item ->
            val kept = prevFwSel[item.spec.packageName]
            if (kept != null && item.isInstalled) item.copy(selected = kept) else item
        }

        _ui.update {
            it.copy(
                device = dev,
                telemetryPkgs = mergedPkgs,
                firewall = fw.copy(targets = mergedFwTargets),
                hosts = hosts
            )
        }
    }

    fun executeStep1LockOta() = runSerializedAction("正在锁死自动 OTA...") {
        val log = engine.lockAutoOta()
        appendLog(log, advanceToStep = if (log.ok) 2 else null)
    }

    fun executeStep2Disable() = runSerializedAction("正在禁用遥测组件并扫描双开空间...") {
        val selected = _ui.value.telemetryPkgs
            .filter { it.selected && (it.installedU0 == true || it.installedU999 == true) }
            .map { it.spec.packageName }
        val log = engine.disableSelectedTelemetry(selected, _ui.value.device.hasUser999 == true)
        appendLog(log, advanceToStep = if (log.ok) 3 else null)
    }

    fun executeStep3Firewall() = runSerializedAction("正在实时重查 UID 并写入 AFWall+...") {
        val selectedPkgs = _ui.value.firewall.targets
            .filter { it.selected && it.isInstalled }
            .map { it.spec.packageName }
        val log = engine.applyAfwallBlacklist(selectedPkgs, _ui.value.device.hasUser999 == true)
        appendLog(log, advanceToStep = if (log.ok) 4 else null)
    }

    fun executeStep4Hosts() = runSerializedAction("正在补漏 7 域并纯内存挂载 Hosts...") {
        val log = engine.applyHostsMemoryMount()
        appendLog(log, advanceToStep = if (log.ok) 5 else null)
    }

    fun executeStep5PrivacyAndScript() = runSerializedAction("正在收紧隐私开关并部署恢复脚本...") {
        val log = engine.applyPrivacySwitchesAndRestoreScript()
        appendLog(log, advanceToStep = null)
    }

    fun executeQuickRestoreAfterReboot() = runSerializedAction("正在校验并执行重启恢复脚本...") {
        val log = engine.runRestoreScriptNow()
        appendLog(log, advanceToStep = null)
    }

    fun executeFullVerification() {
        viewModelScope.launch {
            if (!opMutex.tryLock()) return@launch
            try {
                _ui.update { it.copy(isBusy = true, busyLabel = "正在执行全链路只读验收...") }
                val items = engine.runFullVerification()
                refreshInternal()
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
        runSerializedAction("正在按快照回滚本向导改动...") {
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
