# 小米隐私向导（HyperOS Privacy Wizard）

[English](README_EN.md) | 简体中文

一款**纯离线、零联网权限、免 LSPosed、不改写 `/system` 只读分区**的小米 / 红米 / POCO（HyperOS / MIUI）三层去遥测与隐私加固分步向导 App。

专为**已具备 Root 环境（KernelSU / Magisk / APatch，永久或临时 Root 均可）**但不想折腾 Xposed 框架、不敢乱删系统分区、又受不了国行遥测与装包校验的用户打造——按界面 **1 → 2 → 3 → 4 → 5** 逐个点按钮即可闭环，支持**一键全套验收**与**一键全部回滚**。

---

## 为什么做这个项目？

GitHub 上已有不少 ADB / Shizuku 精简工具（如 UAD、Canta）以及 LSPosed 模块，但在真实使用 HyperOS（尤其是免解 BL 的临时 Root 或极简 KernelSU 环境）时，依然存在四个核心痛点：

1. **只禁机主空间不够**：常规精简只跑 `--user 0`，但只要开过应用双开（`XSpace / User 999`），里面的 `com.miui.analytics` 依然会作为活体进程常驻后台（实测偷吃 `120 MB+` 内存）。
2. **不同机型 UID 各不相同**：很多教程直接给出固定 UID 让用户去 AFWall+ 封禁，不同手机或不同系统版本极易封错软件；更危险的是手机管家与数十个核心服务共享 **`UID 1000`**，误封即全机断网。
3. **只读 `/system` 分区无法直接写 Hosts**：在现代 `erofs` 只读分区（尤其未解 BL 环境）下，直接开 AdAway 往往报错无法写入 `/system/etc/hosts`，必须先通过纯内存 `mount --bind` 映射可写文件。
4. **临时 Root 怕意外重启失忆**：重启后虽然禁用包与系统开关不会丢，但内存 Hosts 挂载、`iptables` 规则和无线调试开关会失效，手动重配极其繁琐。

**小米隐私向导**把整套实测踩坑经验封装成了 5 步图形化向导 + 强安全护栏。

---

## 界面预览（浅色暖棉纸 / 深色自适应）

<p align="center">
  <img src="docs/assets/screenshot_light.png" width="320" alt="浅色模式预览" />
  &nbsp;&nbsp;&nbsp;
  <img src="docs/assets/screenshot_dark.png" width="320" alt="深色模式预览" />
</p>

---

## 三层纵深架构与核心特性

<p align="center">
  <img src="docs/assets/layer_01_app.png" width="260" alt="第一层：应用层禁用与双开补刀" />
  <img src="docs/assets/layer_02_firewall.png" width="260" alt="第二层：AFWall+ 动态 UID 防火墙" />
  <img src="docs/assets/layer_03_hosts.png" width="260" alt="第三层：AdAway 内存 Hosts 拦截" />
</p>

| 步骤 | 核心动作 | 安全护栏与细节 |
| :--- | :--- | :--- |
| **步骤 1 · 设备体检 & 锁 OTA** | 读取机型、HyperOS 版本、双开空间状态、挂起 OTA 与配套软件状态；一键锁死自动下载与智能更新。 | 保留 `com.android.updater` 核心包不禁用，防止系统设置异常。 |
| **步骤 2 · 应用层禁用 + 双开补刀** | 动态扫描本机已安装的 7 大遥测/广告组件（`analytics` / `systemAdSolution` / `bugreport` / `misightservice` / `hybrid` / `xiaomi.ab` / `systemhelper`）并停用。 | **自动检测并补刀 `User 999` 双开空间漏网 `analytics`**；仅用 `pm disable-user`，跨重启保留且随时可一键还原。 |
| **步骤 3 · AFWall+ 动态 UID 断网** | 实时解析 `pm list packages -U` 获取本机真实的系统组件与已装输入法 UID（含双开对应 UID），自动备份并合并写入 `AFWallPrefs.xml`（黑名单 + IPv4/IPv6/VPN/LAN/漫游）。 | **代码层写死过滤 `UID 1000`（含多用户映射如 `99901000`）及所有 `<10000` 底层 UID**；输入法支持自由取消勾选（保留在线语音需求）。 |
| **步骤 4 · AdAway 补 7 域 & 内存挂载** | 纯内存 `mount --bind /data/adb/hosts/hosts /system/etc/hosts`，同时使用原生 Android `SQLiteDatabase` 将 7 个常见漏网遥测域写入 AdAway 持久化用户表。 | **零写入只读 `/system` 分区**；自动校验核心放行域名（`account.xiaomi.com` / `i.mi.com` / `api.io.mi.com`）不被误拦。 |
| **步骤 5 · 隐私收口 & 3 秒重启兜底** | 关闭后台 WLAN 随时扫描（`wifi_scan_always_enabled=0`）、弱网自动切换（`wifi_assistant=0`）与广告诊断开关，并部署本机专属 `/data/adb/restore_privacy.sh`。 | 临时 Root 意外重启后，重获 Root 只需点 App 右上角 **「3秒恢复」**，自动复原 Hosts 挂载、AFWall+ 规则与无线调试。 |

---

## 安全与隐私承诺

- **零联网权限**：`AndroidManifest.xml` 中**不声明 `android.permission.INTERNET`**（GitHub Actions CI 每次提交自动校验，且可用 `aapt2 dump permissions` 自行核验）。
- **零个人数据采集**：无任何统计 SDK、无崩溃上报、无云端拉取，所有操作在本地完成并附带透明的执行日志抽屉。
- **不修改系统分区**：严禁挂载改写 `/system`、`/product`、`/vendor`，全部配置均可点击底部 **「还原」** 一键回滚。
- **单元测试守卫**：`PrivacySafetyTest` 覆盖多用户 `UID 1000` 硬拦截、`User 999` UID 规范化、`AFWallPrefs.xml` 幂等合并与核心云域名防误伤校验。

---

## 前置条件与推荐开源搭档

本工具仅负责**已有 Root 后的隐私配置自动化**，不包含也不提供任何设备解锁或提权工具。使用前请先准备：

1. 已获取 Root 权限的设备（如 [KernelSU](https://github.com/tiann/KernelSU) / [Magisk](https://github.com/topjohnwu/Magisk) / [APatch](https://github.com/bmax121/APatch)）；
2. 推荐搭配的官方开源工具（请从各自官方仓库获取）：
   - 防火墙：[AFWall+](https://github.com/ukanth/afwall)
   - Hosts 拦截：[AdAway](https://github.com/AdAway/AdAway)
   - 离线默认装包器：[InstallerX-Revived](https://github.com/wxxsfxyzm/InstallerX-Revived)

### 实战避坑顺序（未解 BL / 只读分区必看）
1. 在 KernelSU / Magisk 中为 `小米隐私向导`、`AFWall+`、`AdAway`、`InstallerX-Revived` 放行 Root 权限；
2. **AdAway 三步法**：先在向导点一次 **步骤 4** 完成纯内存 Hosts 挂载 → 再打开 AdAway 选 Root 模式更新在线源（约 87,700+ 条）→ 回向导再点一次 **步骤 4** 把 7 个补漏域写入 AdAway 用户表；
3. **HyperOS 保活**：长按桌面 `AFWall+` 和 `InstallerX-Revived` 图标 → 应用信息 → **省电策略选「无限制」**；
4. **InstallerX 避坑**：授权方式选 `ROOT (KernelSU)`，**关闭「已启用 Xposed 模块」**（防止首页假激活），关闭「网络访问」后点击「锁定为默认安装器」。

---

## 从源码编译与验证

需要 JDK 17 与 Android SDK（`compileSdk 36` / `minSdk 26`）：

```bash
# 运行安全单元测试
./gradlew :app:testDebugUnitTest

# 编译 Debug APK
./gradlew :app:assembleDebug

# 编译正式版 APK（签名配置通过 keystore.properties 或环境变量注入）
./gradlew :app:assembleRelease
```

验证 APK 零联网权限：

```bash
aapt2 dump permissions app/build/outputs/apk/release/app-release.apk
```

---

## 免责声明与开源协议

- 本项目仅供 Android 隐私学习与个人设备合规管理使用，使用 Root 权限修改系统配置存在一定风险，操作前请务必做好重要数据备份。
- 本项目与小米科技有限责任公司（Xiaomi Inc.）无任何隶属或官方关联。
- 基于 [MIT License](LICENSE) 开源。
