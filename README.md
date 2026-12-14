# 小米隐私向导（HyperOS Privacy Wizard）

[English](README_EN.md) | 简体中文

<p align="center">
  <img src="docs/assets/geek_01_hero.png" width="820" alt="HyperOS Privacy Wizard v1.1.0 概览" />
</p>

一款**纯离线、零联网权限、免 LSPosed、不改写 `/system` 只读分区**的小米 / 红米 / POCO（HyperOS / MIUI）三层去遥测与隐私加固分步向导 App。

专为**已具备 Root 环境（KernelSU / Magisk / APatch，永久或临时 Root 均可）**但不想折腾 Xposed 框架、不敢乱删系统分区、又受不了国行遥测与装包校验的用户打造——按界面 **1 → 2 → 3 → 4 → 5** 逐个点按钮即可闭环，支持**全套验收**与**按快照精准回滚**。

---

## 为什么做这个项目？

GitHub 上已有不少 ADB / Shizuku 精简工具（如 UAD、Canta）以及 LSPosed 模块，但在真实使用 HyperOS（尤其是免解 BL 的临时 Root 或极简 KernelSU 环境）时，依然存在四个核心痛点：

1. **只禁机主空间不够**：常规精简只跑 `--user 0`，但只要开过应用双开（`XSpace / User 999`），里面的 `com.miui.analytics` 依然会作为活体进程常驻后台（实测偷吃 `120 MB+` 内存）。
2. **不同机型 UID 各不相同且容易误封系统**：不同手机或不同系统版本的 App UID 不同；更危险的是手机管家与数十个核心服务共享 **`UID 1000`**，误封即全机断网；若原有 AFWall+ 处于白名单模式，强行切黑名单还会反向封禁常用软件。
3. **只读 `/system` 分区无法直接写 Hosts**：在现代 `erofs` 只读分区（尤其未解 BL 环境）下，直接开 AdAway 往往报错无法写入 `/system/etc/hosts`，必须先通过纯内存 `mount --bind` 映射可写文件。
4. **临时 Root 怕意外重启失忆**：重启后虽然禁用包与系统开关不会丢，但内存 Hosts 挂载和 `iptables` 规则会失效，手动重配极其繁琐。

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
  <img src="docs/assets/geek_02_architecture.png" width="820" alt="应用层、内核防火墙、纯内存解析三层协同架构" />
</p>

| 步骤 | 核心动作 | 安全护栏与细节 |
| :--- | :--- | :--- |
| **步骤 1 · 设备体检 & 锁 OTA** | 读取机型、HyperOS 版本、双开空间状态、挂起 OTA 与配套软件状态；一键锁死并回读校验 4 项自动更新标志。 | 保留 `com.android.updater` 核心包不禁用；非小米 ROM 显示明确提示。 |
| **步骤 2 · 应用层禁用 + 双开补刀** | 动态扫描本机已安装的 7 大遥测/广告组件并停用。 | **同步检查并禁用 `User 999` 双开空间活跃包**；仅用 `pm disable-user`，先做状态快照再修改。 |
| **步骤 3 · AFWall+ 动态 UID 断网** | 写入前实时严格解析 `pm list packages -U`（拒绝冲突/畸形清单与 `sharedUserId` 冲突），使用标准 XML DOM 在 Root 专属目录暂存并事务替换 `AFWallPrefs.xml` 与全局开关文件 `dev.ukanth.ufirewall_preferences.xml`。 | **代码层排除全部 `<10000` 及多用户 `UID 1000`；硬拒绝白名单/缺失或重复 `BlockMode`/多配置文件模式及未恢复 `.bak`；通过纯 Kotlin 规则解析器同时核验 IPv4/IPv6 双栈挂钩与零系统 UID 违规。** |
| **步骤 4 · 纯内存 Hosts 挂载 & 补 7 域** | 全程在设备端零截断复制与校验 `/data/adb/hosts/hosts`（挂载前校验无核心云误拦、无非回环冲突），纯内存 `mount --bind` 至 `/system/etc/hosts` 并记录 `BOOT_ID` / `MOUNT_ID` / `DEV_INO` 归属标记；提供「一键复制 7 域」手动粘入 AdAway。 | **零改写只读 `/system` 分区；绝不截断大体积 Hosts 文件，绝不直接篡改 AdAway `app.db` 数据库；纯本地核验零外网请求。** |
| **步骤 5 · 隐私收口 & 重启恢复脚本** | 仅在小米/HyperOS 固件上关闭后台 WLAN 随时扫描、弱网自动切换、个性化广告与日志上报，并在 `/data/adb/hyperos_privacy_wizard/restore_privacy.sh` 原子部署可校验恢复脚本。 | **不修改无线调试策略；不盲目回放第三方 `rules*.restore`**；恢复脚本仅在存在步骤 3 授权记录 `afwall_tx.meta` 且双 XML 哈希一致时触发 AFWall+ 原生恢复。 |

---

## 安全与隐私承诺

<p align="center">
  <img src="docs/assets/geek_03_invariants.png" width="820" alt="可复现构建与运行期安全不变量" />
</p>

<p align="center">
  <img src="docs/assets/geek_04_audit_diff.png" width="820" alt="开源前两轮只读安全审计闭环对比" />
</p>

- **真正纯离线 + 零联网权限**：`AndroidManifest.xml` 不声明 `android.permission.INTERNET`（GitHub Actions 对打包后的真实 APK 执行 `aapt2 dump permissions` 强断言与签名指纹比对），且整个 Root Shell 执行路径中**不包含任何 `ping` 或外网探测命令**。
- **版本化事务快照与防漂移回滚**：首次修改前先将受白名单约束的原状态以 `VERSION=2` 格式写入 `/data/adb/hyperos_privacy_wizard/snapshot_v2.txt` 并做 SHA-256 回读确认，快照失败即中止修改；点击 **「回滚」** 仅还原经由本向导修改且事后未被手动覆写的配置，仅在 `BOOT_ID` / `MOUNT_ID` / `DEV_INO` 三项匹配时卸载内存 Hosts，任意项失败均保留完整备份证据。
- **自动化安全回归单测**：`PrivacySafetyTest`（11 项单测）覆盖多用户 `UID 1000` 硬拦截、UID 重复/畸形/共享冲突检测、AFWall+ 白名单/缺失/空白/重复/错类型 `BlockMode` 及多配置模式拒绝、`iptables`/`ip6tables` 双栈挂钩与 UID 区间越界解析、大文件流截断拦截、Hosts 非回环冲突检测、`VERSION=2` 快照白名单校验以及恢复脚本安全约束断言。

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
2. **AdAway 推荐顺序**：先在向导点 **步骤 4** 完成纯内存 Hosts 挂载 → 点「复制 7 域」并打开 AdAway（Root 模式）更新在线源、将 7 域粘入 AdAway 阻止列表保存；
3. **HyperOS 保活**：长按桌面 `AFWall+` 和 `InstallerX-Revived` 图标 → 应用信息 → **省电策略选「无限制」**；
4. **InstallerX 避坑**：授权方式选 `ROOT (KernelSU)`，**关闭「已启用 Xposed 模块」**（防止首页假激活），关闭「网络访问」后点击「锁定为默认安装器」。

---

## 从源码编译与验证

需要 JDK 17 与 Android SDK（`compileSdk 36` / `minSdk 26`）：

```bash
# 运行全部安全回归单元测试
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
