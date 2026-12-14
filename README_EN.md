# HyperOS Privacy Wizard

English | [简体中文](README.md)

A **100% offline, zero-`INTERNET`-permission, no-LSPosed, read-only-`/system`-safe** step-by-step Android privacy hardening wizard for rooted Xiaomi / Redmi / POCO devices running HyperOS or MIUI.

Built for users who already have Root access (**KernelSU / Magisk / APatch**, permanent or temporary jailbreak-mode Root) and want a clean, auditable, 1-tap 5-step hardening flow—complete with **Dual-App (`User 999`) telemetry cleanup**, **dynamic per-device UID resolution**, **hardcoded `UID 1000` protection**, **pure-memory `mount --bind` hosts**, **3-second reboot recovery**, and **1-click full rollback**.

---

## Screenshots (Light & Dark Adaptive)

<p align="center">
  <img src="docs/assets/screenshot_light.png" width="320" alt="Light mode UI" />
  &nbsp;&nbsp;&nbsp;
  <img src="docs/assets/screenshot_dark.png" width="320" alt="Dark mode UI" />
</p>

---

## Why HyperOS Privacy Wizard?

Most existing Xiaomi debloat tools only execute `pm uninstall/disable --user 0`, or require unlocking the bootloader + installing LSPosed. In real-world HyperOS hardening, four critical gaps remain:

1. **Dual-App (`XSpace / User 999`) Leakage**: Disabling `com.miui.analytics` on `User 0` leaves a live instance running inside `User 999` whenever Dual Apps are enabled.
2. **Per-Device UID Mismatch & `UID 1000` Brick Risk**: App UIDs differ across phones and ROM versions, and blocking shared system **`UID 1000`** breaks system networking. This app resolves real UIDs dynamically by package name and hard-blocks any attempt to touch `UID 1000` (including multi-user mappings like `99901000`) or any UID `< 10000`.
3. **Read-Only `/system` (`erofs`) Hosts Mounting**: Performs pure-memory `mount --bind /data/adb/hosts/hosts /system/etc/hosts` without touching read-only system partitions, and persists 7 extra telemetry domains into AdAway's SQLite user list via Android's native `SQLiteDatabase`.
4. **Temporary-Root Reboot Recovery**: Generates a phone-generic `/data/adb/restore_privacy.sh` script plus a top-bar **3s Quick Restore** button so temporary-Root users can restore memory hosts, AFWall+ IPv4/IPv6 rules, and wireless ADB in one tap after a reboot.

---

## Security & Audit Guarantees

- **Zero Network Permission**: Does **not** declare `android.permission.INTERNET` in `AndroidManifest.xml` (enforced in GitHub Actions CI and verifiable via `aapt2 dump permissions`).
- **No Exploits Bundled**: Strictly a post-Root configuration wizard; contains no rooting exploits or third-party APKs.
- **Full Rollback**: Backs up `AFWallPrefs.xml` before modification and provides a confirmed 1-click rollback for disabled packages, firewall backup, memory hosts mount, and WLAN settings.
- **Unit-Tested Guardrails**: `PrivacySafetyTest` verifies multi-user `UID 1000` filtering, `User 999` UID normalization, idempotent `AFWallPrefs.xml` merging, and protected Xiaomi cloud domain preservation (`account.xiaomi.com`, `i.mi.com`, `api.io.mi.com`).

---

## Upstream Open-Source Companions

Install from their official upstream repositories before running Steps 3–5:
- Root Manager: [KernelSU](https://github.com/tiann/KernelSU) / [Magisk](https://github.com/topjohnwu/Magisk) / [APatch](https://github.com/bmax121/APatch)
- Firewall: [AFWall+](https://github.com/ukanth/afwall)
- Hosts Blocker: [AdAway](https://github.com/AdAway/AdAway)
- Offline Package Installer: [InstallerX-Revived](https://github.com/wxxsfxyzm/InstallerX-Revived)

---

## Build From Source

Requires JDK 17 & Android SDK (`compileSdk 36`, `minSdk 26`):

```bash
./gradlew :app:testDebugUnitTest
./gradlew :app:assembleDebug
```

## License

Licensed under the [MIT License](LICENSE). Not affiliated with Xiaomi Inc.
