# HyperOS Privacy Wizard

English | [简体中文](README.md)

A **100% offline, zero-`INTERNET`-permission, no-LSPosed, read-only-`/system`-safe** step-by-step Android privacy hardening wizard for rooted Xiaomi / Redmi / POCO devices running HyperOS or MIUI.

Built for users who already have Root access (**KernelSU / Magisk / APatch**, permanent or temporary Root) and want a clean, auditable, 5-step hardening flow—complete with **Dual-App (`User 999`) telemetry cleanup**, **live per-device UID resolution**, **hardcoded `UID 1000` & whitelist protection**, **pure-memory `mount --bind` hosts**, **SHA-256 verified reboot recovery**, and **snapshot-scoped rollback**.

---

## Screenshots (Light & Dark Adaptive)

<p align="center">
  <img src="docs/assets/screenshot_light.png" width="320" alt="Light mode UI" />
  &nbsp;&nbsp;&nbsp;
  <img src="docs/assets/screenshot_dark.png" width="320" alt="Dark mode UI" />
</p>

---

## Security & Audit Highlights (`v1.1.0`)

- **Strict Zero-Network Guarantee**: Does not declare `android.permission.INTERNET` (asserted on the packaged APK via `aapt2 dump permissions` in CI) and performs **zero** external network probes (no `ping` / DNS lookups even from Root shells).
- **Safe AFWall+ Dual-File XML DOM Integration**:
  - Force-stops AFWall+ before snapshotting/backing up; fails closed on read/parse/backup errors.
  - Parses and writes real XML DOM to both upstream files (`AFWallPrefs.xml` for profile blacklist & UIDs; `dev.ukanth.ufirewall_preferences.xml` for IPv6/VPN/LAN/Roaming/activeRules).
  - Refuses to invert existing `whitelist` policies, rejects shared-UID conflicts, rejects cross-user UID leaks, and scrubs protected system UIDs (`UID 1000`, `99901000`, `<10000`) across all UID lists including tether and Tor.
- **Zero AdAway Database Corruption Risk**: Never modifies AdAway's SQLite `app.db` or discards WAL/SHM journals. Manages pure-memory `/data/adb/hosts/hosts` bind-mounting with mount-ownership tracking and provides 1-tap clipboard copy of the 7 extra telemetry domains for safe import inside AdAway.
- **Hardened Reboot Recovery & Scoped Rollback**:
  - Recovery script lives at `/data/adb/hyperos_privacy_wizard/restore_privacy.sh`, is verified for `root:root` ownership and exact SHA-256 before execution, never blindly replays third-party `rules*.restore` files, and never weakens wireless ADB settings.
  - Pre-change state is recorded in `/data/adb/hyperos_privacy_wizard/snapshot.properties`; rollback restores only items recorded as modified by this wizard and only unmounts `/system/etc/hosts` when the mount marker confirms ownership.
- **No Exploits Bundled**: Strictly a post-Root configuration wizard; contains no rooting exploits or third-party APKs.

---

## Upstream Open-Source Companions

Install from their official upstream repositories before running Steps 3–5:
- Root Manager: [KernelSU](https://github.com/tiann/KernelSU) / [Magisk](https://github.com/topjohnwu/Magisk) / [APatch](https://github.com/bmax121/APatch)
- Firewall: [AFWall+](https://github.com/ukanth/afwall)
- Hosts Blocker: [AdAway](https://github.com/AdAway/AdAway)
- Offline Package Installer: [InstallerX-Revived](https://github.com/wxxsfxyzm/InstallerX-Revived)

---

## Build & Verify From Source

Requires JDK 17 & Android SDK (`compileSdk 36`, `minSdk 26`):

```bash
./gradlew :app:testDebugUnitTest
./gradlew :app:assembleDebug
```

## License

Licensed under the [MIT License](LICENSE). Not affiliated with Xiaomi Inc.
