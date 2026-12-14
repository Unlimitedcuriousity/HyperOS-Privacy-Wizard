# HyperOS Privacy Wizard

English | [简体中文](README.md)

<p align="center">
  <img src="docs/assets/geek_01_hero.png" width="820" alt="HyperOS Privacy Wizard v1.1.0 Overview" />
</p>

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

<p align="center">
  <img src="docs/assets/geek_02_architecture.png" width="820" alt="Three-Layer Defense Architecture" />
</p>

<p align="center">
  <img src="docs/assets/geek_03_invariants.png" width="820" alt="Verifiable Build and Runtime Invariants" />
</p>

- **Strict Zero-Network & Release Identity Guarantee**: Does not declare `android.permission.INTERNET` (asserted on packaged APKs via `aapt2 dump permissions` in CI), performs **zero** external network probes (no `ping` / DNS lookups even from Root shells), and CI release jobs verify both signer certificate SHA-256 fingerprint and tag-to-`versionName` parity.
- **Transactional AFWall+ Dual-File XML DOM Integration**:
  - Verifies AFWall+ directory non-symlink ancestry and exact package UID ownership, refuses unresolved Android SharedPreferences `.bak` recovery files, and force-stops AFWall+ before reading/backing up.
  - Parses and writes real XML DOM to both upstream files (`AFWallPrefs.xml` for profile blacklist & UIDs; `dev.ukanth.ufirewall_preferences.xml` for IPv6/VPN/LAN/Roaming/activeRules) via a root-only `0700` staging directory with compensating rollback on partial failure.
  - Refuses to convert `whitelist`, missing/blank/duplicate/wrong-type `BlockMode` (AFWall+ defaults missing mode to whitelist), or multi-profile (`enableMultiProfile=true`) setups; rejects duplicate/malformed/shared-UID conflicts; scrubs protected system UIDs (`<10000` and `appId == 1000` across all users) across all 7 UID lists.
  - Verifies live IPv4 and IPv6 `iptables -S` / `ip6tables -S` via a pure-Kotlin rule parser covering direct/conditional `OUTPUT -j afwall` hooks, exact selected UIDs, and single/range protected-UID overlap detection.
- **Zero-Truncation Memory Hosts & Zero AdAway DB Risk**: Never routes large hosts files through bounded shell stdout and never modifies AdAway's SQLite `app.db`. Inspects, validates (blocking protected-domain or non-blocking-IP conflicts pre-mutation), and appends missing domains directly on-device, records `BOOT_ID` + `MOUNT_ID` + `DEV_INO` ownership metadata with compensating `umount` on failure, and provides 1-tap clipboard copy of the 7 extra telemetry domains for manual import into AdAway.
- **Authorized Reboot Recovery & Drift-Aware Rollback**:
  - Recovery script lives at `/data/adb/hyperos_privacy_wizard/restore_privacy.sh`, is installed atomically, verified (`root:root`, non-symlink, exact SHA-256) inside the same root shell before execution, never blindly replays `rules*.restore`, only triggers AFWall+ boot reload when `/data/adb/hyperos_privacy_wizard/afwall_tx.meta` matches current config hashes, and never weakens wireless ADB settings.
  - Pre-change state is persisted to allowlisted `VERSION=2` `/data/adb/hyperos_privacy_wizard/snapshot_v2.txt` with SHA-256 read-back before any mutation; rollback refuses to overwrite files modified externally since the wizard ran and retains all backups unless every item reconciles cleanly.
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
