# Gester — MobileGestalt Tweak Editor (worse_query Edition)

A personal on-device **MobileGestalt** plist editor for iOS, using **`worse_query`** for reliable container sandbox bypass across iOS 26.0–26.7.2 / 27.2.

Features and tweaks inspired by and ported from [Nouvborne/Ketamine](https://github.com/Nouvborne/Ketamine) and [Nugget](https://github.com/leminlimez/Nugget-Mobile).

---

## 🚀 Key Features

- **`worse_query` Sandbox Escape**: Replaces the patched `bad_query` path-traversal method with `worse_query`'s container query symlink mechanism to acquire kernel sandbox extensions for system containers (`/var/containers/Shared/SystemGroup/*`).
- **Comprehensive Tweak Catalog**:
  - **Display**: Dynamic Island enabler, Always-On Display (AOD), AOD Vibrancy, Pulse Width Modulation (PWM) toggle.
  - **Device Spoofing**: Custom Model Name, Device Artwork Subtype picker (iPhone 14 Pro, 15 Pro Max, 16 Pro, 16 Pro Max, iPhone Air, or Disable Island), ProductType spoofing.
  - **System Capabilities**: macOS startup Boot Chime, 80% Maximum Charge Limit, Crash Detection / Collision SOS, Tap to Wake on older iPhones, Camera Control / iPhone 16 settings panes, Disable Wallpaper Parallax, Stage Manager support, Shutter Sound regional bypass (US / LL/A), Apple Pencil settings tab, Action Button settings pane, Metal HUD / Internal Install, Internal Settings & Feature bundle flags, Security Research Device (SRD) mode.
  - **Liquid Glass & UI**: Low Power mode vs. Full Fidelity rendering.
  - **iPadOS Mode**: Multitasking & iPad capabilities on iPhone, plus allowing iPad-only apps on iPhone.
  - **Apple Intelligence Enabler**: One-tap activation of Apple Intelligence eligibility (`A62OafQ85EJAiiqKn4agtg`), US regulatory region bypass (`LL/A`), and optional hardware model spoofing for older iPhones.
- **Arbitrary MobileGestalt Key Editor**: Add, toggle, and modify custom Gestalt keys (Integer, Boolean, String, or Remove Key) directly.
- **Live Plist Inspector**: Inspect live `CacheExtra` contents on-device.
- **Pristine Backup & Verification**: Automatically backs up untouched `com.apple.MobileGestalt.plist` before any modification; verifies post-write checksum and self-heals if any write mismatch occurs. Full one-tap restore to factory state.
- **Fast Respring**: Instant SpringBoard reload via WebKit GPU memory spike to apply changes without rebooting.

---

## 🛠️ Building & Installing

### Requirements
- A personal iOS device (iOS 26.0 – 26.7.2 / iOS 27.0 – 27.2).
- Xcode, AltStore, SideStore, Sideloadly, or TrollStore.
- An Apple Developer account (free or paid) with an **App Group** configured.

### Setting Up App Groups
1. Open `worse_query.xcodeproj` in Xcode on a Mac with Xcode installed.
2. Select the `worse_query` project in the navigator.
3. Under **Signing & Capabilities**:
   - Set your **Team** (personal Apple ID or developer team).
   - Change the **Bundle Identifier** (e.g., `com.<yourname>.gester`).
   - Under **App Groups**, ensure the group matches your developer account (e.g., `group.com.<yourname>.gester`).
4. Update `worse_query.entitlements` to match your app group.
5. In the app's **Settings & Logs** tab, ensure the App Group Identifier matches your registered App Group.
6. Build and run on your personal iPhone!

---

## 🔒 Safety Architecture
- **Pristine Backup**: Saved to `<AppSandbox>/Documents/GestaltBackup/com.apple.MobileGestalt.plist`.
- **Readback Verification**: The app re-reads `com.apple.MobileGestalt.plist` immediately after saving. If the written bytes do not match byte-for-byte, the pristine backup is automatically written back.
- **Non-Destructive In-Place Writes**: Retains file ownership and system permissions.
