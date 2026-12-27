#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
WORK_DIR="$DIR/worse_query/worse_query"
TERMINUS="$DIR/Terminus"
RESOURCES="$TERMINUS/resources"
REMOTECALL="$TERMINUS/demo/app/remotecall"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
CLANG="$(xcrun --find clang)"
SWIFTC="$(xcrun --find swiftc)"
ARCH="arm64e"
DEPLOY="26.0"
TARGET="$ARCH-apple-ios$DEPLOY"
OUT_DIR="/tmp/gester_build"
APP_NAME="worse_query"
IPA_NAME="Gester.ipa"
BUNDLE_ID="com.shashwath.gester"
CERT="Apple Development: Shashwath Manjunath (ZX32KR6KKW)"
PROVISION="/Users/shashwath/Library/Developer/Xcode/UserData/Provisioning Profiles/0d14c8dd-558d-4444-b44a-f2e031d19e01.mobileprovision"

INCLUDES=(
  -I "$WORK_DIR"
  -I "$TERMINUS/sources/krw"
  -I "$TERMINUS/sources/kaslr"
  -I "$REMOTECALL"
  -I "$TERMINUS/demo/app"
  -I "$TERMINUS/third_party/libgrabkernel2/include"
  -I "$TERMINUS/third_party/partial/include"
)

echo "[*] Cleaning build directory..."
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/Payload/$APP_NAME.app" "$OUT_DIR/obj"

OBJ_FILES=()
idx=0
compile_one() {
  local src="$1"
  idx=$((idx + 1))
  local obj="$OUT_DIR/obj/obj_$idx.o"
  "$CLANG" -target "$TARGET" -isysroot "$SDK" -fobjc-arc "${INCLUDES[@]}" -c "$src" -o "$obj"
  OBJ_FILES+=("$obj")
}

echo "[*] Compiling termapp sources..."
for src in "$WORK_DIR"/*.m; do
  compile_one "$src"
done

echo "[*] Compiling Terminus sources..."
for src in \
  "$TERMINUS/sources/krw"/*.m \
  "$TERMINUS/sources/kaslr"/*.c \
  "$TERMINUS/third_party/libgrabkernel2/src"/*.m \
  "$TERMINUS/third_party/partial/src"/*.m \
  "$REMOTECALL"/*.m \
  "$TERMINUS/demo/app"/*.m; do
  case "$src" in
    */demo_ui.m) continue ;;
  esac
  compile_one "$src"
done

echo "[*] Compiling Swift sources..."
SWIFT_SOURCES=()
while IFS= read -r src; do
  SWIFT_SOURCES+=("$src")
done < <(find "$WORK_DIR" -maxdepth 1 -type f -name '*.swift' | sort)
"$SWIFTC" -target "$TARGET" \
  -sdk "$SDK" \
  -import-objc-header "$WORK_DIR/worse_query-Bridging-Header.h" \
  "${INCLUDES[@]}" \
  -parse-as-library \
  -whole-module-optimization \
  -emit-object \
  -module-name worse_query \
  "${SWIFT_SOURCES[@]}" \
  -o "$OUT_DIR/swift_module.o"

echo "[*] Linking $ARCH iOS executable..."
"$SWIFTC" -target "$TARGET" \
  -sdk "$SDK" \
  "$OUT_DIR/swift_module.o" \
  "${OBJ_FILES[@]}" \
  -framework UIKit \
  -framework SwiftUI \
  -framework WebKit \
  -framework Foundation \
  -framework CoreGraphics \
  -framework IOKit \
  -lcompression \
  -lz \
  -o "$OUT_DIR/Payload/$APP_NAME.app/$APP_NAME"

echo "[*] Copying Terminus resources..."
cp "$RESOURCES"/* "$OUT_DIR/Payload/$APP_NAME.app/"
cp "$DIR/worse_query/TerminusResources/revealer_squircle.png" "$OUT_DIR/Payload/$APP_NAME.app/"

echo "[*] Copying Gester logo and app icons..."
ICON_SRC="$WORK_DIR/Assets.xcassets/AppIcon.appiconset/AppIcon.png"
make_icon() {
  sips -z "$2" "$2" "$ICON_SRC" --out "$OUT_DIR/Payload/$APP_NAME.app/$1" >/dev/null
}
make_icon "AppIcon20x20@2x.png" 40
make_icon "AppIcon20x20@3x.png" 60
make_icon "AppIcon29x29@2x.png" 58
make_icon "AppIcon29x29@3x.png" 87
make_icon "AppIcon40x40@2x.png" 80
make_icon "AppIcon40x40@3x.png" 120
make_icon "AppIcon60x60@2x.png" 120
make_icon "AppIcon60x60@3x.png" 180
make_icon "AppIcon20x20~ipad.png" 20
make_icon "AppIcon20x20@2x~ipad.png" 40
make_icon "AppIcon29x29~ipad.png" 29
make_icon "AppIcon29x29@2x~ipad.png" 58
make_icon "AppIcon40x40~ipad.png" 40
make_icon "AppIcon40x40@2x~ipad.png" 80
make_icon "AppIcon76x76~ipad.png" 76
make_icon "AppIcon76x76@2x~ipad.png" 152
make_icon "AppIcon83.5x83.5@2x~ipad.png" 167
sips -z 256 256 "$ICON_SRC" --out "$OUT_DIR/Payload/$APP_NAME.app/GesterLogo.png" >/dev/null

echo "[*] Generating Info.plist..."
cat << EOF > "$OUT_DIR/Payload/$APP_NAME.app/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>Gester</string>
	<key>CFBundleExecutable</key>
	<string>$APP_NAME</string>
	<key>CFBundleIdentifier</key>
	<string>$BUNDLE_ID</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>Gester</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSRequiresIPhoneOS</key>
	<true/>
	<key>UIRequiredDeviceCapabilities</key>
	<array>
		<string>arm64</string>
	</array>
	<key>UIDeviceFamily</key>
	<array>
		<integer>1</integer>
	</array>
	<key>UILaunchScreen</key>
	<dict/>
	<key>UIApplicationSceneManifest</key>
	<dict>
		<key>UIApplicationSupportsMultipleScenes</key>
		<false/>
	</dict>
	<key>UIRequiresFullScreen</key>
	<true/>
	<key>UISupportedInterfaceOrientations</key>
	<array>
		<string>UIInterfaceOrientationPortrait</string>
	</array>
	<key>CFBundleIcons</key>
	<dict>
		<key>CFBundlePrimaryIcon</key>
		<dict>
			<key>CFBundleIconFiles</key>
			<array>
				<string>AppIcon60x60</string>
				<string>AppIcon40x40</string>
				<string>AppIcon29x29</string>
				<string>AppIcon20x20</string>
			</array>
		</dict>
	</dict>
	<key>CFBundleIcons~ipad</key>
	<dict>
		<key>CFBundlePrimaryIcon</key>
		<dict>
			<key>CFBundleIconFiles</key>
			<array>
				<string>AppIcon76x76</string>
				<string>AppIcon83.5x83.5</string>
				<string>AppIcon40x40</string>
				<string>AppIcon29x29</string>
				<string>AppIcon20x20</string>
			</array>
		</dict>
	</dict>
</dict>
</plist>
EOF

echo "[*] Embedding provisioning profile..."
cp "$PROVISION" "$OUT_DIR/Payload/$APP_NAME.app/embedded.mobileprovision"

echo "[*] Generating entitlements..."
cat << 'EOF' > "$OUT_DIR/entitlements.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>application-identifier</key>
	<string>8PQR26VG3C.com.shashwath.gester</string>
	<key>get-task-allow</key>
	<true/>
	<key>com.apple.developer.team-identifier</key>
	<string>8PQR26VG3C</string>
</dict>
</plist>
EOF

echo "[*] Signing bundle..."
xattr -cr "$OUT_DIR/Payload/$APP_NAME.app"
codesign -f -s "$CERT" --entitlements "$OUT_DIR/entitlements.plist" "$OUT_DIR/Payload/$APP_NAME.app"

echo "[*] Packaging $IPA_NAME..."
rm -f "$DIR/$IPA_NAME"
cd "$OUT_DIR"
zip -qry "$DIR/$IPA_NAME" Payload

echo "[+] Successfully built $DIR/$IPA_NAME"
ls -lh "$DIR/$IPA_NAME"
