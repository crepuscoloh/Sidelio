#!/usr/bin/env bash
# Compiles Sidelio On-Device for iOS (arm64-apple-ios15.0) with static OpenSSL 3 + C++20 sidelio_core
# and packages a clean installable Sidelio-iOS.ipa (ready for Sidelio Desktop, Sideloadly, TrollStore, or KravaSign!)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${1:-$ROOT_DIR/build_ios}"
OUT_IPA="${2:-$ROOT_DIR/Sidelio-v1.1.3-iOS-OnDevice.ipa}"
OPENSSL_VER="3.3.2"

mkdir -p "$BUILD_DIR"
SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
CC="$(xcrun --sdk iphoneos --find clang)"
CXX="$(xcrun --sdk iphoneos --find clang++)"
AR="$(xcrun --sdk iphoneos --find ar)"

has_legacy_provider() {
    [ -f "$1" ] || return 1
    nm "$1" > "$BUILD_DIR/.crypto_syms.txt" 2>/dev/null || return 1
    grep -q ossl_legacy_provider_init "$BUILD_DIR/.crypto_syms.txt"
}

echo "=== [1/4] Building static OpenSSL $OPENSSL_VER (with built-in legacy provider) for arm64-apple-ios ==="
OPENSSL_PREFIX="$BUILD_DIR/openssl_ios"
if ! has_legacy_provider "$OPENSSL_PREFIX/lib/libcrypto.a"; then
    rm -rf "$OPENSSL_PREFIX"
    cd "$BUILD_DIR"
    if [ ! -d "openssl-$OPENSSL_VER" ]; then
        curl -fsSL "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VER/openssl-$OPENSSL_VER.tar.gz" -o openssl.tar.gz
        tar -xzf openssl.tar.gz
    fi
    cd "openssl-$OPENSSL_VER"
    (
        unset CC CXX AR
        make distclean >/dev/null 2>&1 || true
        # CRITICAL: Both `no-shared` AND `no-module` are required so OpenSSL 3 compiles
        # the `legacy` provider (RC2-40-CBC / 3DES / RC4 for Apple & KravaSign .p12 files)
        # directly as a static built-in inside libcrypto.a!
        ./Configure ios64-xcrun no-shared no-module no-tests no-ui-console -miphoneos-version-min=15.0 --prefix="$OPENSSL_PREFIX"
        make -j"$(sysctl -n hw.ncpu)" build_libs
        make install_dev
    )
fi
echo "Verifying built-in legacy provider symbol inside libcrypto.a..."
has_legacy_provider "$OPENSSL_PREFIX/lib/libcrypto.a"
echo "  [OK] ossl_legacy_provider_init present in static libcrypto.a!"

echo "=== [2/4] Compiling miniz & C++20 sidelio_core for arm64-apple-ios ==="
OBJ_DIR="$BUILD_DIR/obj"
mkdir -p "$OBJ_DIR"

COMMON_FLAGS=(
    -arch arm64
    -isysroot "$SDK_PATH"
    -miphoneos-version-min=15.0
    -O2
    -I"$ROOT_DIR/core/include"
    -I"$ROOT_DIR/third_party/miniz"
    -I"$ROOT_DIR/third_party/httplib"
    -I"$ROOT_DIR/third_party/nlohmann"
    -I"$ROOT_DIR/third_party/stb"
    -I"$OPENSSL_PREFIX/include"
)

"$CC" "${COMMON_FLAGS[@]}" -c "$ROOT_DIR/third_party/miniz/miniz.c" -o "$OBJ_DIR/miniz.o"

CORE_OBJS=("$OBJ_DIR/miniz.o")
for src in "$ROOT_DIR"/core/src/*.cpp; do
    base="$(basename "$src" .cpp)"
    echo "  CXX $base.cpp"
    "$CXX" "${COMMON_FLAGS[@]}" -std=c++20 -c "$src" -o "$OBJ_DIR/core_${base}.o"
    CORE_OBJS+=("$OBJ_DIR/core_${base}.o")
done
for src in "$ROOT_DIR"/core/src/*.mm; do
    [ -f "$src" ] || continue
    base="$(basename "$src" .mm)"
    echo "  OBJCXX $base.mm"
    "$CXX" "${COMMON_FLAGS[@]}" -std=c++20 -fobjc-arc -x objective-c++ -c "$src" -o "$OBJ_DIR/core_${base}.o"
    CORE_OBJS+=("$OBJ_DIR/core_${base}.o")
done

"$AR" rcs "$BUILD_DIR/libsidelio_core_ios.a" "${CORE_OBJS[@]}"

echo "=== [3/4] Compiling Objective-C++ UIKit Sidelio iOS App ==="
IOS_OBJS=()
for src in "$ROOT_DIR"/ios/src/*.mm; do
    base="$(basename "$src" .mm)"
    echo "  OBJCXX $base.mm"
    "$CXX" "${COMMON_FLAGS[@]}" -std=c++20 -fobjc-arc -x objective-c++ \
        -I"$ROOT_DIR/ios/src" \
        -c "$src" -o "$OBJ_DIR/ios_${base}.o"
    IOS_OBJS+=("$OBJ_DIR/ios_${base}.o")
done

APP_BUNDLE="$BUILD_DIR/Payload/Sidelio.app"
rm -rf "$BUILD_DIR/Payload"
mkdir -p "$APP_BUNDLE"

"$CXX" -arch arm64 -isysroot "$SDK_PATH" -miphoneos-version-min=15.0 -fobjc-arc \
    "${IOS_OBJS[@]}" \
    "$BUILD_DIR/libsidelio_core_ios.a" \
    "$OPENSSL_PREFIX/lib/libssl.a" \
    "$OPENSSL_PREFIX/lib/libcrypto.a" \
    -framework UIKit -framework Foundation -framework QuartzCore \
    -framework CoreGraphics -framework UniformTypeIdentifiers -framework Security \
    -framework SafariServices -framework AVFoundation \
    -o "$APP_BUNDLE/Sidelio"

echo "=== [4/4] Packaging Sidelio.app & generating .IPA ==="
cp "$ROOT_DIR/ios/Info.plist" "$APP_BUNDLE/Info.plist"
cp "$ROOT_DIR/assets/crepuscolo.png" "$APP_BUNDLE/crepuscolo.png"
cp "$ROOT_DIR/assets/AppIcon-120.png" "$APP_BUNDLE/AppIcon-120.png"
cp "$ROOT_DIR/assets/AppIcon-180.png" "$APP_BUNDLE/AppIcon-180.png"
cp "$ROOT_DIR/assets/AppIcon-152.png" "$APP_BUNDLE/AppIcon-152.png"
cp "$ROOT_DIR/assets/AppIcon-167.png" "$APP_BUNDLE/AppIcon-167.png"

# Ad-hoc sign the binary so TrollStore / ldid / Sideloadly / KravaSign can install or re-sign cleanly
codesign --force --sign - "$APP_BUNDLE/Sidelio" || true

cd "$BUILD_DIR"
rm -f "$OUT_IPA"
zip -qr "$OUT_IPA" Payload
ls -lh "$OUT_IPA"
echo "Successfully built $OUT_IPA!"
