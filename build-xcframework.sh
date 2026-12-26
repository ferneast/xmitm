#!/bin/sh
# Builds xmitm.xcframework: the static library for iOS devices, the iOS Simulator and
# macOS (the latter two arm64 and x86_64), with include/xmitm.h as the Clang module
# XMitmFFI (Swift: `import XMitmFFI`). The header and its module map sit in a directory
# of their own, so the module map does not collide with other libraries' in a shared
# Headers path.
#
#   ./build-xcframework.sh            # writes build/xmitm.xcframework
#
# Needs the Rust targets aarch64-apple-ios, aarch64-apple-ios-sim, x86_64-apple-ios,
# aarch64-apple-darwin and x86_64-apple-darwin (`rustup target add ...`); the script does
# not install or update toolchains.
# aws-lc-sys builds its C and assembly sources with cc; no CMake is needed.
set -e

cd "$(dirname "$0")"
export IPHONEOS_DEPLOYMENT_TARGET=17.0
export MACOSX_DEPLOYMENT_TARGET=14.0

for TARGET in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin; do
    cargo build --release --lib --target "${TARGET}"
done

LIB=libxmitm.a
OUT=build
rm -rf "${OUT}/xmitm.xcframework" "${OUT}/sim" "${OUT}/mac" "${OUT}/headers"
mkdir -p "${OUT}/sim" "${OUT}/mac" "${OUT}/headers/XMitmFFI"
cp include/xmitm.h "${OUT}/headers/XMitmFFI/"
printf 'module XMitmFFI {\n    header "xmitm.h"\n    export *\n}\n' > "${OUT}/headers/XMitmFFI/module.modulemap"
lipo -create "target/aarch64-apple-ios-sim/release/${LIB}" "target/x86_64-apple-ios/release/${LIB}" \
    -output "${OUT}/sim/${LIB}"
lipo -create "target/aarch64-apple-darwin/release/${LIB}" "target/x86_64-apple-darwin/release/${LIB}" \
    -output "${OUT}/mac/${LIB}"

xcodebuild -create-xcframework \
    -library "target/aarch64-apple-ios/release/${LIB}" -headers "${OUT}/headers" \
    -library "${OUT}/sim/${LIB}" -headers "${OUT}/headers" \
    -library "${OUT}/mac/${LIB}" -headers "${OUT}/headers" \
    -output "${OUT}/xmitm.xcframework"
rm -rf "${OUT}/sim" "${OUT}/mac" "${OUT}/headers"

echo "Done: $(pwd)/${OUT}/xmitm.xcframework"
