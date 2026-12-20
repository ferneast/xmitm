#!/bin/sh
# Builds xmitm.xcframework: the static library and include/xmitm.h for iOS devices
# and the iOS Simulator (arm64 and x86_64).
#
#   ./build-xcframework.sh            # writes build/xmitm.xcframework
#
# Needs the Rust targets aarch64-apple-ios, aarch64-apple-ios-sim and x86_64-apple-ios
# (`rustup target add ...`); the script does not install or update toolchains.
# aws-lc-sys builds its C and assembly sources with cc; no CMake is needed.
set -e

cd "$(dirname "$0")"
export IPHONEOS_DEPLOYMENT_TARGET=17.0

for TARGET in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
    cargo build --release --lib --target "${TARGET}"
done

LIB=libxmitm.a
OUT=build
rm -rf "${OUT}/xmitm.xcframework" "${OUT}/sim"
mkdir -p "${OUT}/sim"
lipo -create "target/aarch64-apple-ios-sim/release/${LIB}" "target/x86_64-apple-ios/release/${LIB}" \
    -output "${OUT}/sim/${LIB}"

xcodebuild -create-xcframework \
    -library "target/aarch64-apple-ios/release/${LIB}" -headers include \
    -library "${OUT}/sim/${LIB}" -headers include \
    -output "${OUT}/xmitm.xcframework"
rm -rf "${OUT}/sim"

echo "Done: $(pwd)/${OUT}/xmitm.xcframework"
