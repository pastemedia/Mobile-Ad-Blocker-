#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
bin="${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64/bin"
export GOOS=android CGO_ENABLED=1 CGO_LDFLAGS="-Wl,-z,max-page-size=16384"
build() {
    export GOARCH=$1 CC="$bin/${2}29-clang"
    target="../app/src/main/jniLibs/$3"
    mkdir -p "$target"
    go build -buildvcs=false -trimpath -buildmode=c-shared -ldflags="-s -w" -o "$target/librelay.so" .
    mv "$target/librelay.h" "$target/../$3.h"
}
build arm64 aarch64-linux-android arm64-v8a
build amd64 x86_64-linux-android x86_64
build arm armv7a-linux-androideabi armeabi-v7a
build 386 i686-linux-android x86
