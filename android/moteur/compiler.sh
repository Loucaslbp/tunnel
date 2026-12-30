#!/usr/bin/env bash
# Essaie le filtre et l'aiguillage, puis compile le moteur pour Android dans android/moteur/build. À lancer
# avant Gradle. Il faut le NDK d'Android (ANDROID_NDK_HOME). La version de Go, son empreinte et le correctif
# sont ceux de tunnel/tools/libwg-go/Makefile, dans wireguard-android : sans lui, les minuteries de WireGuard
# s'arrêtent quand le téléphone dort.
set -euo pipefail
cd "$(dirname "$0")"
version=1.24.3
empreinte=3333f6ea53afa971e9078895eaa4ac7204a8c6b5c68c10e6bc9a33e8e391bdd8
if [ ! -e build/go/corrige ]; then
    rm -rf build
    mkdir -p build
    curl -sSfL -o build/go.tar.gz "https://dl.google.com/go/go$version.linux-amd64.tar.gz"
    echo "$empreinte  build/go.tar.gz" | sha256sum --check
    tar -xzf build/go.tar.gz -C build
    patch -p1 -d build/go <goruntime-boottime-over-monotonic.diff
    touch build/go/corrige
fi
export PATH="$PWD/build/go/bin:$PATH" GOTOOLCHAIN=local
go vet ./filtre ./aiguillage
go test -race ./filtre ./aiguillage
for paquet in filtre aiguillage; do go test -run '^$' -fuzz . -fuzztime 10s "./$paquet"; done

compilateurs=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin
while read -r abi processeur compilateur; do
    # Pages de 16 Ko : obligatoire sur les téléphones qui les utilisent
    CGO_ENABLED=1 GOOS=android GOARCH=$processeur CC="$compilateurs/$compilateur" \
        CGO_LDFLAGS="-Wl,-soname=libmoteur.so -Wl,-z,max-page-size=16384" \
        go build -buildmode=c-shared -trimpath -buildvcs=false -ldflags="-s -w -buildid=" \
        -o "build/jni/$abi/libmoteur.so" .
done <<'FIN'
arm64-v8a arm64 aarch64-linux-android31-clang
armeabi-v7a arm armv7a-linux-androideabi31-clang
x86_64 amd64 x86_64-linux-android31-clang
FIN
ls -l build/jni/*/libmoteur.so
