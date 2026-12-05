#!/bin/sh
set -eu

fixtures=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/autoreview-native-cancellation.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM

case "$(uname -m)" in
    arm64)
        compiler_platform=macos-aarch64
        target=macos_arm64
        coroutine_platform=macosarm64
        compiler_digest=5418391a3b94d7bff6794668c8e813ebc471f46e04f828a35e88469c367efa4d
        coroutine_digest=82bffcd0f5f8802191b511777781b278772c587e4aa9273ee38aed30ac49e14e
        atomic_digest=657e9676e4c63ff597a5b5d3d43441b8556b3221ce4631a62338bd53f2e6d71b
        interop_digest=274be07b17a85bcdaecd380fe6f74957c749b6fa40c06ffc0ad50173b100b080
        ;;
    x86_64)
        compiler_platform=macos-x86_64
        target=macos_x64
        coroutine_platform=macosx64
        compiler_digest=0b686a9e5848f174c4a4a0a68a4b1f4d2b508410be7a93d473c8d7663c86ba6c
        coroutine_digest=11f4a40d24ee9124fdea723c812af80c35b6085169f7a7fd4cbb483545464485
        atomic_digest=1d2ed37cccf2c0a0b2b2f9dbf5d970f469851bec305625335b2e76c3ce564ce9
        interop_digest=7e5e0e295d4b0a0f85491a1c03e46ad52938ccdd9f40711688bab439ea78e064
        ;;
    *)
        printf '%s\n' "Unsupported macOS architecture" >&2
        exit 1
        ;;
esac

cd "$work"
compiler_release=2.3.21
coroutine_release=1.10.2
atomic_release=0.26.1
atomic="atomicfu-$coroutine_platform"
compiler="kotlin-native-prebuilt-$compiler_platform-$compiler_release"
coroutines="kotlinx-coroutines-core-$coroutine_platform"
curl --fail --location --retry 3 --max-time 180 -o compiler.tar.gz \
    "https://github.com/JetBrains/kotlin/releases/download/v$compiler_release/$compiler.tar.gz"
curl --fail --location --retry 3 --max-time 60 -o coroutines.klib \
    "https://repo.maven.apache.org/maven2/org/jetbrains/kotlinx/$coroutines/$coroutine_release/$coroutines-$coroutine_release.klib"

curl --fail --location --retry 3 --max-time 60 -o atomicfu.klib \
    "https://repo.maven.apache.org/maven2/org/jetbrains/kotlinx/$atomic/$atomic_release/$atomic-$atomic_release.klib"
curl --fail --location --retry 3 --max-time 60 -o atomicfu-interop.klib \
    "https://repo.maven.apache.org/maven2/org/jetbrains/kotlinx/$atomic/$atomic_release/$atomic-$atomic_release-cinterop-interop.klib"

printf '%s  compiler.tar.gz\n%s  coroutines.klib\n%s  atomicfu.klib\n%s  atomicfu-interop.klib\n' \
    "$compiler_digest" "$coroutine_digest" "$atomic_digest" "$interop_digest" | shasum -a 256 --check
tar -xzf compiler.tar.gz
"$work/$compiler/bin/kotlinc-native" -version
xcrun swiftc --version
"$work/$compiler/bin/kotlinc-native" -Werror -target "$target" -produce framework -Xbinary=bundleId=local.autoreview.ProbeRuntime \
    -library atomicfu-interop.klib -library atomicfu.klib -library coroutines.klib \
    -o ProbeRuntime "$fixtures/NativeJob.kt"
xcrun swiftc -parse-as-library -warnings-as-errors -F "$work" -framework ProbeRuntime \
    -Xlinker -rpath -Xlinker "$work" -o cancellation-fixture "$fixtures/Fixture.swift"
./cancellation-fixture
