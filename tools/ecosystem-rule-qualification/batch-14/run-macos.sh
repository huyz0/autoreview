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
        ;;
    x86_64)
        compiler_platform=macos-x86_64
        target=macos_x64
        coroutine_platform=macosx64
        compiler_digest=0b686a9e5848f174c4a4a0a68a4b1f4d2b508410be7a93d473c8d7663c86ba6c
        coroutine_digest=11f4a40d24ee9124fdea723c812af80c35b6085169f7a7fd4cbb483545464485
        ;;
    *)
        printf '%s\n' "Unsupported macOS architecture" >&2
        exit 1
        ;;
esac

cd "$work"
compiler_release=2.3.21
coroutine_release=1.10.2
compiler="kotlin-native-prebuilt-$compiler_platform-$compiler_release"
coroutines="kotlinx-coroutines-core-$coroutine_platform"
curl --fail --location --retry 3 --max-time 180 -o compiler.tar.gz \
    "https://github.com/JetBrains/kotlin/releases/download/v$compiler_release/$compiler.tar.gz"
curl --fail --location --retry 3 --max-time 60 -o coroutines.klib \
    "https://repo.maven.apache.org/maven2/org/jetbrains/kotlinx/$coroutines/$coroutine_release/$coroutines-$coroutine_release.klib"

printf '%s  compiler.tar.gz\n%s  coroutines.klib\n' "$compiler_digest" "$coroutine_digest" | shasum -a 256 --check
tar -xzf compiler.tar.gz
"$work/$compiler/bin/kotlinc-native" -version
xcrun swiftc --version
"$work/$compiler/bin/kotlinc-native" -Werror -target "$target" -produce framework \
    -library coroutines.klib -o ProbeRuntime "$fixtures/NativeJob.kt"
xcrun swiftc -parse-as-library -warnings-as-errors -F "$work" -framework ProbeRuntime \
    -Xlinker -rpath -Xlinker "$work" -o cancellation-fixture "$fixtures/Fixture.swift"
./cancellation-fixture
