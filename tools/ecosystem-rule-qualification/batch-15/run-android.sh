#!/bin/sh
set -eu
fixtures=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/autoreview-android-qualification.XXXXXX")
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
cp -R "$fixtures/app" "$scratch/app"
cp "$fixtures/settings.gradle.kts" "$fixtures/gradle.properties" "$scratch/"
find "$scratch/app" -name '*.fixture' -type f -exec sh -c '
    for path do
        mv "$path" "${path%.fixture}"
    done
' sh {} +
runtime_version=15-robolectric-13954326-i7
runtime_jar="android-all-instrumented-$runtime_version.jar"
runtime_url="https://repo.maven.apache.org/maven2/org/robolectric/android-all-instrumented/$runtime_version/$runtime_jar"
mkdir "$scratch/runtime"
curl --fail --location --retry 5 --retry-all-errors --max-time 180 \
    -o "$scratch/runtime/$runtime_jar" "$runtime_url"
printf '%s  %s\n' 06c4c8602d6db7486266a982bc55834ed6dfebd62a0b88daca204139ecf142cb27 \
    "$scratch/runtime/$runtime_jar" | sha256sum --check
export AUTOREVIEW_ANDROID_FIXTURE_RUNTIME="$scratch/runtime"
gradle --project-dir "$scratch" --no-daemon --stacktrace --continue \
    :app:compileDebugJavaWithJavac :app:testDebugUnitTest :app:lintDebug
