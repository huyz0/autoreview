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
runtime_path="org/robolectric/android-all-instrumented/$runtime_version/$runtime_jar"
runtime_sha256=06c4c8602d6db7486266a982bc55834ed6dfebd62a0b88daca204139ecf142cb
mkdir "$scratch/runtime"
download_runtime() {
    for repository in https://repo.maven.apache.org/maven2 https://repo1.maven.org/maven2; do
        # A rate-limited endpoint can advertise a retry delay longer than the job timeout.
        if curl --fail --silent --show-error --location --connect-timeout 15 --max-time 120 \
            -o "$scratch/runtime/$runtime_jar" "$repository/$runtime_path" \
            && printf '%s  %s\n' "$runtime_sha256" "$scratch/runtime/$runtime_jar" | sha256sum --check;
        then
            return 0
        fi
    done
    printf '%s\n' 'Could not download the pinned Robolectric runtime from Maven Central.' >&2
    return 1
}
download_runtime
export AUTOREVIEW_ANDROID_FIXTURE_RUNTIME="$scratch/runtime"
gradle --project-dir "$scratch" --no-daemon --stacktrace --continue \
    :app:compileDebugJavaWithJavac :app:testDebugUnitTest :app:lintDebug
