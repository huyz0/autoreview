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
gradle --project-dir "$scratch" --no-daemon --stacktrace :app:compileDebugJavaWithJavac :app:testDebugUnitTest :app:lintDebug
