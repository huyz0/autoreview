#!/bin/sh
set -eu
fixtures=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/autoreview-kmp-publication.XXXXXX")
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
cp -R "$fixtures/producer" "$fixtures/consumer" "$scratch/"
find "$scratch" -name '*.fixture' -type f -exec sh -c '
    for path do mv "$path" "${path%.fixture}"; done
' sh {} +

build() {
    project=$1
    shift
    gradle --no-daemon --console=plain --project-dir "$scratch/$project" "$@"
}

build producer "-PfixtureRepo=$scratch/jvm-only" -PpublishJs=false publishAllPublicationsToFixtureRepository
build producer "-PfixtureRepo=$scratch/jvm-and-js" -PpublishJs=true publishAllPublicationsToFixtureRepository

if build consumer "-PfixtureRepo=$scratch/jvm-only" compileKotlinJs >"$scratch/regression.log" 2>&1; then
    printf '%s\n' 'The JS consumer unexpectedly resolved a JVM-only release' >&2
    exit 1
fi
cat "$scratch/regression.log"
grep -F 'No matching variant of probe.variants:variant:1.0 was found' "$scratch/regression.log"
grep -F 'org.jetbrains.kotlin.platform.type' "$scratch/regression.log"
printf '%s\n' 'K25 jvm-only resolution=NO_MATCHING_VARIANT'

build consumer "-PfixtureRepo=$scratch/jvm-and-js" compileKotlinJs
printf '%s\n' 'K25 jvm-and-js resolution=COMPILED'

mkdir "$scratch/missing-artifact"
if build consumer "-PfixtureRepo=$scratch/missing-artifact" compileKotlinJs >"$scratch/unresolved.log" 2>&1; then
    printf '%s\n' 'The consumer unexpectedly resolved an unavailable artifact' >&2
    exit 1
fi
cat "$scratch/unresolved.log"
grep -F 'Could not find probe.variants:variant:1.0' "$scratch/unresolved.log"
if grep -F 'No matching variant of probe.variants:variant:1.0 was found' "$scratch/unresolved.log"; then
    exit 1
fi
printf '%s\n' 'K25 missing-artifact resolution=UNRESOLVED'
