# Batch 15 qualification

Run `sh run-android.sh` on Linux with JDK 21, Gradle 8.13 and Android SDK
platform 36 and Build Tools 36.0.0. CI uses the Ubuntu 24.04 runner image. The fixtures use Android Gradle Plugin 8.13.2 and Robolectric
4.16.1 with Android API 35. The runner verifies the exact instrumented SDK JAR before the tests and can fall back to Maven Central's alternate endpoint if the first endpoint fails. The application dependencies are resolved from Google Maven and Maven Central.

WorkManager delivers a controlled failed callback, Room uses two database
instances and the configured invalidation service, and Hilt recreates an
activity while retaining the component that owns its wrapper. The same build
runs Android lint, Java compilation and the three framework probes.
