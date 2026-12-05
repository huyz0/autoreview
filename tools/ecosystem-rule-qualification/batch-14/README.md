# Batch 14 qualification

Run `sh run-macos.sh` on a macOS host with Xcode and a JDK. The script verifies
Kotlin/Native 2.3.21, kotlinx.coroutines 1.10.2 and AtomicFU 0.26.1, builds an Objective-C
framework, and compiles and runs its Swift cancellation wrapper with the
host Swift compiler. CI uses Xcode 16.4 on the macOS 15 image and records the tool
versions.

The same Swift task is cancelled against each wrapper. The linked wrapper
cancels the actual Kotlin coroutine job even if Swift cancellation reaches
the handler before its operation begins.
