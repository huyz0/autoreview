# Batch 13 qualification

Use the OpenJDK 21.0.13 pin. The native qualification uses GraalVM CE 21.0.2
on Linux x86-64. Verify the official archive against its published digest.

- [GraalVM CE 21.0.2 Linux x64 archive](https://github.com/graalvm/graalvm-ce-builds/releases/download/jdk-21.0.2/graalvm-community-jdk-21.0.2_linux-x64_bin.tar.gz)
- Archive SHA-256 `b048069aaa3a99b84f5b957b162cc181a32a4330cbc35402766363c5be76ae48`

Copy the Java fixtures to a scratch build directory and strip their
`.fixture` suffixes. Set `GRAALVM_HOME` to the GraalVM distribution.

```sh
mkdir -p classes/fixture
printf '%s\n' fixture-policy > classes/fixture/expected.txt
javac -Xlint:all -Werror -d classes NativeResource.java DurableReplace.java
java -cp classes NativeResource fixture/expected.txt
"$GRAALVM_HOME/bin/native-image" --no-fallback -O0 -cp classes -o native-with-resource \
  -H:+UnlockExperimentalVMOptions '-H:IncludeResources=fixture/expected[.]txt' NativeResource
./native-with-resource fixture/expected.txt
"$GRAALVM_HOME/bin/native-image" --no-fallback -O0 -cp classes -o native-missing-resource NativeResource
status=0
./native-missing-resource fixture/expected.txt || status=$?
test "$status" -eq 2
```

Run the replacement probe with strace 6.13 and Python 3.12.14.

```sh
python3 "$FIXTURES/replay-crash.py" classes
```

The replacement driver records successful file synchronization, rename, and
directory synchronization from the real JVM. The deterministic replay models
a power-loss outcome allowed by the selected Linux filesystem profile by
discarding unsynced directory entries. The output is a model result tied to
the traced profile. The runner does not physically power-cycle the host.
