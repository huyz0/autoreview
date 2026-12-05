# Batch 07 qualification

Use independent scratch directories and the toolchain pins in
[batch 01](../batch-01/README.md). The scanner consumes source and supplied
observations for these checks.

Copy the JVM files to a scratch directory and strip their `.fixture` suffixes.
Set `KOTLIN_HOME` to the Kotlin 2.3.21 distribution.

```sh
mvn -B -C org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath -Dmdep.outputFile=classpath.txt
mkdir classes
javac -Xlint:all -Werror -classpath "$(cat classpath.txt)" -d classes JacksonProbe.java
java -classpath "classes:$(cat classpath.txt)" JacksonProbe

"$KOTLIN_HOME/bin/kotlinc" -Werror -jvm-target 21 -classpath "$(cat classpath.txt)" \
  -Xplugin="$KOTLIN_HOME/lib/kotlinx-serialization-compiler-plugin.jar" \
  -d serialization.jar SerializationProbe.kt
java -classpath "serialization.jar:$(cat classpath.txt)" SerializationProbeKt
```

For the packaging probe, copy `shade-pom.xml` to `pom.xml` in a separate
scratch directory. Copy the three Java fixtures to `ProviderProbe.java`,
`A.java` and `B.java`.

```sh
for provider in a b; do
  class=$(printf '%s' "$provider" | tr '[:lower:]' '[:upper:]')
  out="provider-$provider"
  mkdir -p "$out/META-INF/services"
  javac -Xlint:all -Werror -d "$out" "$class.java"
  printf 'fixture.%s\n' "$class" > "$out/META-INF/services/java.lang.Runnable"
  jar --create --file "$out.jar" -C "$out" .
  mvn -B -C org.apache.maven.plugins:maven-install-plugin:3.1.4:install-file \
    -Dfile="$out.jar" -DgroupId=local.autoreview.payload -DartifactId="$out" \
    -Dversion=1 -Dpackaging=jar
done
mkdir -p src/main/java
mv ProviderProbe.java src/main/java/
mvn -B -C clean package -Pmerge-services
java -cp target/shade-consumer-1-assembly.jar ProviderProbe merged
mvn -B -C clean package
java -cp target/shade-consumer-1-assembly.jar ProviderProbe unmerged
```

Use Rust and Clippy 1.100.1. Copy the locked Rust fixture to a separate
scratch directory.

```sh
mkdir src
cp "$FIXTURES/Cargo.toml.fixture" Cargo.toml
cp "$FIXTURES/Cargo.lock.fixture" Cargo.lock
cp "$FIXTURES/rust.rs.fixture" src/main.rs
cargo clippy --locked -- -D warnings
cargo run --locked
```
