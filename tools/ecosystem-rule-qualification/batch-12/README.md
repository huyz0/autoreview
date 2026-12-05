# Batch 12 qualification

Use the Kotlin 2.3.21 and Maven 3.9.11 pins from [batch 01](../batch-01/README.md),
with JDK 21. Copy the POM and two Kotlin fixtures to a scratch directory and
remove the Kotlin files' `.fixture` suffixes. Download the non-embeddable
Kotlin Compose compiler plugin for Kotlin 2.3.21 from Maven Central and check
it against `compose-compiler.sha256`.

```sh
printf '%s  compose-compiler.jar\n' "$(cat "$FIXTURES/compose-compiler.sha256")" | sha256sum --check
mvn -B -C org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath -Dmdep.outputFile=classpath.txt
classpath=$(cat classpath.txt)
"$KOTLIN_HOME/bin/kotlinc" -Werror -jvm-target 21 -classpath "$classpath" \
  -Xplugin="$PWD/compose-compiler.jar" -d probes.jar ComposeProbe.kt KoinProbe.kt
java -cp "probes.jar:$classpath:$KOTLIN_HOME/lib/kotlin-stdlib.jar" ComposeProbeKt
java -cp "probes.jar:$classpath:$KOTLIN_HOME/lib/kotlin-stdlib.jar" KoinProbeKt
```

The JVM fixture replays Compose recomposition, user selection, list order,
and saved-state restoration. Its byte budget uses the fixture's serialized
registry map. The Koin fixture closes a named scope and opens its replacement
before resolving the application's active owner.
