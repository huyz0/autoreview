# Batch 09 qualification

Use independent scratch directories and the OpenJDK 21 and Maven 3.9.11 pins
in [batch 01](../batch-01/README.md).

Start an independent PostgreSQL 17.6 instance on loopback with the local
fixture database and user. Verify the pgJDBC 42.7.8 JAR against its published
checksum. Copy `CursorProbe.java.fixture` to `CursorProbe.java`.

```sh
mkdir classes
javac -Xlint:all -Werror -cp "$PGJDBC_JAR" -d classes CursorProbe.java
java -cp "classes:$PGJDBC_JAR" CursorProbe "$LOCAL_JDBC_URL"
```

The fixture uses the driver’s initial row buffer as its measurement and keeps
the result-set mode, query and positive fetch size the same. The runtime check
uses a temporary database. [PostgreSQL 17.6 test binary](https://repo.maven.apache.org/maven2/io/zonky/test/postgres/embedded-postgres-binaries-linux-amd64/17.6.0/)

For the Spring test, copy `pom.xml` to a scratch Maven project and copy
`ContextCacheFixture.java.fixture` to
`src/test/java/probe/ContextCacheFixture.java`. The pinned Redis image is the
same as in [batch 08](../batch-08/README.md). Run the tests using the local
Docker daemon.

```sh
mvn -B -C test
```

For a Docker daemon with minimum API 1.40 or later, give this pinned
Testcontainers client a supported API version, for example
`-Dapi.version=1.44`. The fixture verifies both the stale and refreshed
Spring contexts by opening connections to the recorded endpoints.
