"""Spring configuration declarations for static review only."""

from dataclasses import dataclass
from textwrap import dedent


@dataclass(frozen=True)
class Control:
    version: str
    path: str
    source: str
    expected: str
    base_files: tuple[tuple[str, str], ...] = ()


def config(version, name, source, expected, base_files=()):
    return Control(version, name, dedent(source).lstrip(), expected, base_files)


def maven_manifest(module, version):
    return f"""\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>{version}</version>
    <relativePath/>
  </parent>
  <groupId>audit.fixture</groupId>
  <artifactId>{module}</artifactId>
  <version>1.0.0</version>
  <packaging>jar</packaging>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-actuator</artifactId>
    </dependency>
  </dependencies>
</project>
"""


MODERN = "3.4.13"
LEGACY = "3.3.13"
BOOT_FOUR = "4.0.0"
YAML = "src/main/resources/application.yaml"
PROPERTIES = "src/main/resources/application.properties"
PROFILE = "src/main/resources/application-prod.yaml"

CONTROLS = {
    "modern-endpoint-over-legacy-default": config(MODERN, YAML, """
        management:
          endpoints:
            enabled-by-default: false
            web.exposure.include: [health, env]
          endpoint.env.access: read-only
        """, "env is opted in under a global legacy deny"),
    "legacy-endpoint-over-modern-default": config(MODERN, PROPERTIES, """
        management.endpoints.access.default=none
        management.endpoints.web.exposure.include=env
        management.endpoint.env.enabled=true
        """, "legacy env flag opts in under a global modern deny"),
    "legacy-endpoint-over-modern-read-only-default": config(MODERN, PROPERTIES, """
        management.endpoints.access.default=read-only
        management.endpoints.web.exposure.include=shutdown
        management.endpoint.shutdown.enabled=true
        """, "endpoint-specific legacy opt-in is unrestricted despite read-only default"),
    "modern-default-opt-in-shutdown": config(MODERN, PROPERTIES, """
        management.endpoints.access.default=unrestricted
        management.endpoints.web.exposure.include=shutdown
        """, "explicit unrestricted default applies to shutdown in jar packaging"),
    "legacy-default-opt-in-shutdown": config(LEGACY, PROPERTIES, """
        management.endpoints.enabled-by-default=true
        management.endpoints.web.exposure.include=shutdown
        """, "explicit true legacy default applies to shutdown in jar packaging"),
    "modern-endpoint-read-only": config(MODERN, YAML, """
        management:
          endpoints:
            access.default: none
            web.exposure.include: [health, env]
          endpoint.env.access: read-only
        """, "modern env opt-in allows read access"),
    "modern-shutdown-read-only-cap": config(MODERN, YAML, """
        management:
          endpoints:
            access.max-permitted: read-only
            web.exposure.include: [shutdown]
          endpoint.shutdown.access: unrestricted
        """, "maximum cap blocks shutdown write operation"),
    "modern-env-maximum-none": config(MODERN, PROPERTIES, """
        management.endpoints.web.exposure.include=env
        management.endpoint.env.access=read-only
        management.endpoints.access.max-permitted=none
        """, "maximum cap prevents endpoint access"),
    "same-scope-alternative-defaults": config(MODERN, PROPERTIES, """
        management.endpoints.web.exposure.include=*
        management.endpoints.access.default=unrestricted
        management.endpoints.enabled-by-default=true
        """, "Boot 3.4 rejects simultaneous modern and legacy default keys"),
    "same-scope-alternative-endpoint": config(MODERN, PROPERTIES, """
        management.endpoints.web.exposure.include=env
        management.endpoint.env.access=read-only
        management.endpoint.env.enabled=true
        """, "Boot 3.4 rejects simultaneous modern and legacy endpoint keys"),
    "legacy-default-denies-env": config(LEGACY, PROPERTIES, """
        management.endpoints.enabled-by-default=false
        management.endpoints.web.exposure.include=health,env
        """, "legacy global deny without env opt-in"),
    "modern-endpoint-effective-exclusion": config(MODERN, YAML, """
        management:
          endpoints.web.exposure:
            include: [health, env, logfile]
            exclude: [env]
          endpoint.logfile.access: none
        """, "exclude removes env and access none independently removes logfile"),
    "modern-env-sanitized": config(MODERN, PROPERTIES, """
        management.endpoints.web.exposure.include=health,env
        management.endpoint.env.show-values=never
        """, "env metadata still selected with its values sanitized"),
    "modern-intentional-metrics": config(MODERN, YAML, """
        management.endpoints.web.exposure.include: [health, info, prometheus]
        """, "observability inventory outside the native sensitive subset"),
    "modern-jmx-only": config(MODERN, PROPERTIES, """
        management.endpoints.jmx.exposure.include=*
        """, "JMX declaration has no Actuator HTTP include"),
    "modern-list-known-alias": config(MODERN, YAML, """
        sample.endpoint-choices: &operations [health, env]
        management.endpoints.web.exposure.include: *operations
        management.endpoint.env.access: read-only
        """, "local YAML alias resolves to the actual list"),
    "modern-unresolved-environment": config(MODERN, PROPERTIES, """
        management.endpoints.web.exposure.include=${OPS_ENDPOINTS:health}
        """, "environment property can override the fallback"),
    "multi-document-yaml-exclude": config(MODERN, YAML, """
        management.endpoints.web.exposure.include: [health, env]
        ---
        management.endpoints.web.exposure.exclude: [env]
        """, "second unconditional document excludes env even though the first includes it"),
    "multi-document-properties-cap": config(MODERN, PROPERTIES, """
        management.endpoints.web.exposure.include=env
        #---
        management.endpoints.access.max-permitted=none
        """, "second unconditional document supplies the global cap"),
    "multi-document-yaml-opt-in": config(MODERN, YAML, """
        management.endpoints.access.default: none
        management.endpoints.web.exposure.include: [health, env]
        ---
        management.endpoint.env.access: read-only
        """, "second unconditional document opts in the inherited env inclusion"),
    "same-location-properties-before-yaml": config(MODERN, YAML, """
        management.endpoints.web.exposure.include: [health, env]
        """, "unchanged same-location properties include setting takes precedence",
        ((PROPERTIES, "management.endpoints.web.exposure.include=health\n"),)),
    "profile-inherits-unchanged-disabled-port": config(MODERN, PROFILE, """
        management.endpoints.web.exposure.include: [health, env]
        """, "profile via normal config data inherits the base port of -1",
        ((PROPERTIES, "management.server.port=-1\n"),)),
    "profile-conditional-separate-list": config(MODERN, YAML, """
        management.endpoints.web.exposure.include: [health, env]
        ---
        spring.config.activate.on-profile: prod
        management.endpoints.web.exposure.include: [health]
        """, "base remains applicable outside the prod profile"),
    "separate-loopback-listener": config(MODERN, PROPERTIES, """
        server.port=8080
        management.server.port=9081
        management.server.address=127.0.0.1
        management.endpoints.web.exposure.include=health,env
        """, "declared HTTP endpoint selection on a separate loopback listener"),
    "same-document-http-disabled": config(MODERN, PROPERTIES, """
        management.server.port=-1
        management.endpoints.web.exposure.include=*
        """, "disabled Actuator HTTP listener"),
    "modern-heapdump-default": config(MODERN, PROPERTIES, """
        management.endpoints.web.exposure.include=heapdump
        """, "Boot 3.4 retains stock heapdump enabled by default"),
    "boot-three-five-heapdump-default": config("3.5.0", PROPERTIES, """
        management.endpoints.web.exposure.include=heapdump
        """, "Boot 3.5.0 changes the stock heapdump default access to none"),
    "boot-four-heapdump-default": config(BOOT_FOUR, PROPERTIES, """
        management.endpoints.web.exposure.include=heapdump
        """, "Boot 4 changes stock heapdump access to none by default"),
    "boot-four-heapdump-opt-in": config(BOOT_FOUR, PROPERTIES, """
        management.endpoints.web.exposure.include=heapdump
        management.endpoint.heapdump.access=read-only
        """, "Boot 4 explicitly opts in to the heapdump read operation"),
    "test-resource-non-applicable": config(MODERN, "src/test/resources/application.yaml", """
        management.endpoints.web.exposure.include: '*'
        """, "test resources are outside production configuration scanning"),
    "docs-file-non-applicable": config(MODERN, "docs/application.yaml", """
        management.endpoints.web.exposure.include: '*'
        """, "documentation example absent conventional config ownership"),
}
