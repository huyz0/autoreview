plugins {
    kotlin("multiplatform") version "2.3.21"
    `maven-publish`
}

group = "probe.variants"
version = "1.0"

repositories { mavenCentral() }

kotlin {
    jvm()
    if (providers.gradleProperty("publishJs").getOrElse("false").toBoolean()) {
        js { nodejs() }
    }
}

publishing {
    repositories {
        maven {
            name = "fixture"
            url = uri(providers.gradleProperty("fixtureRepo").get())
        }
    }
}
