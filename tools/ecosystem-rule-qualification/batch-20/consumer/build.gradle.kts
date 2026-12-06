plugins { kotlin("multiplatform") version "2.3.21" }

repositories {
    maven {
        url = uri(providers.gradleProperty("fixtureRepo").get())
        content { includeGroup("probe.variants") }
    }
    mavenCentral { content { excludeGroup("probe.variants") } }
}

kotlin {
    js { nodejs() }
    sourceSets {
        jsMain.dependencies { implementation("probe.variants:variant:1.0") }
    }
}
