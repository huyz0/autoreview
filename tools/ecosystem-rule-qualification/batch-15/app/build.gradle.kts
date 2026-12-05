plugins {
    id("com.android.application") version "8.13.2"
    id("com.google.dagger.hilt.android") version "2.57.2"
}
android {
    namespace = "probe"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    defaultConfig {
        applicationId = "local.autoreview.androidprobe"
        minSdk = 23
        targetSdk = 35
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    testOptions {
        unitTests.isIncludeAndroidResources = true
        unitTests.all {
            System.getenv("AUTOREVIEW_ANDROID_FIXTURE_RUNTIME")?.let { runtime ->
                it.systemProperty("robolectric.dependency.dir", runtime)
            }
            it.testLogging {
                showStandardStreams = true
                exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
                events("passed", "failed", "skipped")
            }
        }
    }
}
hilt {
    enableTransformForLocalTests = true
}
dependencies {
    implementation("androidx.activity:activity:1.10.1")
    implementation("com.google.dagger:hilt-android:2.57.2")
    annotationProcessor("com.google.dagger:hilt-android-compiler:2.57.2")

    implementation("androidx.room:room-runtime:2.8.4")
    testAnnotationProcessor("androidx.room:room-compiler:2.8.4")
    testImplementation("androidx.test:core:1.7.0")
    testImplementation("androidx.work:work-testing:2.11.0")
    testImplementation("com.google.dagger:hilt-android-testing:2.57.2")
    testAnnotationProcessor("com.google.dagger:hilt-android-compiler:2.57.2")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.16.1")
}
