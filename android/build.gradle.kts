// The SDK on Android. Compiles SignetLicense.kt against the real Android API (lint's NewApi
// check fails on anything newer than minSdk 21), then runs the kit's vectors and the
// end-to-end flow (../src/shared) on an emulator: .github/workflows/kotlin-android.yml.
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library") version "8.13.2"
    kotlin("android") version "2.2.0"
}

android {
    namespace = "signet.license"
    compileSdk = 36
    defaultConfig {
        minSdk = 21
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    testOptions.targetSdk = 36 // a current app: plain HTTP is refused unless the manifest allows it
    sourceSets {
        getByName("main").kotlin.srcDir("../src/main/kotlin")
        getByName("androidTest") {
            kotlin.srcDir("../src/shared/kotlin")
            assets.srcDir("../testdata")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
    lint {
        checkOnly += "NewApi"
        abortOnError = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_1_8)
    }
}

dependencies {
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation(kotlin("test-junit", "2.2.0"))
}
