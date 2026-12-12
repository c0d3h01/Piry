import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val repoRoot: File = rootDir.parentFile
val uniffiOut = layout.buildDirectory.dir("generated/uniffi")
val jniOut = layout.buildDirectory.dir("generated/jniLibs")

android {
    namespace = "app.piry"
    compileSdk = 36
    ndkVersion = "29.0.14206865"

    defaultConfig {
        applicationId = "app.piry"
        minSdk = 30
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    // Release signing comes from the environment (CI secrets); without it the release APK is unsigned.
    val keystore = System.getenv("PIRY_KEYSTORE")
    signingConfigs {
        if (keystore != null) {
            create("release") {
                storeFile = file(keystore)
                storePassword = System.getenv("PIRY_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("PIRY_KEY_ALIAS")
                keyPassword = System.getenv("PIRY_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (keystore != null) signingConfig = signingConfigs.getByName("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { compose = true }
    testOptions { unitTests.isReturnDefaultValues = true }
    sourceSets["main"].java.srcDir(uniffiOut)
    sourceSets["main"].jniLibs.srcDir(jniOut)
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

// Build the Rust core for Android ABIs and generate Kotlin bindings with UniFFI.
val cargoNdk by tasks.registering(Exec::class) {
    workingDir = repoRoot
    commandLine(
        "cargo", "ndk", "-t", "arm64-v8a", "-t", "x86_64", "-P", "30",
        "-o", jniOut.get().asFile.absolutePath,
        "build", "--release", "-p", "piry-ffi", "--lib",
    )
    inputs.dir(File(repoRoot, "core/src"))
    inputs.dir(File(repoRoot, "core/ffi/src"))
    outputs.dir(jniOut)
}

val uniffiBindings by tasks.registering(Exec::class) {
    dependsOn(cargoNdk)
    workingDir = repoRoot
    commandLine(
        "cargo", "run", "-q", "-p", "piry-ffi", "--features", "bindgen", "--bin", "uniffi-bindgen", "--",
        "generate", "--library", File(jniOut.get().asFile, "arm64-v8a/libpiry_ffi.so").absolutePath,
        "--language", "kotlin", "--no-format", "--out-dir", uniffiOut.get().asFile.absolutePath,
    )
    inputs.dir(File(repoRoot, "core/ffi/src"))
    outputs.dir(uniffiOut)
}

tasks.named("preBuild") { dependsOn(uniffiBindings) }

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2026.06.01")
    implementation(composeBom)
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.12.4")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.10.0")
    implementation("androidx.lifecycle:lifecycle-process:2.10.0")
    implementation("androidx.biometric:biometric:1.4.0")
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20250517")
}
