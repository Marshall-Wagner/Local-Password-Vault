plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.localpasswordvault"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.localpasswordvault"
        minSdk = 26 // Android 8.0: Autofill framework, java.util.Base64, java.nio.file
        targetSdk = 36
        versionCode = 9
        versionName = "1.13.1"
    }

    buildTypes {
        release {
            // R8 drops the unused parts of the libraries (most of the icon set, BouncyCastle, ...).
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Signed with this PC's Android debug key so it can be installed directly (sideloaded).
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources.excludes += setOf("META-INF/versions/9/OSGI-INF/MANIFEST.MF", "META-INF/DEPENDENCIES",
                                    "META-INF/LICENSE*", "META-INF/NOTICE*",
                                    "org/apache/commons/codec/language/**") // phonetic-matching data, unused
    }

    testOptions {
        unitTests.all { it.maxHeapSize = "2g" } // Argon2id with 256 MiB in the vault tests
    }
}

kotlin {
    // Compile for Java 17 with whichever JDK runs Gradle (Android Studio's bundled JDK 21).
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2026.12.00")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.12.0")
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.lifecycle:lifecycle-process:2.10.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")

    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87") // Argon2id
    implementation("org.bouncycastle:bcpg-jdk18on:1.87") // OpenPGP (Proton Pass encrypted export)
    implementation("net.lingala.zip4j:zip4j:2.12.0") // ZIP incl. password-protected
    implementation("org.apache.commons:commons-compress:1.28.0") // tar, bzip2, xz
    implementation("org.tukaani:xz:1.13")
    implementation("com.google.zxing:core:3.6.0") // reads 2FA QR codes from a photo or screenshot (offline)

    testImplementation("junit:junit:4.13.2")
}
