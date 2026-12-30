import java.io.FileInputStream
import java.security.MessageDigest
import java.util.Properties
import org.gradle.api.GradleException

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

val keystoreDir = rootProject.file("keystore")
val keystorePropertiesFile = File(keystoreDir, "keystore.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.isFile) {
        FileInputStream(keystorePropertiesFile).use { load(it) }
    }
}

fun resolveKeystoreFile(pathValue: String?): File? {
    val raw = pathValue?.trim().orEmpty()
    if (raw.isEmpty()) return null
    val candidate = File(raw)
    return if (candidate.isAbsolute) candidate else File(keystoreDir, raw)
}

val releaseStoreFile = resolveKeystoreFile(keystoreProperties.getProperty("storeFile"))
val releaseStorePassword = keystoreProperties.getProperty("storePassword")?.trim().orEmpty()
val releaseKeyAlias = keystoreProperties.getProperty("keyAlias")?.trim().orEmpty()
val releaseKeyPassword = keystoreProperties.getProperty("keyPassword")?.trim().orEmpty()
val hasReleaseSigning = releaseStoreFile != null &&
    releaseStoreFile.isFile &&
    releaseStorePassword.isNotEmpty() &&
    releaseKeyAlias.isNotEmpty() &&
    releaseKeyPassword.isNotEmpty()

android {
    namespace = "com.mistmanager.vipvpn"
    compileSdk = 35
    buildToolsVersion = "35.0.1"

    defaultConfig {
        applicationId = "com.mistmanager.vipvpn"
        minSdk = 24
        targetSdk = 35
        versionCode = 140
        versionName = "1.3.10"
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = releaseStoreFile
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
            isShrinkResources = false
            ndk {
                abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
            }
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            ndk {
                abiFilters += listOf("arm64-v8a", "armeabi-v7a")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

val expectedLibboxSha256 = "28fbeeaa07ce3dbf0f4a9280171717974ae6bff8ad6c462cdccdecff0a3993d4"

val verifyLibboxHash = tasks.register("verifyLibboxHash") {
    group = "verification"
    description = "Проверяет SHA-256 файла libs/libbox.aar"
    val aarFile = layout.projectDirectory.file("libs/libbox.aar")
    inputs.file(aarFile)
    doLast {
        val file = aarFile.asFile
        if (!file.isFile) {
            throw GradleException("Не найден файл ${file.path} для проверки SHA-256")
        }
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                digest.update(buffer, 0, read)
            }
        }
        val actual = digest.digest().joinToString("") { "%02x".format(it) }
        if (actual != expectedLibboxSha256) {
            throw GradleException(
                "Несовпадение SHA-256 для libs/libbox.aar: ожидалось $expectedLibboxSha256, получено $actual"
            )
        }
    }
}

tasks.matching { it.name == "preBuild" }.configureEach {
    dependsOn(verifyLibboxHash)
}

gradle.taskGraph.whenReady {
    val releaseTaskNames = setOf("assembleRelease", "bundleRelease", "signReleaseBundle")
    val requestedRelease = allTasks.any { task ->
        task.project == project && task.name in releaseTaskNames
    }
    if (requestedRelease && !hasReleaseSigning) {
        throw GradleException(
            "Релизная сборка заблокирована: не настроена подпись в android/keystore/keystore.properties"
        )
    }
}

dependencies {
    implementation(files("libs/libbox.aar"))

    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    debugImplementation("androidx.compose.ui:ui-tooling-preview")

    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")

    implementation("androidx.camera:camera-core:1.4.1")
    implementation("androidx.camera:camera-camera2:1.4.1")
    implementation("androidx.camera:camera-lifecycle:1.4.1")
    implementation("androidx.camera:camera-view:1.4.1")
    implementation("com.google.zxing:core:3.5.3")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
}
