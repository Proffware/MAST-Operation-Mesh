import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

val keystoreProps = Properties().apply {
    val propFile = rootProject.file("keystore.properties")
    if (propFile.isFile) {
        propFile.inputStream().use { load(it) }
    }
}
val releaseKeystorePath: String? =
    keystoreProps.getProperty("storeFile")?.takeIf { it.isNotBlank() }
        ?: System.getenv("MASS_KEYSTORE_FILE")?.takeIf { it.isNotBlank() }
val releaseKeystoreFile = releaseKeystorePath?.let { file(it) }?.takeIf { it.isFile }

val defaultMassVersion = "7.0.0"
val massVersion: String = sequenceOf(
    "../backend/VERSION",
    "VERSION"
).mapNotNull { rel ->
    runCatching {
        val rf = rootProject.layout.projectDirectory.file(rel)
        if (rf.asFile.isFile) providers.fileContents(rf).asText.orNull?.trim()?.takeIf { it.isNotEmpty() } else null
    }.getOrNull()
}.firstOrNull() ?: defaultMassVersion
val massVerParts = massVersion.split('.').mapNotNull { it.toIntOrNull() }
val massVersionCode = if (massVerParts.size >= 3) {
    massVerParts[0] * 10000 + massVerParts[1] * 100 + massVerParts[2]
} else {
    50100
}
val massVersionShort = if (massVerParts.size >= 2) {
    "v${massVerParts[0]}.${massVerParts[1]}"
} else {
    "v$massVersion"
}

android {
    namespace = "com.mass_solutions.mass"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.mass_solutions.mass"
        minSdk = 26
        targetSdk = 35
        versionCode = massVersionCode
        versionName = "V$massVersion"
        resValue("string", "mass_version_tag", "V$massVersion")
        resValue("string", "mass_version_short", massVersionShort)

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        if (releaseKeystoreFile != null) {
            create("release") {
                storeFile = releaseKeystoreFile
                storePassword = keystoreProps.getProperty("storePassword")
                    ?: System.getenv("MASS_KEYSTORE_PASSWORD") ?: ""
                keyAlias = keystoreProps.getProperty("keyAlias")
                    ?: System.getenv("MASS_KEY_ALIAS") ?: ""
                keyPassword = keystoreProps.getProperty("keyPassword")
                    ?: System.getenv("MASS_KEY_PASSWORD") ?: ""
            }
        }
    }

    buildTypes {
        release {
            optimization {
                enable = true
                packageScope = setOf("androidx.**", "kotlin.**", "kotlinx.**")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (releaseKeystoreFile != null) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
        resValues = true
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation("androidx.compose.material:material-icons-extended")

    // Ağ işlemleri için Retrofit ve OkHttp
    implementation("com.squareup.retrofit2:retrofit:2.11.0")
    implementation("com.squareup.retrofit2:converter-gson:2.11.0")
    implementation("com.squareup.okhttp3:logging-interceptor:4.12.0")

    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
}
