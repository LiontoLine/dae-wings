plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.daewings.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.daewings.android"
        minSdk = 26
        targetSdk = 35
        versionCode = 505
        versionName = "0.5.5"
    }

    signingConfigs {
        create("release") {
            val ksPath = System.getenv("DAEWINGS_KEYSTORE_PATH")
            if (!ksPath.isNullOrBlank() && file(ksPath).exists()) {
                storeFile = file(ksPath)
                storePassword = System.getenv("DAEWINGS_KEYSTORE_PASSWORD") ?: ""
                keyAlias = System.getenv("DAEWINGS_KEY_ALIAS") ?: ""
                keyPassword = System.getenv("DAEWINGS_KEY_PASSWORD") ?: ""
            } else {
                // Fall back to debug keystore so CI builds produce a directly installable APK
                initWith(signingConfigs.getByName("debug"))
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            applicationIdSuffix = ".debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
