plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("com.chaquo.python")
}

android {
    namespace = "com.daewings.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.daewings.android"
        minSdk = 26
        targetSdk = 35
        versionCode = 802
        versionName = "0.8.2"

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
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

chaquopy {
    defaultConfig {
        version = "3.12"
        val bp = System.getenv("CHAQUOPY_BUILD_PYTHON")
        if (!bp.isNullOrBlank()) {
            buildPython(bp)
        }
        pip {
            install("typing-extensions==4.12.2")
            install("pydantic==1.10.22")
            install("starlette==0.46.2")
            install("fastapi==0.115.12")
            install("h11==0.16.0")
            install("click==8.1.8")
            install("anyio==4.9.0")
            install("uvicorn==0.34.2")
            install("jinja2==3.1.6")
            install("certifi==2025.4.26")
            install("packaging==25.0")
        }
    }
    sourceSets {
        getByName("main") {
            srcDir("src/main/python")
            srcDir("../../src")
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
