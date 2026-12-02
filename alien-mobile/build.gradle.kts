plugins {
    id("com.android.application")
}

android {
    namespace = "com.dedsec.alienmobile"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.dedsec.alienmobile"
        minSdk = 26
        targetSdk = 32
        versionCode = 58
        versionName = "5.8"
        ndk {
            abiFilters += "arm64-v8a"
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
            keepDebugSymbols += "**/*.so"
        }
    }
}
