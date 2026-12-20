plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.maven.publish)
}

version = "0.1.0" // x-release-please-version

android {
    namespace = "com.pontive.android"
    compileSdk = 37

    defaultConfig {
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
        // AGP would ask apps to compile against this library's own compileSdk (37). It uses
        // nothing newer than its dependencies need (36), which is also Flutter's default.
        aarMetadata {
            minCompileSdk = 36
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
        // Newer releases are taken on purpose, not by a build that fails the day one ships.
        // toUri would add androidx.core-ktx for one call.
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion", "UseKtx")
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    implementation(libs.androidx.browser)
    implementation(libs.androidx.activity)
    api(libs.kotlinx.coroutines.android)

    testImplementation(libs.junit)
    testImplementation(libs.json)
    testImplementation(libs.kotlinx.coroutines.test)

    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.junit)
    androidTestImplementation(libs.uiautomator)
}

// Maven Central as com.pontive.android:pontive (pontive-spec 64 D10), signed.
// The release workflow passes the Central Portal token and the signing key as
// ORG_GRADLE_PROJECT_mavenCentralUsername / _mavenCentralPassword /
// _signingInMemoryKey / _signingInMemoryKeyPassword.
mavenPublishing {
    publishToMavenCentral(automaticRelease = true)
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    coordinates("com.pontive.android", "pontive", version.toString())
    pom {
        name.set("Pontive for Android")
        description.set("Sign users in to your Android app with Pontive: the hosted sign-in page in the browser, OAuth 2.0 with PKCE, tokens kept with the Android Keystore.")
        url.set("https://github.com/pontivehq/pontive-android")
        licenses {
            license {
                name.set("MIT")
                url.set("https://github.com/pontivehq/pontive-android/blob/main/LICENSE")
            }
        }
        developers {
            developer {
                id.set("pontive")
                name.set("Pontive")
                url.set("https://pontive.com")
            }
        }
        scm {
            url.set("https://github.com/pontivehq/pontive-android")
            connection.set("scm:git:https://github.com/pontivehq/pontive-android.git")
            developerConnection.set("scm:git:ssh://git@github.com/pontivehq/pontive-android.git")
        }
    }
}
