plugins {
    alias(libs.plugins.android.library)
    `maven-publish`
}

android {
    namespace   = "id.nodesparklabs.vexconnect"
    compileSdk  = 37

    defaultConfig {
        minSdk = 21
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    publishing {
        singleVariant("release") { withSourcesJar() }
    }
}

dependencies {
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.okhttp)
    // X25519 ECDH + HKDF for the session key handshake - pure Java, no native
    // code, works down to minSdk 21 (Android's own XDH crypto provider
    // support is inconsistent/absent on older API levels).
    implementation(libs.bouncycastle)

    testImplementation(libs.junit)
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                from(components["release"])
                groupId    = "com.github.NodeSpark-Labs"
                artifactId = "vexconnect-android"
                version    = "1.1.0"
            }
        }
        repositories {
            maven {
                name = "GitHubPackages"
                url = uri("https://maven.pkg.github.com/NodeSpark-Labs/vexconnect-android")
                credentials {
                    username = System.getenv("GITHUB_ACTOR")
                    password = System.getenv("GITHUB_TOKEN")
                }
            }
        }
    }
}
