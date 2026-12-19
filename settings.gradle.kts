pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

// crypto-kmp (vitorpamplona/crypto-kmp) is released on Nostr + Blossom: the Magpie settings plugin
// serves its group, trusting only the release key vitorpamplona.com names as `releases`, and
// gradle/magpie.lock pins that key and every resolved version's files. It also puts the publish plugin
// (com.vitorpamplona.magpie.publish) on the classpath, so build scripts apply that one by id alone.
plugins {
    id("com.vitorpamplona.magpie") version "0.2.3"
}

magpie {
    group("com.vitorpamplona.crypto")
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "MLS"
include(":mls")

// The mlswg interop test-runner client: a gRPC server driving the engine. JVM only, not published.
include(":interop-client")

// crypto-kmp (vitorpamplona/crypto-kmp) comes from Nostr + Blossom. To change it alongside the
// engine, point Gradle at a local checkout and it builds that checkout instead of the published
// artifact:
//   ./gradlew -PcryptoKmpDir=../crypto-kmp :mls:jvmTest
// When this build is itself an included build (marmot-kmp's or Amethyst's -PmlsKmpDir), the outer
// build includes that checkout once for the whole composite, so skip it here.
val isIncludedBuild = gradle.parent != null

providers.gradleProperty("cryptoKmpDir").orNull?.takeUnless { isIncludedBuild }?.let { dir ->
    includeBuild(dir) {
        dependencySubstitution {
            substitute(module("com.vitorpamplona.crypto:crypto")).using(project(":crypto"))
        }
    }
}
