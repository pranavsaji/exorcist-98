plugins { kotlin("jvm") version "1.9.0" }

repositories { mavenCentral() }

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.8.0")
    testImplementation(kotlin("test"))
}

tasks.test { useJUnitPlatform() }
