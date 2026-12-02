plugins {
    kotlin("jvm") version "2.0.21"
    id("com.google.protobuf") version "0.9.4"
}

repositories { mavenCentral() }

dependencies {
    implementation("io.grpc:grpc-kotlin-stub:1.4.1")
    implementation("com.google.protobuf:protobuf-kotlin:4.28.3")
    testImplementation(kotlin("test"))
}

protobuf {
    protoc { artifact = "com.google.protobuf:protoc:4.28.3" }
}

tasks.register<Exec>("generateOpenApiDocs") {
    commandLine("./scripts/openapi-docs.sh", layout.buildDirectory.dir("docs").get().asFile.path)
}
