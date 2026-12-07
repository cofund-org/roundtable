plugins {
    kotlin("multiplatform")
    id("org.jetbrains.kotlin.plugin.compose")
}
// Source locations in the Wasm programs should identify a repository file.
allprojects {
    val sourceRoot = rootDir.canonicalPath
    tasks.withType<org.jetbrains.kotlin.gradle.tasks.Kotlin2JsCompile>().configureEach {
        compilerOptions.freeCompilerArgs.add("-Xklib-relative-path-base=$sourceRoot")
        compilerOptions.freeCompilerArgs.add("-Xklib-normalize-absolute-path")
    }
}
kotlin {
    // The browser app (route 2, piece 7). The page itself is built by web-host.
    @OptIn(org.jetbrains.kotlin.gradle.ExperimentalWasmDsl::class)
    wasmJs { browser() }
    sourceSets {
        commonMain.dependencies {
            // The data contract the screens draw; the apps see it through this module.
            api(project(":contract"))
            implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
            api("org.jetbrains.compose.material3:material3:1.9.0")
            api("org.jetbrains.compose.foundation:foundation:1.12.2")
            implementation("org.jetbrains.androidx.lifecycle:lifecycle-runtime-compose:2.11.0")
        }
        commonTest.dependencies { implementation(kotlin("test")) }
    }
}

// The JSON vectors have one source owner. Native test executables embed them at build time.
val generateMarkTestResources by tasks.registering(Exec::class) {
    val source = layout.projectDirectory.dir("src/commonTest/resources/roundtable-mark")
    val destination = layout.buildDirectory.file("generated/test-goldens/MarkGoldenData.kt")
    inputs.dir(source)
    outputs.file(destination)
    commandLine("python3", "scripts/generate-test-goldens.py", source.asFile, destination.get().asFile)
}
kotlin.sourceSets.commonTest { kotlin.srcDir(layout.buildDirectory.dir("generated/test-goldens")) }
tasks.matching { it.name.startsWith("compile") && it.name.contains("Test") }.configureEach {
    dependsOn(generateMarkTestResources)
}
