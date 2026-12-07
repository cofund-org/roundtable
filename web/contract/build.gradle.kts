// The app's data contract: the values the screens draw and the host produces
// (snapshots, actions, session and invitation values, the envelope format), with
// no Compose. The screens (:roundtable-ui) expose it through `api`, so the apps see
// the same types as before; the host and the browser's engine worker use it alone.
plugins {
    kotlin("multiplatform")
    // Writes the conversion of the page's screen values to and from text (RoundtablePageWire.kt).
    kotlin("plugin.serialization")
}
kotlin {
    @OptIn(org.jetbrains.kotlin.gradle.ExperimentalWasmDsl::class)
    wasmJs { browser() }
    sourceSets {
        commonMain.dependencies {
            // `api`: the types marked for the page's messages carry generated conversion code,
            // and on the browser and iOS whoever uses those types must see the library it refers to.
            api("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
            // The version Compose brings on desktop, iOS and the browser; nothing new to fetch.
            // The version Compose brings on desktop, iOS and the browser: nothing new to fetch.
            api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.8.0")
        }
        // The browser build of coroutines 1.8.0 links the DOM types (`org.w3c.dom.Window`) that
        // Kotlin 2 keeps in kotlinx-browser. Compose brings it beside the screens; a program using
        // only the contract (the engine worker) needs it named. The screens' version.
        wasmJsMain.dependencies { implementation("org.jetbrains.kotlinx:kotlinx-browser:0.3") }
        commonTest.dependencies { implementation(kotlin("test")) }
    }
}

// Coroutines alone asks for atomicfu 0.23.1; Compose raises it to 0.23.2 wherever the screens
// are. Hold the contract to the screens' version, so a program using only the contract (the
// browser's engine worker) resolves the same artifacts.
dependencies { constraints { add("commonMainImplementation", "org.jetbrains.kotlinx:atomicfu:0.23.2") } }

// The envelope's JSON vectors have one source owner, the Rust core; tests embed them at build time.
val generateEnvelopeTestResources by tasks.registering(Exec::class) {
    val source = layout.projectDirectory.dir("../../crates/roundtable-core/tests/fixtures/app")
    val destination = layout.buildDirectory.file("generated/envelope-goldens/EnvelopeGoldenData.kt")
    inputs.dir(source)
    inputs.file("scripts/generate-envelope-test-goldens.py")
    outputs.file(destination)
    commandLine("python3", "scripts/generate-envelope-test-goldens.py", source.asFile, destination.get().asFile)
}
kotlin.sourceSets.commonTest { kotlin.srcDir(layout.buildDirectory.dir("generated/envelope-goldens")) }
tasks.matching { it.name.startsWith("compile") && it.name.contains("Test") }.configureEach {
    dependsOn(generateEnvelopeTestResources)
}
