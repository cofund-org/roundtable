// The shared host compiled for the browser (route 2, piece 7): the program that runs in
// the engine's worker beside the engine (src/worker has its `main`). Built only from the
// standalone UI build (apps/roundtable-ui, project `:host`); Android and the desktop
// compile the shared folders into their own modules. See README.md.
plugins {
    kotlin("multiplatform")
}
kotlin {
    @OptIn(org.jetbrains.kotlin.gradle.ExperimentalWasmDsl::class)
    wasmJs {
        outputModuleName.set("roundtablehost")
        browser()
        binaries.executable()
    }
    sourceSets.wasmJsMain {
        kotlin.srcDirs("src/common/kotlin", "src/browser/kotlin", "src/worker/kotlin")
        dependencies { implementation(project(":contract")) }
    }
    // Host tests in the browser, as the contract's run: the shared host code with stand-ins for
    // what is native (RoundtableNetworkWorkspacesTest).
    sourceSets.wasmJsTest {
        kotlin.srcDirs("src/test/kotlin")
        dependencies { implementation(kotlin("test")) }
    }
}
