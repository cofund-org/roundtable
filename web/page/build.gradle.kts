// The browser app's page (route 2, piece 7): the shared screens compiled for
// WebAssembly. Built only from this standalone build, never from the Android or
// desktop builds. The Compose plugin unpacks Skiko's WebAssembly runtime next to
// the compiled module.
plugins {
    kotlin("multiplatform")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.compose")
}
kotlin {
    @OptIn(org.jetbrains.kotlin.gradle.ExperimentalWasmDsl::class)
    wasmJs {
        outputModuleName.set("roundtable")
        browser()
        binaries.executable()
    }
    sourceSets.wasmJsMain.dependencies {
        implementation(project(":"))
        implementation(project(":fixtures"))
    }
    sourceSets.wasmJsTest.dependencies { implementation(kotlin("test")) }
}
// Safari 27.2 (macOS and iOS) can pass decimal numbers wrongly through a JavaScript call made in
// tail position once its JIT has optimised the caller (WebKit bug 329421; JetBrains CMP-10986).
// Skiko's skiko.mjs reaches every drawing call through such a wrapper,
//   export let f = (...a) => (f = loadedWasm._["f"])(...a)
// so sizes and positions arrive as NaN and the app draws nothing: the owner's iPhone on iOS 27.2
// showed a white page while the app ran. Each wrapper now keeps its result before returning it,
// which is not a tail call. Remove once Safari ships the fix or Skiko stops emitting tail calls.
tasks.withType<org.jetbrains.compose.web.tasks.UnpackSkikoWasmRuntimeTask>().configureEach {
    doLast {
        val wrapper = Regex("""^export let (\w+) = \(\.\.\.a\) => \(\1 = loadedWasm\._\["\1"]\)\(\.\.\.a\)$""", RegexOption.MULTILINE)
        outputs.files.asFileTree.matching { include("**/skiko.mjs") }.forEach { file ->
            val text = file.readText()
            val found = wrapper.findAll(text).count()
            val exported = Regex("^export let ", RegexOption.MULTILINE).findAll(text).count()
            check(found > 0 && found == exported) {
                "skiko.mjs: $found of $exported exports have the expected wrapper shape; recheck the Safari 27.2 workaround"
            }
            file.writeText(wrapper.replace(text) { m ->
                val name = m.groupValues[1]
                "export let $name = (...a) => { const r = loadedWasm._[\"$name\"](...a); return r }"
            })
        }
    }
}
// The same font files every other platform bundles, served beside the page with their licences.
// The page's own emoji font and its licence are in this project's resources. The QR reader's
// notices travel with qr-reader.wasm (THIRD_PARTY_LICENSES.md says so), and the project's
// MIT licence with its code. The Apache text (assets/licenses/Apache-2.0.txt) covers the code
// adapted from Padawan Wallet and ZXing, the Kotlin libraries and JetBrains Mono 1.0.3, whose
// own metadata names Apache-2.0.
tasks.named<ProcessResources>("wasmJsProcessResources") {
    val repository = rootProject.layout.projectDirectory.dir("..")
    from(rootProject.layout.projectDirectory.dir("assets/fonts")) { into("fonts") }
    from(rootProject.layout.projectDirectory.dir("assets/licenses")) { into("licenses") }
    from(repository) { include("LICENSE", "THIRD_PARTY_LICENSES.md"); into("licenses") }
}
