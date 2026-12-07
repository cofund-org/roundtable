plugins { kotlin("multiplatform") }
kotlin {
    @OptIn(org.jetbrains.kotlin.gradle.ExperimentalWasmDsl::class)
    wasmJs { browser() }
    sourceSets.commonMain.dependencies {
        api(project(":"))
    }
}
