import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinVersion as KotlinLanguageVersion
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    kotlin("jvm")
    kotlin("plugin.serialization")
    id("org.jetbrains.dokka") version "2.3.1"
    // Dokka 2 (V2 mode) ships the javadoc format as its own plugin.
    id("org.jetbrains.dokka-javadoc") version "2.3.1"
    id("org.jetbrains.kotlinx.kover") version "0.9.11"
    `maven-publish`
    signing
    // H-1 (second half): Sigstore keyless signing of the published artifacts.
    // `apply false` because applying it unconditionally would attach a signing
    // task to the publication on every developer machine, and a keyless
    // signature is only meaningful when the identity behind it is the release
    // workflow's OIDC claim. See the conditional apply below the `signing`
    // block for where it is switched on.
    id("dev.sigstore.sign") version "2.4.0" apply false
}

group = providers.gradleProperty("group").get()
version = providers.gradleProperty("version").get()

repositories {
    mavenCentral()
}

// Held at 3.3.x, the last Ktor line on kotlin-stdlib 2.2: 3.4 needs
// kotlin-stdlib 2.3 and 3.5+ needs 2.3.21, newer than the Kotlin 2.2.21 this
// SDK is published against (the CI floor leg). Move it together with
// kotlinFloor in gradle.properties.
val ktorVersion = "3.3.3"
val rabbitMqVersion = "5.38.0"
val jnaVersion = "5.19.1"
// OkHttp's artifacts must move in lockstep: okhttp-urlconnection,
// mockwebserver and okhttp-tls 5.x link against okhttp 5.x internals and fail
// with ClassNotFoundException at runtime when paired with okhttp 4.x.
val okhttpVersion = "5.5.1"

dependencies {
    // kotlinx-coroutines and kotlinx-serialization are held at the last
    // releases on kotlin-stdlib 2.2 (coroutines 1.11 needs 2.2.20; serialization
    // 1.9 needs 2.2.0, 1.10 needs 2.3 and 1.12+ needs 2.4). A newer kotlin-stdlib on
    // the classpath silently raises the Kotlin floor this SDK publishes against
    // (kotlinFloor in gradle.properties), which the floor CI leg and
    // VersionPolicyTest reject. Move them together with kotlinFloor.
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("com.squareup.okhttp3:okhttp:$okhttpVersion")
    // JavaNetCookieJar (CookieManager-backed CookieJar adapter) — §4 cookie jar.
    implementation("com.squareup.okhttp3:okhttp-urlconnection:$okhttpVersion")
    // JWKS fetch/cache + EdDSA (Ed25519) verification — §9 local-verify companion.
    implementation("com.nimbusds:nimbus-jose-jwt:10.11.1")
    // nimbus delegates Ed25519 sign/verify to Tink — required at runtime for the
    // EdDSA JWKS verification path (mirrors the Java SDK's tink dependency).
    implementation("com.google.crypto.tink:tink:1.24.0")

    // NOTE: org.bouncycastle:bcprov-jdk18on used to sit here, for the §23 SRP
    // client's Argon2id. It is gone with SRP: CONTRACT §23.1 forbids an SDK
    // from implementing OPAQUE, so this SDK derives nothing locally and the key
    // stretching happens inside libaxiam_opaque_ffi. Nothing else in src/main
    // imported org.bouncycastle, so keeping a ~8 MB provider on every
    // consumer's classpath for a code path that no longer exists would be a
    // dependency nobody could explain a year from now.

    // JNA binds libaxiam_opaque_ffi, the OPAQUE (RFC 9807) client half.
    // CONTRACT §23.1 forbids an SDK from implementing OPAQUE itself, so the
    // protocol comes from the same shared library the AXIAM server links.
    //
    // compileOnly, like Ktor and the RabbitMQ client above: a REST/gRPC/AMQP
    // consumer whose tenant does not use OPAQUE should not be made to carry a
    // native-access library. OPAQUE users add net.java.dev.jna:jna themselves.
    // Its absence is a NoClassDefFoundError the loader catches, after which
    // AxiamClient.opaqueAvailable() answers false rather than throwing at
    // login time.
    //
    // Not the Java 22 FFM API: this SDK targets JVM 17, where java.lang.foreign
    // does not exist at all. Raising the target to 22 to avoid one optional
    // dependency would be the larger break by a wide margin.
    compileOnly("net.java.dev.jna:jna:$jnaVersion")

    // Ktor is an OPTIONAL integration (§10/§11): the core compiles and runs
    // without it. compileOnly keeps it off a non-Ktor consumer's classpath;
    // Ktor users add ktor-server-core themselves.
    compileOnly("io.ktor:ktor-server-core:$ktorVersion")

    // The RabbitMQ Java client backs the §22 reactor runtime's bundled
    // transport. Like Ktor above it is an OPTIONAL integration: the core
    // compiles and runs without it, and a consumer who writes no reactor never
    // carries it. Reactor authors add `com.rabbitmq:amqp-client` themselves.
    // §22.10 is explicit that a reactor runtime IS an AMQP consumer, so this is
    // the dependency that lets Kotlin ship one at all — and compileOnly is how
    // it arrives without widening every other consumer's classpath.
    compileOnly("com.rabbitmq:amqp-client:$rabbitMqVersion")

    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")
    testImplementation("com.squareup.okhttp3:mockwebserver:$okhttpVersion")
    // In-memory test PKI (HeldCertificate / HandshakeCertificates) for the mTLS
    // test — no private key material is ever committed.
    testImplementation("com.squareup.okhttp3:okhttp-tls:$okhttpVersion")
    testImplementation("com.rabbitmq:amqp-client:$rabbitMqVersion")
    // The OPAQUE tests implement the C ABI in plain Kotlin, which needs JNA's
    // Pointer/Memory types even though no shared library is loaded.
    testImplementation("net.java.dev.jna:jna:$jnaVersion")
    testImplementation("io.ktor:ktor-server-core:$ktorVersion")
    testImplementation("io.ktor:ktor-server-test-host:$ktorVersion")
}

// The Kotlin consumers need, independent of the compiler that runs the build
// (kotlinVersion). See gradle.properties.
val kotlinFloor: String = providers.gradleProperty("kotlinFloor").get()

kotlin {
    // Published against the Kotlin FLOOR whatever compiler builds it: the
    // language and API level fix the @Metadata version a consumer's compiler
    // must read, and coreLibrariesVersion fixes the kotlin-stdlib the POM
    // declares. Without these, building with the newest plugin would silently
    // raise the floor for every consumer on 2.2 or 2.3.
    coreLibrariesVersion = kotlinFloor
    val floorLanguage = KotlinLanguageVersion.fromVersion(kotlinFloor.substringBeforeLast('.'))

    // Target JVM 17 bytecode. A strict toolchain(17) is intentionally NOT pinned
    // so the build runs on either JDK 17 (CI's setup-java) or a newer JDK
    // (e.g. 21) while always emitting 17-compatible bytecode.
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        apiVersion.set(floorLanguage)
        languageVersion.set(floorLanguage)
        freeCompilerArgs.add("-Xjvm-default=all")
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

tasks.withType<KotlinCompile>().configureEach {
    compilerOptions {
        allWarningsAsErrors.set(false)
    }
}

// The JVM that EXECUTES the tests, chosen independently of the JVM running
// Gradle. These are not the same question, and conflating them is what broke
// the first attempt at a JDK 25 CI leg: Gradle 8.10.2, the wrapper at the time,
// could not itself run on Java 25 (it failed with a bare, unrecognised
// "25.0.4"), so pointing setup-java at 25 killed the build before a single
// test ran. Gradle 9.8 runs on 27, but Gradle still stays on JDK 17 in CI so
// that a newer JDK can never become a silent requirement of the build.
//
// What the SDK actually claims is that its JVM 17 bytecode RUNS on a modern
// JVM — which is a statement about the test launcher, not about Gradle's own
// runtime. A toolchain launcher says exactly that and nothing more: Gradle
// stays on a JDK it supports, compiles to JVM 17 as always, and forks the test
// JVM on the requested version.
//
// Absent the property, tests run on Gradle's own JVM, as before.
val testJavaVersion: Provider<String> = providers.gradleProperty("testJavaVersion")
val javaToolchainService = extensions.getByType<JavaToolchainService>()

tasks.test {
    useJUnitPlatform()

    if (testJavaVersion.isPresent) {
        javaLauncher.set(
            javaToolchainService.launcherFor {
                languageVersion.set(JavaLanguageVersion.of(testJavaVersion.get().toInt()))
            },
        )
        // Hand the requested version to the suite so VersionPolicyTest can
        // confirm the fork actually happened. A toolchain that silently fell
        // back to Gradle's own JVM would otherwise leave the leg reporting
        // green while testing nothing it was added to test.
        systemProperty("axiam.expectedTestJvm", testJavaVersion.get())
    }

    // VersionPolicyTest reads these three files to assert that the declared
    // support range, the published Kotlin version and the CI matrix still
    // agree. Gradle knows nothing about that: the test task's declared inputs
    // are sources and classpath, so with `org.gradle.caching=true` (and the
    // cache that gradle/actions/setup-gradle restores in CI) a change to the
    // workflow YAML alone leaves :test UP-TO-DATE and Gradle serves the
    // previous PASS — the exact drift the test exists to catch would sail
    // through green. Declaring them as inputs is what makes the gate real.
    inputs.file("gradle.properties").withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.file("build.gradle.kts").withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.file(".github/workflows/sdk-ci-kotlin.yml")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    testLogging {
        events("passed", "skipped", "failed")
    }
}

// ---- Examples (compile-checked, NOT published) ---------------------------
// A dedicated 'examples' source set compiles the runnable samples under
// examples/ against the main SDK output, so they can never drift from the
// public API. `./gradlew compileExamplesKotlin` (also wired into `check`)
// keeps them honest; `runLoginMfaExample` / `runRestAuthzExample` run them.
// These sources are excluded from the published jar and Dokka.
val examples: SourceSet = sourceSets.create("examples")

configurations["examplesImplementation"].extendsFrom(configurations["implementation"])
configurations["examplesRuntimeOnly"].extendsFrom(configurations["runtimeOnly"])

dependencies {
    "examplesImplementation"(sourceSets["main"].output)
    // The UMA resource-server example runs a real Ktor server, which the SDK
    // itself only depends on at compile time (Ktor users bring their own
    // engine). The examples source set therefore needs both the server core the
    // plugin is written against and an engine to actually listen on.
    "examplesImplementation"("io.ktor:ktor-server-core:$ktorVersion")
    "examplesImplementation"("io.ktor:ktor-server-netty:$ktorVersion")
    // examples/reactor drives the bundled RabbitMQ transport.
    "examplesImplementation"("com.rabbitmq:amqp-client:$rabbitMqVersion")
}

// Point the examples compilation at the flat examples/ tree (mirrors the other
// AXIAM SDKs' examples/<topic>/<File> layout) instead of src/examples/kotlin.
sourceSets["examples"].resources.setSrcDirs(emptyList<String>())
kotlin.sourceSets["examples"].kotlin.setSrcDirs(listOf("examples"))

tasks.named("check") {
    dependsOn("compileExamplesKotlin")
}

val runLoginMfaExample = tasks.register<JavaExec>("runLoginMfaExample") {
    group = "examples"
    description = "Run examples/login-mfa/LoginMfaExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.loginmfa.LoginMfaExample")
}

val runOpaqueLoginExample = tasks.register<JavaExec>("runOpaqueLoginExample") {
    group = "examples"
    description = "Run examples/opaque-login/OpaqueLoginExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.opaquelogin.OpaqueLoginExample")
}

val runRestAuthzExample = tasks.register<JavaExec>("runRestAuthzExample") {
    group = "examples"
    description = "Run examples/rest-authz/RestAuthzExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.restauthz.RestAuthzExample")
}

val runVersionCompatibilityExample = tasks.register<JavaExec>("runVersionCompatibilityExample") {
    group = "examples"
    description = "Run examples/version-compatibility/VersionCompatibilityExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set(
        "io.axiam.sdk.examples.versioncompatibility.VersionCompatibilityExample",
    )
}

val runOidcLoginExample = tasks.register<JavaExec>("runOidcLoginExample") {
    group = "examples"
    description = "Run examples/oidc-login/OidcLoginExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.oidclogin.OidcLoginExample")
    standardInput = System.`in`
}

val runUmaResourceServerExample = tasks.register<JavaExec>("runUmaResourceServerExample") {
    group = "examples"
    description = "Run examples/uma-resource-server/UmaResourceServerExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.umaresourceserver.UmaResourceServerExample")
}

val runReactorExample = tasks.register<JavaExec>("runReactorExample") {
    group = "examples"
    description = "Run examples/reactor/ReactorExample.kt (needs a reachable amqps:// broker)"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.reactor.ReactorExample")
}

val runManagementBasicsExample = tasks.register<JavaExec>("runManagementBasicsExample") {
    group = "examples"
    description = "Run examples/management-basics/ManagementBasicsExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.managementbasics.ManagementBasicsExample")
}

val runManagementManifestExample = tasks.register<JavaExec>("runManagementManifestExample") {
    group = "examples"
    description = "Run examples/management-manifest/ManagementManifestExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.managementmanifest.ManagementManifestExample")
}

val runDeviceMtlsProvisioningExample = tasks.register<JavaExec>("runDeviceMtlsProvisioningExample") {
    group = "examples"
    description = "Run examples/device-mtls-provisioning/DeviceMtlsProvisioningExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set(
        "io.axiam.sdk.examples.devicemtlsprovisioning.DeviceMtlsProvisioningExample",
    )
}

val runWebauthnPasskeysExample = tasks.register<JavaExec>("runWebauthnPasskeysExample") {
    group = "examples"
    description = "Run examples/webauthn-passkeys/WebauthnPasskeysExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.webauthnpasskeys.WebauthnPasskeysExample")
}

val runAccountLifecycleExample = tasks.register<JavaExec>("runAccountLifecycleExample") {
    group = "examples"
    description = "Run examples/account-lifecycle/AccountLifecycleExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.accountlifecycle.AccountLifecycleExample")
}

val runParLoginExample = tasks.register<JavaExec>("runParLoginExample") {
    group = "examples"
    description = "Run examples/par-login/ParLoginExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.parlogin.ParLoginExample")
}

val runUmaClientExample = tasks.register<JavaExec>("runUmaClientExample") {
    group = "examples"
    description = "Run examples/uma-client/UmaClientExample.kt"
    classpath = examples.runtimeClasspath
    mainClass.set("io.axiam.sdk.examples.umaclient.UmaClientExample")
}

// Dokka -> javadoc jar (javadoc.io serves this verbatim).
val dokkaJavadocJar = tasks.register<Jar>("dokkaJavadocJar") {
    from(tasks.dokkaGeneratePublicationJavadoc.flatMap { it.outputDirectory })
    archiveClassifier.set("javadoc")
}

val sourcesJar = tasks.register<Jar>("sourcesJar") {
    from(kotlin.sourceSets["main"].kotlin)
    archiveClassifier.set("sources")
}

kover {
    reports {
        // The runnable samples under examples/ are demonstration code, not part
        // of the SDK's tested surface — exclude them so they don't drag down the
        // coverage ratio (they have no unit tests by design).
        filters {
            excludes {
                // The runnable samples under examples/ are demonstration code,
                // not part of the SDK's tested surface — exclude them so they
                // don't drag down the coverage ratio (they have no unit tests
                // by design).
                classes("io.axiam.sdk.examples.*")

                // The GENERATED CONTRACT.md §27 models. Not an exemption from
                // testing: every one of them is constructed, sent or decoded by
                // ManagementSurfaceGeneratedTest, which additionally asserts
                // that every field openapi.json declares survives the decode —
                // a stronger claim than line coverage, and the one that catches
                // a generator dropping a field (a sibling SDK silently lost a
                // one-time secret exactly that way).
                //
                // What is excluded is the per-property arithmetic Kotlin
                // synthesizes for a `data class`: componentN(), copy(), equals()
                // and hashCode(), five instructions per property across ~1100
                // properties. Reaching them would mean calling `copy()` on 145
                // generated types to no purpose — coverage theatre that makes
                // the number go up and proves nothing. The hand-written §27
                // core (transport, paging, scope, support, manifest) and all 24
                // generated namespace handles stay in the ratio.
                classes("io.axiam.sdk.management.models.*")
            }
        }
        verify {
            // Regression floor. Achieved 98.7% line coverage measured
            // 2026-08-26, up from 98.1% before the CONTRACT.md §27 management
            // surface landed — the new code raised the ratio rather than
            // diluting it.
            //
            // The floor STAYS at 98 all the same, because this DSL's minBound
            // is integer-valued and the next step up, 99, is above what the SDK
            // achieves; a fractional 98.5 does not compile here. Recording the
            // measured figure in this comment is what makes the next person's
            // ratchet possible — an earlier revision claimed ~99.1% when the
            // measured value was 98.1%, and a stale note is how a floor stops
            // meaning anything.
            rule {
                minBound(98)
            }
        }
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            groupId = project.group.toString()
            artifactId = "axiam-sdk-kotlin"
            version = project.version.toString()

            from(components["java"])
            artifact(sourcesJar)
            artifact(dokkaJavadocJar)

            pom {
                name.set("axiam-sdk-kotlin")
                description.set("Official Kotlin client SDK for AXIAM IAM")
                url.set("https://github.com/ilpanich/axiam-kotlin-sdk")
                licenses {
                    license {
                        name.set("Apache License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0")
                        distribution.set("repo")
                    }
                }
                developers {
                    developer {
                        name.set("AXIAM Maintainers")
                        url.set("https://github.com/ilpanich/axiam-kotlin-sdk")
                    }
                }
                scm {
                    url.set("https://github.com/ilpanich/axiam-kotlin-sdk")
                    connection.set("scm:git:https://github.com/ilpanich/axiam-kotlin-sdk.git")
                    developerConnection.set("scm:git:https://github.com/ilpanich/axiam-kotlin-sdk.git")
                }
            }
        }
    }
    repositories {
        maven {
            // Sonatype Central (the new Central Portal, central.sonatype.com).
            //
            // maven-publish deploys by doing an HTTP PUT for each artifact to a
            // per-file path — the classic OSSRH / Nexus staging protocol. The
            // Portal's own upload endpoint (/api/v1/publisher/upload) is NOT that:
            // it only accepts a single POST of a zipped bundle and has no
            // per-artifact PUT paths, so every PUT 404s there.
            //
            // Sonatype provides an OSSRH Staging API compatibility service that
            // speaks the exact PUT protocol maven-publish uses and forwards the
            // result into the Central Portal as a validated deployment. Point the
            // deploy there. Credentials are the Portal-generated user token
            // (Account -> Generate User Token) — the same CENTRAL_TOKEN_* values.
            //
            // IMPORTANT: `./gradlew publish` only performs the PUTs. That leaves
            // the artifacts in an *open* staging repository — the maven-publish
            // plugin does NOT close/forward it, so nothing reaches the Portal on
            // its own. A separate POST to
            //   /manual/upload/defaultRepository/<namespace>?publishing_type=...
            // is required to close the staging repo and forward it to the Portal
            // (see the "Close & forward" step in .github/workflows/sdk-ci-kotlin.yml).
            // Only after that does the deployment appear in the Deployments view
            // and — with publishing_type=automatic — auto-release to Central.
            name = "central"
            url = uri("https://ossrh-staging-api.central.sonatype.com/service/local/staging/deploy/maven2/")
            credentials {
                username = System.getenv("CENTRAL_TOKEN_USERNAME")
                password = System.getenv("CENTRAL_TOKEN_PASSWORD")
            }
        }
    }
}

signing {
    // Signing OFF by default; flipped on in CI via an in-memory key (ephemeral in
    // the PR gate, the real CI-secret key in the tag-triggered publish job).
    isRequired = false
    val signingKey = System.getenv("GPG_PRIVATE_KEY")
    val signingPassphrase = System.getenv("GPG_PASSPHRASE")
    if (!signingKey.isNullOrBlank()) {
        useInMemoryPgpKeys(signingKey, signingPassphrase ?: "")
        sign(publishing.publications["maven"])
    }
}

// ---- Sigstore signature bundles (H-1, second half) ------------------------
// Attaches a `<file>.sigstore.json` Sigstore bundle to every artifact in the
// `maven` publication — the jar, the sources jar, the Dokka javadoc jar, the
// POM and the Gradle module metadata. The Central Publisher Portal has
// validated these since 2025-01-28, and the OSSRH Staging API this project
// deploys through accepts them as ordinary per-file uploads.
//
// Why it is worth having next to the PGP signature: the bundle's certificate
// is issued by Fulcio against this *workflow's* OIDC identity — repository,
// workflow file, ref — and the signing event is recorded in Rekor. A stolen
// Portal token can upload a jar; it cannot make Fulcio say the jar was built by
// ilpanich/axiam-kotlin-sdk's release workflow. It is keyless, so unlike the
// Portal token and the GPG key there is nothing here to store, rotate or leak,
// and it costs nothing: Fulcio and Rekor are the Sigstore public good instance.
//
// Off unless asked for. Signing needs an ambient OIDC provider; sigstore-java
// finds one from GitHub Actions' ACTIONS_ID_TOKEN_REQUEST_* variables (which
// need `id-token: write` on the job) and otherwise falls back to a browser
// flow, which it refuses outright when CI=true. A default-on plugin would
// therefore turn `./gradlew publishToMavenLocal` on a laptop into a browser
// prompt. Switched on with `-Psigstore.enabled=true` in exactly two places:
// the `sigstore-sign-gate` PR job and the tag-triggered publish job.
//
// The plugin removes the `.sigstore.json.asc` files that Gradle's `signing`
// plugin would otherwise produce (its
// `dev.sigstore.sign.remove.sigstore.json.asc` default) — Central wants a
// signature per artifact, not a signature of a signature. The PR gate asserts
// that this still holds.
//
// Applied here, after `publishing`/`signing`, purely for readability: the
// plugin reacts to publications and their artifacts through live collections,
// so the apply position does not change what gets signed.
val sigstoreEnabled: Boolean =
    providers.gradleProperty("sigstore.enabled").map(String::toBoolean).getOrElse(false)

if (sigstoreEnabled) {
    apply(plugin = "dev.sigstore.sign")
}
