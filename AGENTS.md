# mls-kmp

An RFC 9420 Messaging Layer Security engine in pure Kotlin Multiplatform (JVM, Android, iOS, macOS,
Linux), published to Maven Central as `com.vitorpamplona.mls:mls`. It is the engine under the two
MLS bindings [Amethyst](https://github.com/vitorpamplona/amethyst) uses, each in its own repo:
[marmot-kmp](https://github.com/vitorpamplona/marmot-kmp) (MLS over Nostr) and
[cordn-kmp](https://github.com/vitorpamplona/cordn-kmp) (MLS over an MCP coordinator). It started in
Quartz's `mls` package and moved here so the engine has no Nostr in it.

## Layout

- `mls/src/commonMain/kotlin/com/vitorpamplona/mls/`: `codec` (TLS presentation language),
  `crypto` (HPKE and the ciphersuite over crypto-kmp), `tree` (ratchet tree), `schedule` (key
  schedule, secret tree), `framing`, `messages`, `group` (`MlsGroup`, `MlsGroupPolicy`, `GroupView`),
  `components` (`app_data_dictionary`), `platform`, and `InternalMlsApi`.
- Tests: `commonTest` (every target), `jvmAndroidTest` (the RFC vectors from mls-implementations,
  `MdkWelcomeInteropTest`, `TsMlsWelcomeInteropTest`), `nativeTest`. Vectors are in
  `mls/src/commonTest/resources/mls/`.
- `tools/tsmls-vector-gen`: the ts-mls vector generator. The OpenMLS (MDK) one is marmot-kmp's
  `marmot/tools/mdk-vector-gen`, because it shares an MDK pin with Marmot's vectors.
- `interop-client/`: the gRPC client the mlswg interop test-runner drives. Never published.
- `docs/guide/`: the user guide; update the page a behaviour change touches.

## Rules

- **No Nostr and no binding.** Nothing here may import Quartz, marmot-kmp or cordn-kmp, or name a
  Marmot or cordn concept. Where RFC 9420 defers to the application, the engine asks an
  `MlsGroupPolicy`; a binding's rules (admins, required capabilities, exporter labels) live in the
  binding's repo as a policy, never as a branch here.
- **Crypto comes from crypto-kmp** (`com.vitorpamplona.crypto`), an `api` dependency. Don't add a
  primitive here; add it there. No other runtime dependency beyond the Kotlin stdlib.
- **Constant time** for anything touching secrets, and wipe secret temporaries once done.
- Anything public only so the bindings' tests can reach it is `@InternalMlsApi`, not stable API.
- **Explicit API mode** is on and `mls/api/` holds the public ABI dump: an API change runs
  `./gradlew updateKotlinAbi` and commits the new dump, or `checkKotlinAbi` fails in CI.
- `MlsGroupState`'s serialized bytes are API: the bindings persist them, and a change that the next
  version cannot read is a group a user has lost. Every saved layout is frozen in
  `mls/src/commonTest/resources/mls/persisted-formats.json`; a new layout adds an entry
  (`PersistedFormatFixtureWriter`), and the old ones never change.
- `commonMain` and `commonTest` stay free of JVM-only APIs: use `kotlin.concurrent.Volatile`, and
  `assertTrue`, not `assert`, in tests.
- Compiler warnings (Kotlin, every target and test compilation, and javac) are errors; the
  pre-push hook forces it, and `-PwarningsAsErrors=false` turns it off locally while iterating.
- JVM target is 17. Builds run on JDK 25 (CI, releases, cloud sessions, Android Studio's bundled
  runtime), and the JVM target compiles with `-Xjdk-release=17`, so a call to an API newer than
  JDK 17 fails the build instead of a consumer's JVM; keep it. Releases follow semantic versioning: marmot-kmp, cordn-kmp and Amethyst pin a
  version and must move together on a breaking change.
- Commits: conventional commits (`feat:`, `fix:`, …). Never `--no-verify`.

## Verify, don't guess

Don't assert a diagnosis you haven't reproduced: write the failing case first, watch it fail, then
explain. Interop claims are checked against the vectors, not from memory of the RFC.

## Build and test

```bash
./gradlew installGitHook                 # pre-push runs jvmTest and testAndroidHostTest
./gradlew spotlessApply
./gradlew jvmTest testAndroidHostTest linuxX64Test
./gradlew iosSimulatorArm64Test macosArm64Test   # macOS only
```

To try a change in a binding or in Amethyst, build that repo with `-PmlsKmpDir=../mls-kmp`.

## Dependency licensing

Before adding any dependency, read its actual `LICENSE` file or published POM. This library is MIT
and ships inside apps. Permissive (MIT, Apache-2.0, BSD, ISC, MPL-2.0, zlib): OK. LGPL, or GPL/EPL
with a linking exception: WARN in your summary. Anything stricter: STOP and leave the decision to a
maintainer.

## Remotes and pull requests

The repo is on GitHub, `github.com/vitorpamplona/mls-kmp`, which holds the canonical `main`, and on
nostr as a NIP-34 repository,
`nostr://npub1gcxzte5zlkncx26j68ez60fzkvtkm9e0vrwdcvsjakxf9mu9qewqlfnj5z/relay.ngit.dev/mls-kmp`: a
push to that remote goes to its GRASP git servers and to GitHub. A PR can go out either way: a
GitHub PR (`gh`), or a nostr proposal (`ngit`, a `pr/…` branch, reviewed on
[gitworkshop.dev](https://gitworkshop.dev/npub1gcxzte5zlkncx26j68ez60fzkvtkm9e0vrwdcvsjakxf9mu9qewqlfnj5z/relay.ngit.dev/mls-kmp)).
Remote names vary per clone, so identify them by URL. Open a PR only when the human you work for
asks, and before opening, revising or merging one by either path, use the `ngit-pr` skill.

## Releasing

Push a `v<version>` tag: `.github/workflows/create-release.yml` takes the version from the tag and
runs two jobs that don't wait for each other, each running the tests first. `central` publishes to
Maven Central (`SONATYPE_*`, `SIGNING_*`). `nostr` publishes the same files to Nostr + Blossom
with Magpie's `publishToNostr`, then opens the GitHub release. When one channel fails (Central's
monthly upload limit, an unanswered signer), re-run only that job. `nostr` needs the signing
secrets and `MAGPIE_BUNKER`, a NIP-46 `bunker://` URI for the release key that
`vitorpamplona.com/.well-known/nostr.json` names as `releases`; the signer approves each release,
and a version already on Nostr fails the job.
