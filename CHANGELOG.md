# Changelog

## [1.0.0]

*In development, not released.*

- Opening any text field automatically and silently offers Weave 1.0.6 Android or desktop for typing/pasting (encrypted reply). No key to press. Local typing is never interrupted.

- Recover interrupted profile writes and incomplete restores.

- Ignore key repeat on HOTP and Yubico, reject simple PINs.

- Simplify the TOTP clock editor: large digits, live OK Edit, frozen OK Save, Back Cancel, and selected-field underline. Preserve the effective UTC moving factor for old per-entry calibrations when no shared UTC correction is configured, while showing the RTC-local clock. Store a separate display calibration only on explicit save, using the existing encrypted reserved bytes. Existing records and backups remain readable; older builds reject the extended clock encoding. Private module ABI 19. ARM and physical acceptance remain open.

- Show RTC-local wall time in the individual TOTP clock editor while retaining the shared UTC correction for code generation, countdown and USB typing. Name the shared calibration UTC reference; keep saved corrections, encrypted records, backups and private ABI unchanged. No automatic timezone/DST detection or RTC mutation. ARM and physical acceptance remain open.

- Replace visible TOTP offset inputs with a live HH:MM:SS editor for the shared device reference and each TOTP. Freeze only on adjustment, commit at OK Save, cancel without persistence, or reset to the default reference. Preserve existing encrypted adjustments, backup formats and raw RTC rollback checks; no RTC mutation or new allocation. Private module ABI 18. ARM and physical acceptance remain open.

- Add a persistent device-wide TOTP UTC correction (default zero) in Settings, additive to existing per-entry offsets. Use the same corrected moving factor for display, countdown and USB typing; retain the raw RTC rollback guard. Add a clock diagnostic and public RFC 6238 self-test of the active OTP backend. Do not change hardware RTC, profile backup formats or other time-dependent protocols. Explicit correction only; no automatic timezone/DST detection. Private module ABI 17; physical acceptance remains open.

- Run CCID listeners in a dedicated sealed, partitioned leaf FAP after the manager exits. Preserve scoped slots, fresh local PIN and physical approval for private operations, cancellation, storage recovery gates and USB lease cleanup. Account for mutually exclusive manager/listener RAM; do not lower safety reserves. The native diagnostic path remains unchanged. ARM build and physical CCID acceptance remain open.

- Load a dedicated SHA-256 sealed card setup overlay for key generation, CSR and certificate operations, instead of loading the complete CCID/PIV/OpenPGP listener. Release rebuildable entry references during generation and unload the joined setup worker before relisting. Distinguish memory, integrity, ABI, loader and USB errors. Private ABI 16; target RAM fit and device acceptance remain open.

- Move direct FVT2 Vault create/update/delete and redo replay into the resident storage core, avoiding the unrelated Backup overlay during ordinary Static Password and Vault mutations. Release the rebuildable entry list before the worker and release the wiped job before relisting. Preserve fresh PIN, worker stack/reserve, authenticated journal, native-only secret policy and recovery gates. Private module ABI 15; actual ARM heap savings and device acceptance remain open.

- Center the credential label and code on OATH/OTP cards, retain the family title and page header, and restore a rounded TOTP progress bar below the digits. Use OK Options as the normal footer. Fix carousel arrow endpoints that previously extended outside the 128x64 canvas. Keep generation/reveal prompts and long-output paging. No storage or ABI changes; physical rendering remains to be verified.

- Remove the horizontal header divider and TOTP progress bar on OATH/OTP credential cards. Retain the numeric countdown, navigation arrows, page number and existing controls. Other screens and security behavior remain unchanged.

- Edit manual OATH creation values inline with Left/Right and select fields with Up/Down; retain Save as the final action. Accept signed seconds or a UTC HH:MM:SS on the current RTC date for the per-entry TOTP offset. No RTC changes, format changes or security guard changes. ARM and physical acceptance remain open.

- Place Save after all manual OATH creation settings and keep the selected setting on return. Preserve defaults, clock offsets, storage and SDK ABI.

- Add a persistent TOTP-only signed clock offset (seconds, default zero, +/-86400) to manual creation and entry options. Derive the moving factor and countdown from RTC plus offset after raw RTC validation; use the same calculation for USB output and expiry. Preserve the encrypted FIE1/FIB1 record layout using tagged reserved bytes, legacy and imported entries default to zero. No automatic timezone/DST changes or changes to device RTC. Private module ABI 14; target ARM and physical acceptance remain open.

- Add a manual OATH creation review with editable default SHA-1, six digits, 30-second TOTP period and zero initial HOTP counter. Confirm Create entry to persist; cancelling review wipes the draft, while returning from settings preserves it. Imported URI/QR parameters remain unchanged. Document the UTC RTC requirement; no storage or public SDK changes. Private module ABI 13; ARM and physical acceptance remain open.

- Default `launch` to the verified, previously built development startup package (equivalent to `launch --startup-test --reuse-build`); retain explicit `--full-scope`, `--rebuild` and strict `validate`. Keep firmware, integrity, startup heap and runtime guards. Add a compact FlipIAM header mark and horizontal OATH/OTP credential cards with a circular Add affordance, large numeric codes and TOTP countdown. Left/Right selects cards, OK opens options, Up generates counter-based tokens or reveals a static value. Allow persistent OATH rename, code width, TOTP algorithm and period edits without changing the seed or resetting HOTP counters. Remove the individual seed URI export path; confirmed USB output contains only the generated OATH code. Encrypted portable profile backups remain supported, with existing private-key exclusions. Private module ABI 12; target rendering and ARM memory acceptance remain open.


- Exclusive FIDO/SSH logical key selection: `+ Add` starts a new single-credential context in the chosen profile; `Use key` reopens a committed record by its stable local ID. The scope is immutable during a listener except for binding its first successful enrollment. CTAP exclusion, assertion, U2F routing and credential management remain scoped to that context. The shared profile PIN, storage protection, hardware identity and attestation policy are unchanged. No new backup format; native diagnostic builds cannot execute this exclusive selection. Portable backup exports still exclude private FIDO/SSH keys; local Merge/Replace retains their existing record IDs. This is logical separation, not independent physical security keys or a guarantee of RP acceptance.

- Prompt for a local FIDO/SSH security-key label after a successful registration reply; exact-case duplicate labels receive the first available numeric suffix within the same profile and family, with bounded truncation. Preserve credential IDs, key material, counters, exclusion lists and existing storage formats. The exclusive runtime reuses a locally verified profile PIN for a transport-verified, one-shot registration UV flow (30-second maximum); keep physical approval and fresh PIN for sign-in and management, wipe the cached key on expiry, transport invalidation, naming completion or exit. The host does not wait for the naming editor. Physical acceptance remains open; logical scope is described in the newer entry above.

- Partition the exclusive FIDO runtime ELF into independently mapped storage, CTAP parsing/execution, credential management, record, transport and crypto sections. Preserve the SDK ABI, headers, original linker script and libraries; use a runtime-specific link layout in the bundled build SDK. Reject missing partitions and allocated runtime sections above 24 KiB. Add non-secret handoff/listener heap diagnostics and explicitly refuse relaunch while FlipIAM is still running. No security or worker reserve reductions. Target ARM and physical acceptance remain required.

- Add a separately linked FIDO runtime FAP embedded and SHA-256 sealed in the management FAP. Use the existing Weave deferred loader to release the manager before mapping the runtime, and return to the locked manager after transport release. Share the original authorization, transport, PIN worker and completion routines; retain optional local profile unlock for legacy U2F routing, fresh per-request approval/PIN, persistent lockouts, recovery refusal and unchanged storage formats. Budget exclusive runtime modes independently while preserving the normal full-scope launch gate. ARM build and physical transport tests remain required.

- Compact the private resolver into a sorted hash/address table with the same 72 exports. Prefer short Thumb calls for FlipIAM-owned routines only; validate that branch relocations target executable image sections or sealed private imports, not public firmware imports. Keep the input dispatcher in its own ELF section. Actual ARM size and runtime remain to be measured.

- Preserve running heap observations separately (`diagnose --snapshot during`), and refuse idle comparison when a FlipIAM thread is present. Keep the existing launch and runtime memory guards.

- Add explicit `launch --reuse-build` to revalidate and launch the exact published FAP without relinking; bind the device preflight to its source and image hashes. Preserve all startup and full-scope memory guards.

- Persist read-only idle heap snapshots and compare before/after application exit with firmware, source and uptime checks; keep measured loss distinct from a confirmed leak. Launch and runtime memory guards remain unchanged.

- Explicitly establish and release the CDC DTR shell session during the memory probe; retry a silent session once, distinguish prompt timeout from command timeout, and keep all launch checks fail-closed. No firmware or runtime memory changes.

- Standardize all eight credential lists with `+ Add` first and stored entries below; move FIDO and SSH enrollment/listener actions into Add. Distinguish FIDO module memory, integrity, ABI and loader failures from transport lease refusal, release failed engine allocations, and keep the original memory and authorization guards. Full-scope RAM fit remains unverified.

- Add an explicit development-only startup test launch with verified firmware, sealed package, complete memory evidence and unchanged startup/module/worker guards; keep normal launch and release validation strict. Measure the free heap after the thread snapshot and record the launch policy. Full-scope RAM fit remains unverified.

- Bundle a pinned Weave F7 ABI 89.6 build-only SDK from the actual ARM build headers/libraries and matching Weave scripts; install and verify it locally by default, without sibling or global SDK discovery. Preserve all launch and memory gates. The bundle excludes firmware flash/update/debug binaries.

- Discover renamed and nested Weave source directories, report missing source files, and cache a validated SDK archive outside both project trees to survive source replacement. Keep target identity and memory gates unchanged.

- Regenerate a missing local Weave SDK from the matching source tree after source-only project replacement; reject stale fallback SDKs and support explicit Weave source paths. Keep f7 installation, ABI checks and full-scope launch preflight intact.

- Partition legacy Vault recovery and authenticated restore snapshot processing into Backup, and public P-256 key export into Cards; preserve closed-module failure handling and advance the private module ABI to 10. Full target memory fit remains unverified.

- Share the existing Weave digest/HMAC primitives in the ABI 89.6 ARM FAP; retain independent streaming SHA-256 and portable PBKDF2, validate all three digest algorithms against independent known-answer vectors before opening storage, and preserve the full-scope memory gate.

- Pass the explicit f7 hardware target when installing a validated local SDK with uFBT, including automatic sibling SDK discovery.

- Prefer the matching project-local SDK over stale shell UFBT_HOME settings; automatically install the sibling Weave SDK without replacing the global SDK.

- Reject stale SDKs before compilation, automatically discover the matching local sibling Weave SDK without replacing the global SDK, verify firmware identity before launch, and report per-section and thread memory diagnostics. Retain the full-scope memory gate.

- Reduce resident FAP code by compiling OATH import, Base32 and hexadecimal parsers into their owning UI/Companion overlays; share one circular SHA-256 compressor for hashing and PBKDF2, and reuse the PIN worker response storage for mutually exclusive FIDO account selection. Retain cryptographic parameters, module verification, memory gates and storage formats; advance the private module ABI to 9.

- Keep the full native target diagnostic-only after the measured CPU1 Flash overflow; retain fast relocation tables for the matching Weave SDK and report a separate streaming-loader memory estimate without relaxing launch gates.

- Add a native Weave Flash diagnostic entry point; preserve all standalone FAP memory gates.

- Initial native FAP, original logo and paginated profile menus.
- Profile management, six-digit PINs and progressive persistent lockout.
- Independent AES-GCM encrypted storage and local input.
- Manual TOTP, HOTP and basic Vault records.
- Host cryptographic vectors, storage mocks and SDK export checks.
- Optional Weave API bindings, runtime capability detection and native fallback.
- Weave-backed OATH HMAC with startup self-check and firmware status.
- Move PIN creation, verification and rewrapping to a temporary worker with animated loading, guarded input, heap preflight and diagnostic stages.
- Add host dispatcher/worker lifecycle regression tests; preserve existing KDF rounds and storage formats.
- Optimize native PBKDF2-SHA256 with word-oriented SHA-256, reusable HMAC pad states and fixed-length blocks without reducing rounds.
- Show real KDF progress and a separate finalizing stage; use normal worker priority and record elapsed ticks.
- Preserve higher stored iteration counts on PIN rotation; verify legacy FIM1 wrappers using independent OpenSSL fixtures.
- Extend host crypto regression tests, progress boundary checks and host-only performance measurements.
- Integrate Weave Security API v4 cooperative KDF with native fallback and public self-test.
- Preserve profile formats and iteration counts across native and Weave backends.
- Validate real Weave KDF interoperability against OpenSSL and host profile storage.
- Add local static passwords and HMAC-SHA1 challenge-response.
- Add OATH URI import, credential rename and extended Vault editing.
- Add encrypted FIB1 export and empty-profile restore with an authenticated recovery journal.
- Add experimental CTAP2 USB FIDO2 ES256 registration and assertion.
- Add scoped physical approval, fresh profile PIN, request timeout and USB lease cleanup.
- Store RP-bound FIDO credentials encrypted and exclude their private keys from portable backups.
- Add OpenSSL signature, CBOR framing and broker regression tests.
- Add staged Merge/Replace backup recovery and preserve non-exportable keys.
- Add internal HOTP high-water protection and counter reservation.
- Add physically confirmed USB keyboard output with timeout and cleanup.
- Add experimental SSH ES256 security-key namespace and P-256 PKCS#10 CSR export.
- Add shared short-APDU CCID transport and experimental PIV 9E signing.
- Add dedicated encrypted PIV keys, CSR export and scoped broker approval.
- Add experimental OpenPGP CCID signing, dedicated encrypted keys and public-key discovery.
- Reuse scoped PIN broker with protocol-specific APDUs and host regression tests.
- Add CTAP1/U2F registration, authentication, scoped check-only and persistent signature counters.
- Add CTAP2 Ed25519 and Ed25519-SK with independent signature tests.
- Add key-bound DER certificate import/export/removal and authenticated sidecars.
- Add PIV certificate GET DATA/GET RESPONSE and regression tests.
- Add experimental discoverable ES256/Ed25519 credentials with encrypted user handles and backup-preserving sidecars.
- Add asynchronous single-handle routing for unlocked profiles with fresh PIN authorization.
- Add provisioned Yubico OTP generation, ModHex output, confirmed USB typing and persistent session rollback protection.
- Extend PIV with role-specific 9A/9C/9D operations, ECDH and certificate objects.
- Extend OpenPGP with separate authentication and ECDH decryption keys and scoped authorization.
- Add host cryptographic, role isolation, APDU and provisioning regressions.
- Add a standalone P-256 SSH agent bridge with pinned identity, verified signatures and local Unix socket tests.
- Add up to eight resident accounts per RP/profile with locally selected assertions and duplicate protection.
- Add scoped account selection after PIN, with key cleanup on cancellation and disconnect.
- Extend the standalone SSH agent to multiple explicitly pinned PC/SC readers.
- Add credProtect, hmac-secret and PIN/UV protocol 1/2 key agreement.
- Add scoped single-use local UV tokens, authenticator selection and retry availability.
- Add targeted U2F CHECK ONLY routing hints for locked profiles.
- Add independent OpenSSL extension, token and broker regressions.
- Align with Weave 1.0.4 SDK ABI 89.6, initialize BLE metadata before advertising and isolate NFC authorization by RF session.
- Extend NFC CTAP PIN/UV, hmac-secret and credential management within RF generations, enforce response budgets before writes, and accept CTAP2.1/2.2 presence and attestation preferences.
- Add experimental FIDO2 BLE revision negotiation, separate legacy U2F mode, generation-scoped authorization and framed PIN/UV, hmac-secret and credential-management regression tests.
- Add RP-scoped credential updates and deletion, reject cross-RP management, and expose local PIN verification modality and retry guidance.
- Extend CTAP2.2 largeBlob to non-discoverable credentials, improve WebAuthn option and extension handling, and accept authenticated credential transport hints without weakening local authorization.
- Align OATH URI and QR provisioning, preserve issuer identity, and clear failed OTP results.
- Complete PIV selection metadata, bounded ECC APDU chaining and explicit PC/SC signing-slot selection.
- Complete bounded OpenPGP ECC and RSA APDU chaining, isolate interrupted role exchanges and verify public fingerprints with GnuPG.
- Harden SSH agent PC/SC exchanges with exclusive reset-on-disconnect sessions and reject certificate signatures that expire during approval.
- Harden X.509 chain and TLS SAN validation, enforce single-object PEM/DER input and protect external PKI signatures with exclusive PC/SC sessions and certificate validity checks.
- Harden vault secret cleanup and prevent replacement of existing private-key identities.
- Verify published encrypted backups, unify staged restore recovery, and persist restored HOTP high-water marks before exposing credentials.
- Harden broker deadlines, session revalidation, queued cancellation and pre-start worker cancellation without resetting PIN failures.
- Add one-time encrypted OATH QR/URI provisioning through Companion file transfer with local review, expiration and replay rejection.
- Reject expired USB and BLE fragments before dispatch and prevent invalid CTAP worker replies from publishing authorization state.
- Validate selected SDK, FAP/FAL metadata, module imports and static memory requirements before publishing the build.
- Reuse CTAP receive and transmit buffers to reduce BLE heap and dispatcher stack usage without reducing message limits.
- Prepare verified, profile-bound native Weave Vault staging for static secrets without replacing existing identities.
- Add a PIN-authorized native Vault copy verification transaction with authenticated recovery and source-preserving mutation guards.
- Enable reversible native Weave Vault reads for static secrets with authenticated activation, encrypted escrow, portable backups, and guarded recovery.
- Add native Weave Keystore P-256 PKI identities with public-only references, verified signing, and guarded deletion and recovery.
- Extend native Weave P-256 keys to PIV and OpenPGP signing and dedicated ECDH roles, including SSH authentication via OpenPGP CCID and public-key export for PIV key agreement.
- Extend native Weave Keystore signing to RSA-2048/3072 and Ed25519 identities with verified public commitments, PKCS#1 v1.5/PSS operations, and legacy protocol-specific RSA decipher compatibility.
- Add native Weave Keystore FIDO2/U2F and SSH security-key credentials with verified public commitments, guarded lifecycle, and preserved RP-bound metadata and U2F counters.
- Extend experimental CTAP2.1/2.2 capability discovery, UV token option handling, legacy RP enumeration, and bounded CBOR validation without enabling remote PIN or persistent authorization.
- Add versioned Companion FIP2 OATH provisioning with request-bound FIC2 receipts, verified opaque backup copies, and public CSR/SPKI certificate staging.
- Harden CTAP authorization expiry and capability downgrades, wipe rejected parser and storage outputs, reject unsafe QR sources, and add bounded ASan/UBSan parser and transport fuzzing.
- Share mutually exclusive FIDO/CCID worker payload storage, report per-section FAP/FAL memory and optional build budgets, and invalidate stale published build outputs.
- Record source-bound host, upstream and ARM package evidence, distinguish skipped and timed-out checks, and keep physical interoperability as an explicit release gate.
- Complete individual OpenPGP fingerprint and creation-time objects, correct CTAP2.2 attestation capability discovery and duplicate credential routing, and distinguish malformed PIV response continuations without changing local authorization policy.
- Replace activated static Vault escrow with authenticated FIE2 commitments, restore verified FIE1 before native deletion, and recover interrupted storage transitions.
- Add one-shot encrypted Companion OATH provisioning over dedicated Weave USB CDC with bounded stream framing, local approval, verified receipts, and disconnect-safe session cleanup.
- Verify the vendored Weave API contract and selected SDK metadata, add read-only build diagnostics, record per-image package checks, and remove stale or rejected FAP outputs.
- Add structured numeric FIHW1 runtime diagnostics for heap, worker stack and duration, native capabilities and module lifecycle, with a bounded log analyzer and manual hardware validation campaign.
- Extend external client interoperability checks with OpenSSL CLI verification, framed SSH agent and optional OpenSSH clients against C card fixtures, and exclusive PC/SC challenge and probe sessions.
- Harden host file input against special files and concurrent changes, bound complete SSH agent frame reception, and reject storage read errors even at the expected end of a record.
- Add deterministic development-source packaging with per-file SHA-256 manifests, dependency inventory, strict source layout checks, and explicit publication blockers.
- Bind firmware package evidence to the tested source snapshot and independently recheck embedded module seals, image metrics, SDK fingerprints, and relocation checks before accepting build evidence.
- Add PIN-authorized direct native Vault create, rename, update and deletion using encrypted FVT2 redo intents, verified FIE2 references, and fail-closed recovery without permanent FIE1 escrow.
- Add authenticated FIR3 restore transactions preserving existing native Vault and Keystore references in Merge/Replace, rejecting conflicting imports and orphan guards before replay.
- Add PIN-authorized read-only reconciliation of known Keystore references and internal guards, reporting missing, pending, mismatched, unavailable and orphaned identities without automatic key mutation.
- Add one-shot Companion OATH provisioning over a dedicated Weave BLE GATT lease, with bounded ATT fragments, connection-generation binding, authenticated receipts and local approval.
- Add PIN-authorized Companion downloads of freshly exported FIB1 backups and public certificates, CSR and SPKI via bounded encrypted FIX records over USB CDC and BLE, with authenticated file digests and exclusive verified publication.
- Accept bounded future CTAP parameters, reject noncanonical ignored CBOR maps, distinguish missing PIN/UV protocol parameters, and allow RP-bound credential enumeration with scoped continuation and local approval.
- Complete PIN-authorized Companion USB/BLE upload staging for portable backups and profile-scoped certificates with authenticated FIU records, verified publication, and encrypted FII identity inventory downloads.
- Add authenticated FIR4/FIMV native Vault restore migration with FVT2 replay, and recover interrupted card-key publication only from a verified final reference without regenerating identities.
- Validate UTF-8 in all CTAP CBOR text, including ignored parameters, correct OpenPGP constructed GET DATA responses and GET RESPONSE errors, and support explicit SPKI-based certificate trust-path verification without claiming proof of possession; update PKI interrupted-publication regression for verified native recovery.
- Run final host regression, sanitizer and source integrity validation; retain explicit blockers for unverified target build and external interoperability.
- Refresh development documentation for the frozen 1.0.0 scope and record the blocked target build and physical release gates without claiming a certified release.
- Prepare uFBT and SDK launcher dependencies before compilation in a reusable cross-platform local Python environment, preserve explicit SDK selection, and launch the sealed FAP with the preflight-verified interpreter.
- Partition resident UI, Companion and storage code into smaller ELF sections and reduce startup relocation-buffer pressure using verified equivalent ordinary relocations; report preload memory separately from resident sections.
- Reduce resident application code by loading Companion transfers and CTAP transport framing on demand, with authenticated module manifests, checked ABI layouts and deferred transport-release tests.
- Add bounded read-only device heap diagnostics and a conservative launch memory preflight to avoid retrying known insufficient RAM configurations.
- Move native FIDO/card key operations and Vault maintenance into verified on-demand modules, allocate PIN and list buffers lazily, and report target-derived startup and per-mode memory budgets with guarded plugin loading.
- Load cold form validation and static menus through a verified UI overlay, move CTAP polling into the FIDO module, and reduce redundant list allocations and menu refreshes.
- Move card routing, FIDO identity lookup and entry actions into verified overlays, retain a resident listener-stop fallback, and enforce expanded per-mode target memory budgets before launch and release validation.
- Add an optional statically linked Weave application staging target with native registry regressions; preserve the standalone FAP and its full-scope memory gate.
- Register the native FlipIAM target in the actual Weave 1.0.4 firmware app set, verify the API headers, preserve its icon and keep the RAM updater independent.
- Target Weave 1.0.5 for native integration and SDK validation; retain ABI 89.6 and the original API header provenance.
