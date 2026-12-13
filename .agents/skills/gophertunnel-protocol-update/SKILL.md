---
name: gophertunnel-protocol-update
description: Use when updating, reviewing, or debugging gophertunnel for a new Minecraft Bedrock protocol version — reconciling Mojang and Endstone schemas through protocolgen, updating packet codecs and constants, running AST/differential wire verification, live-testing against BDS/client, and preparing fork/upstream PRs.
---

# Gophertunnel Protocol Update

## Goal

Land the exact target Minecraft Bedrock protocol in one pass with zero post-release wire-bug follow-ups: reconciled machine-verified wire layouts, idiomatic gophertunnel APIs, strict semantic ID/tick translation coverage, a focused diff, and verified downstream consumers.

**REQUIRED CLOSEOUT:** Read [references/one-shot-checklist.md](references/one-shot-checklist.md) before the first edit and run it against the final `merge-base...HEAD` diff before pushing.

Keep a compact packet-by-packet evidence ledger in scratch space while working: previous wire shape, target wire shape, pinned source commits, conflicts, and resolution. Put only concise conclusions and pinned links in the PR body.

## Pipeline: protocolgen first, then gophertunnel

Historical gophertunnel updates that hand-transcribed Mojang developer notes or Cloudburst codecs repeatedly shipped wire bugs (missing Cereal variant selectors, wrong optionality on defaulted fields, `int32` instead of string enums, wrong integer widths). Avoid repeating that by driving the update from `cinnabar-mc/protocolgen` first:

1. **Reconcile the target version in `cinnabar-mc/protocolgen` (`main`):**
   - Pin matching commits of `Mojang/bedrock-protocol-docs` and `EndstoneMC/protocol-docs` (`r26_uN` / stable release). You may prep against the final preview snapshot and re-pin to stable once Mojang + Endstone publish the release.
   - Run `ingest` → `carry-adjudications` → `reconcile-claims` → `validate`. Every disagreement between Mojang JSON and Endstone's live BDS Cereal dump fails closed and must be adjudicated with evidence — never guessed.
   - Run `protocolgen changelog` and `protocolgen update-guide` from the previous release to the target release for an exhaustive list of every changed packet, struct, field, and enum.
2. **Audit non-Cereal and metadata changes separately:**
   - Cereal dumps do not cover client-only actor flag indices (`EntityDataFlag`), `EntityDataKey` additions, non-Cereal `SoundEvent` / `DisconnectReason` / `CommandVersion` / `InputFlag` / `PlayerAction` constants, or exempted vanilla resource packs (`minecraft/conn.go`).
   - Cross-check these against `EndstoneMC/bedrock-protocol`, `CloudburstMC/Protocol`, and (if still ambiguous) the target binary or a live capture.
3. **Implement the protocol update in `gophertunnel`:**
   - Start from a clean tip of the requested base (`upstream/master` for upstream PRs; `origin/lunar` for fork work). Treat preview branches (`upstream/feature/<ver>`) and open contributor PRs as **API/naming references only**, never as the branch base or wire truth.
4. **Mechanically verify before live testing:**
   - Run `protocolgen verify-gophertunnel` (AST wire-language automaton comparator across all packets) and `protocolgen`'s `differential` fuzz harness against the updated gophertunnel branch. Target **zero new unaccepted divergences**.
   - On the `lunar` branch, update `tools/protocoldrift/accepted-drift.json` to the target `EndstoneMC/protocol-docs` commit/BDS build/protocol and run the `protocol-drift` checks (`go test ./tools/protocoldrift`, `node --test tools/protocoldrift/oracle.test.mjs`, `extract` + `compare`).
   - Keep `AGENTS.md` semantic ID/tick translation coverage strict (`translate_test.go`, `translate_manifest_test.go`, `translate_wire_test.go`).
5. **Live-validate against the exact target BDS + retail client**, then close out downstream consumers in order (`gophertunnel` → `dragonfly` → `lunar` → `mobile-server`).

## Source Hierarchy

Pin every reference to a full commit SHA or build checksum. Classify snapshots from their internal metadata (`x-minecraft-version`, `x-protocol-version`, Endstone `README.md`), never from filenames, branch names, or PR titles.

1. **`Mojang/bedrock-protocol-docs` + `EndstoneMC/protocol-docs` (reconciled via `cinnabar-mc/protocolgen`)** — Primary truth for Cereal-reflected wire layouts. Mojang supplies field order, descriptions, `x-enum-binary-value`, and `x-control-value-type`; Endstone's BDS dump supplies runtime C++ reflection (`std::optional<T>`, variant order, exact field types). Neither source silently wins when they disagree.
2. **`EndstoneMC/bedrock-protocol`** — Versioned Python DSL (`since=` / `until=`) that compiles to C++/Python/Java/Go. Best fast human-readable diff checklist for a new protocol number; still implementation-derived, so cross-check against reconciled docs.
3. **`CloudburstMC/Protocol`** — Useful third-party tie-breaker and source for non-Cereal ID hints (`EntityFlag`, `EntityDataTypes`, `SoundEvent`). Always trace the exact codec class registered for the target protocol and check read and write paths separately. Never treat Cloudburst as sole truth; past bugs copied from Cloudburst shipped broken wire formats.
4. **Upstream preview branches / open gophertunnel PRs** — Useful for matching upstream Go struct/field names and docstrings; never trust their wire encodings without running `verify-gophertunnel`.
5. **Binary inspection (`lens-mcp` or direct binary strings/disassembly) & live packet captures** — Ground truth **only** when Cereal docs cannot answer a question: non-Cereal actor flag/key indices, hand-written legacy serializers, `AvailableCommands` wire constants, or unresolved source conflicts. Do not block a protocol update waiting for a full Ghidra analysis of Cereal-reflected packets.
6. **LeviLamina (`LiteLDev/LeviLamina`)** — Optional post-release C++ struct layout check (stable-only, lags release day). Useful only if a `std::optional<T>` dispute survives reconciliation.

Do **not** rely on `pmmp/BedrockProtocol` (frozen at `1.26.30`) or `TwistedAsylumMC/bpd-fixer` (superseded by `protocolgen`'s fingerprinted reconciliation and Mojang's U6+ schema metadata).

## Cereal & Wire Rules

- **Integer compression:** Cereal `Compression` turns 32- and 64-bit ints into varints/varuints; 8- and 16-bit fields stay fixed-width regardless of `Compression`.
- **Variant selectors:** A wire `oneOf` with `x-control-value-type: uint32` writes a zero-based `varuint32` selector *before* the chosen branch's fields (including any inner legacy type byte). The selector indexes only active variants, while an inner type byte may still count skipped/deprecated values — map the two explicitly and never assume they are equal.
- **String-encoded enums:** A named enum without `Enum-as-Value` (such as `AttributeData` operations, easing types, or `LevelSoundEvent`) is a length-prefixed string on the wire, not an `int32` or `Optional[int32]`. Use `NewStringEnum` rather than raw ints or ad-hoc switches.
- **Optionality:** Mojang JSON omits defaulted fields from `required` even when always present on the wire. Settle optionality from Endstone's BDS dump (`std::optional<T>`) / reconciled manifest or live bytes, never from Mojang `required` alone.
- **Independent optionals:** Model every independent `bool + value-if-true` as `Optional[T]` via `OptionalFunc` / `OptionalMarshaler`. Preserve present-zero and present-empty; never infer presence from `value != 0` or `slice != nil`. Derive presence from another discriminator only when exact evidence proves the bool is duplicated discriminator metadata.
- **Reserved / discarded compatibility fields:** Consume ignored or constant-padding fields at exact width and order using a local `reserved` variable. Do not expose them as struct state or invent strict validation the target reader does not perform.
- **Colour channels:** Separate channel semantics (ARGB vs RGBA, 4×`int32` vs packed `uint32`) from endianness; channel swaps do not desync framing and are easy to miss.
- **Only change encodings with positive target evidence:** Fields unchanged in the target release keep their existing encoding; never re-type a field on a hunch.

## Semantic IO & Fork Invariants (`AGENTS.md`)

Follow the repo's `AGENTS.md` strictly:

- **Never marshal actor IDs or player input ticks through raw integer primitives.** Use `io.ActorRuntimeID`, `io.ActorUniqueID`, their explicit-encoding variants (`ActorRuntimeIDVarint64`, `ActorRuntimeIDVaruint32`, `ActorUniqueIDInt64`, `ActorUniqueIDUint64`, `ActorUniqueIDVaruint64`), and `io.PlayerInputTick`.
- **Take the declared actor ID type from `EndstoneMC/protocol-docs`**, not from field names or third-party servers (which often share one ID counter and hide runtime/unique swaps). For example, `PrimitiveShape.AttachedToEntityID` is `ActorUniqueID` (`varint64`), not runtime ID.
- **Entity metadata actor IDs:** Add any new entity metadata key carrying an actor unique ID to `entityMetadataActorIDKeys` in `minecraft/protocol/translate_io.go`.
- **Coverage tests:** Update `translatedIDFields` / `translatedTickFields` (or the documented ignored set with a reason) in `minecraft/protocol/packet/translate_test.go` and `translate_manifest_test.go`, and update wire goldens in `translate_wire_test.go` if needed. Never weaken discovery patterns.

## Go API & Codebase Consistency

- **Target one protocol only:** Never keep legacy/backward-compatibility wire branches, deprecated aliases, fallback serializers, or dead `IO` methods/helpers. Update public Go types directly when the target wire changes.
- **No write-time mutation in `Marshal(IO)`:** Because `Marshal` runs for both reads and writes, do not zero inactive fields or clear slices unconditionally inside `Marshal`.
- **Cohesive API placement:**
  - Put cross-packet semantic primitives on `protocol.IO` / `Reader` / `Writer` (updating interface and both directions together; forward `SliceLength` on any new `IO` implementation).
  - Put reusable `minecraft/protocol` type codecs on exported `Marshal(IO)` methods and call them via `Single` / `Slice` / `OptionalMarshaler`.
  - Keep packet-specific selectors, lookup tables, and validation helpers private.
  - Use `IntegerFunc` only when the public Go type intentionally differs from the wire width (never as cast scaffolding for an outdated field type).
  - Use `iota` (with `_` for reserved slots) for contiguous ranges and explicit hex constants for flags. Do not expose only the new suffix of an otherwise unexposed enum — ask whether to omit or expose the complete enum.
  - Document exported semantics and non-obvious invariants; omit comments that narrate private code or release history.

## Scope, Verification & PR Closeout

- **Keep PR scope tight:** Split unrelated refactors, transport changes, or pre-existing bug fixes into separate PRs.
- **Test-file rules:**
  - For **upstream `Sandertv/gophertunnel` PRs**, do not add new `*_test.go` files unless explicitly requested (keep temporary local regression tests uncommitted and delete them before staging).
  - For **`HashimTheArab/gophertunnel` `lunar`**, update `translate_*_test.go` as required by `AGENTS.md`, and keep `tools/protocoldrift/accepted-drift.json` pinned to the target release.
- **Automated checks:**
  - `gofmt` on changed files + `git diff --check`
  - `go test ./minecraft/protocol ./minecraft/protocol/packet`
  - `go test ./... -count=1` and `go vet ./...`
  - `protocolgen verify-gophertunnel` + `protocolgen` `differential` harness
  - `tools/protocoldrift` checks (on `lunar`)
- **Live validation:** Test against the exact target BDS + retail client, exercising every changed packet path (not just login/spawn — e.g. chunks/sub-chunks, commands, resource packs, inventory, audio, transfers, data store, attributes, chat). Check both sides for unread bytes, unknown packets/enums, disconnects, and silent drops.
- **Downstream closeout:** Publish the tested `gophertunnel` commit → update and validate `dragonfly` (never leave a private fork `replace` in an upstream Dragonfly PR) → update `lunar` and verify `go.mod` resolution → roll out `mobile-server`.
- **PR hygiene:** Use normal follow-up commits (never force-push unless asked). Create PR bodies with real Markdown newlines and verify the rendered body has no literal `\n`. Compare fork vs upstream merge-base deltas before opening an upstream PR. Use the active model / native independent review per workspace `AGENTS.md`; validate bot/review findings against pinned evidence before fixing or rebutting.
