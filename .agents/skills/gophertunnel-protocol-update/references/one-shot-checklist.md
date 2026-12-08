# One-Shot Protocol Update Checklist

Run before the first edit and against the final `merge-base...HEAD` diff. Mark an item N/A only when its wire/API shape is absent from the update.

## Target, branch & protocolgen prep

- [ ] Confirm exact target Minecraft version, protocol number, BDS build, and gophertunnel base branch (`upstream/master` or `origin/lunar`).
- [ ] Start from `git status --short --branch` and branch from the fetched base tip; record merge-base SHA.
- [ ] Treat preview branches (`upstream/feature/<ver>`) and contributor PRs as naming/API references only, never as the base or wire truth.
- [ ] Reconcile `Mojang/bedrock-protocol-docs` + `EndstoneMC/protocol-docs` for the target version in `cinnabar-mc/protocolgen` (`ingest` → `carry-adjudications` → `reconcile-claims` → `validate`).
- [ ] Classify all doc snapshots by internal metadata (`x-minecraft-version`, `x-protocol-version`, Endstone `README.md`), not filenames or branch/PR titles.
- [ ] Generate `protocolgen changelog` + `update-guide` from the previous release to the target release.
- [ ] Cross-check non-Cereal metadata (`EntityDataFlag`, `EntityDataKey`, `SoundEvent`, `DisconnectReason`, `CommandVersion`, `InputFlag`, `PlayerAction`, exempted resource packs) against `EndstoneMC/bedrock-protocol`, `CloudburstMC/Protocol`, and (if ambiguous) the target binary or live capture.
- [ ] Record a per-packet evidence ledger in scratch space (old shape, target shape, pinned SHAs, conflicts, resolution).

## Wire audit (every changed packet and shared type)

- [ ] Verify `CurrentProtocol`, `CurrentVersion`, packet IDs, pool direction/registration, and removed packets; grep for stale protocol numbers.
- [ ] Compare all fields in ordinal order, including unchanged neighbors around insertions/removals.
- [ ] Verify fixed vs varint (`Compression` applies to 32/64-bit only, never 8/16-bit), signedness/zigzag, width, and endianness.
- [ ] Verify colour channel order (ARGB vs RGBA, 4×`int32` vs packed `uint32`) separately from integer endianness.
- [ ] Verify string-encoded enums (enums without `Enum-as-Value`) use `NewStringEnum` rather than `int32` or `Optional[int32]`.
- [ ] Verify every `oneOf` selector (`varuint32`, zero-based) and its mapping to any inner legacy type byte (including skipped deprecated values).
- [ ] Verify optionality from Endstone's BDS dump / reconciled manifest (never Mojang `required` alone on defaulted fields).
- [ ] Model independent presence bools as `Optional[T]` (`OptionalFunc` / `OptionalMarshaler`); preserve present-zero and present-empty.
- [ ] Consume ignored/reserved fields at exact width/order in a local `reserved` variable without exposing state or inventing strict validation.
- [ ] Verify collection length widths, element order, map key/value order, and fixed cardinalities.
- [ ] Confirm shared read/write `Marshal(IO)` does not mutate caller-owned packets during encoding.
- [ ] Resolve any remaining source conflict with exact target BDS/client bytes or binary inspection, never by guessing.

## Semantic IO & gophertunnel consistency

- [ ] Use mandatory semantic IO ops (`io.ActorRuntimeID*`, `io.ActorUniqueID*`, `io.PlayerInputTick`) for all actor IDs and input ticks; take declared ID type from `EndstoneMC/protocol-docs`.
- [ ] Add any new entity metadata actor-ID keys to `entityMetadataActorIDKeys` in `minecraft/protocol/translate_io.go`.
- [ ] Update `translate_test.go` / `translate_manifest_test.go` / `translate_wire_test.go` on `lunar` without weakening discovery patterns.
- [ ] Choose the clean target-version Go type directly; remove legacy branches, deprecated aliases, fallback serializers, and unused helpers/`IO` methods.
- [ ] Put reusable `minecraft/protocol` codecs on exported `Marshal(IO)` methods; keep packet-specific selectors/tables private.
- [ ] Use `iota` (with `_` for reserved slots) for contiguous ranges and explicit hex for flags; never expose only the new suffix of an unexposed enum without asking.
- [ ] Document exported semantics and non-obvious invariants; omit narrating comments or release history.

## Scope & mechanical verification

- [ ] Classify every changed file in `merge-base...HEAD`; split unrelated refactors/fixes out.
- [ ] Check `git diff --name-only -- '*_test.go' go.mod go.sum` (no new `*_test.go` in upstream PRs unless asked; delete temporary uncommitted tests before staging).
- [ ] Run `gofmt`, `git diff --check`, `go test ./... -count=1`, and `go vet ./...`.
- [ ] Run `cinnabar-mc/protocolgen` `verify-gophertunnel` (0 new unaccepted divergences) and `differential` harness against this branch.
- [ ] On `lunar`, update `tools/protocoldrift/accepted-drift.json` to the target `EndstoneMC/protocol-docs` commit/BDS build/protocol and verify `protocol-drift` passes.

## Live validation & downstream closeout

- [ ] Exercise every changed packet path against the exact target BDS + retail client (not only login/spawn); verify no unread bytes, unknown packets/enums, disconnects, or silent drops.
- [ ] Open PR ready for review with pinned source links, evidence conflicts (if any), automated checks, and live-validation summary; verify rendered PR body has real Markdown newlines (no literal `\n`).
- [ ] Compare fork vs upstream merge-base deltas before opening an upstream PR; never force-push unless asked.
- [ ] Close out downstream in order: publish tested `gophertunnel` commit → validate `dragonfly` (no private `replace` in upstream PRs) → update `lunar` and inspect `go.mod` resolution → roll out `mobile-server`.

## Stop conditions

Do not claim completion while any of these remain:

- unresolved source disagreement or unaccepted `verify-gophertunnel` / `protocoldrift` divergence;
- missing semantic actor ID / input tick IO op or weakened `translate_*_test.go` discovery;
- unexplained file, temporary test/debug artifact, or legacy compatibility path in the diff;
- stale `tools/protocoldrift/accepted-drift.json` pin on `lunar`;
- downstream tested against a different commit than claimed, or a private fork `replace` left in an upstream PR.
