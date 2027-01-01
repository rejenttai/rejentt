# Context and retrieval baseline (source reviewed 2026-12-15)

This source-reviewed baseline is pinned to Product
[`d7b18f0becbaab194d71599d4b83b0c46b37eecc`](https://github.com/rejenttai/rejentt/commit/d7b18f0becbaab194d71599d4b83b0c46b37eecc),
the current main revision reviewed here. It maps context assembly, workspace search, byte limits,
guidance and checkpoint behavior. It does not measure model quality, task completion, latency or
token savings.

The earlier retrieval snapshot at `ef75809` and the preceding source map at
`c88f368e117fbd28e24b3e1fb0e8b6d28cf92836` are historical. The following reflects source at the
pin above; unmerged work is excluded. Historical retrieval measurements remain tied to their
original pins in [`context-module-map-evaluation.md`](context-module-map-evaluation.md). Run the
command examples below from a current checkout; this pin records source observations, not the
invocation syntax.

## Current-source updates since the preceding map

- `rejentt context --summary` now returns an allow-listed summary for bounded search or the Rust
  module map. It reports entry count and encoded entry bytes, skip counts and a truncation flag, and
  `model_window_occupancy: "unknown"`; the byte count is not prompt size or a token estimate.
  ([CLI summary fields and output paths](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/context.rs#L12-L26),
  [summary construction](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/context.rs#L190-L229))
- External repository-context JSON requires exactly one `snippets` or `modules` array, validates
  its declared and measured entry bytes, and rejects duplicate `snippets`, `modules` or `bytes`
  accounting fields. Other metadata remains available to the provider adapter.
  ([validator](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/task/repository_context.rs#L73-L152))
- Checkpoint export now uses bounded serialization; see the checkpoint section below for the
  encoded-size limit, restore compatibility and persisted state.
  ([bounded writer](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/core/lifecycle/checkpoint.rs#L501-L545),
  [version and checkpoint contract](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/core/lifecycle/checkpoint.rs#L12-L16),
  [export and restore](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/core/lifecycle/checkpoint.rs#L547-L631))

## Ownership and active paths

- **Core / TaskSession** owns task, turn, workspace identity, lifecycle history and checkpoint
  state. Checkpoints do not store a model prompt or workspace observations.
- **Tools / workspace safety** owns bounded workspace search, safe file reads and applicable
  `AGENTS.md` guidance. Retrieved text does not grant capabilities or execution authority.
- **Harness** owns repository-context collection and the optional Rust module map. Collectors read
  through the active `TaskSession` and label repository content as advisory.
- **Brain / model context contract** owns prompt formatting and provider request encoding. The
  shared formatter inserts goal, observations and optional project guidance; optional repository
  excerpts are appended as untrusted data.
- **CLI `rejentt context`** emits bounded-search JSON by default or a module-map JSON with
  `--repository-map`. **CLI `rejentt task --repository-context-json PATH`** accepts either a
  `snippets` or `modules` array, validates its declared and measured byte counts, and passes it to
  an OpenAI-compatible provider. Task does not collect repository context automatically in this
  CLI path. The injected context option cannot be combined with `--resume` or `--checkpoint-out`.
- The Harness exposes `create_plan_with_repository_context` for a host that opts into the helper;
  no in-tree production caller appears at this revision. Skill and memory prompt-composition
  helpers are also present, but are not wired into the in-tree CLI/Brain request path. Memory
  recall itself is host opt-in and returns no context when no store is supplied.

These are prompt inputs only. Model output, project guidance, repository excerpts, observations,
skills and memory remain untrusted. Existing Tools registration and authorization continue to own
effects.

## Bounds in force

| Layer | Bound | Current source |
| --- | --- | --- |
| Bounded repository excerpts | 4 KiB encoded snippets; at most 3 goal-derived queries, 4 snippets, 3 lines per snippet and 160 bytes per line; query term minimum 3 bytes | [`context.rs`](../src/harness/context.rs), [`model_context.rs`](../src/contracts/model_context.rs) |
| Workspace search | Query at most 4 KiB; each file at most 1 MiB; at most 16 MiB scanned per search; tree walk depth 16 and 4,096 entries total per tree traversal; one-directory listing at most 1,024 entries; at most 10,000 result locations per query | [`search.rs`](../src/tools/workspace_safety/search.rs), [`types.rs`](../src/tools/workspace_safety/types.rs) |
| Applicable project guidance | 16 KiB aggregate across root-to-target `AGENTS.md` files; root-to-target order; sibling guidance excluded | [`read.rs`](../src/tools/workspace_safety/read.rs), [`types.rs`](../src/tools/workspace_safety/types.rs) |
| Observation context | 2 MiB estimated-size ceiling; optional `--observation-context-budget-bytes` accepts 1 byte through 2 MiB and creates a model-facing copy | [`model_context.rs`](../src/contracts/model_context.rs), [`compaction.rs`](../src/contracts/model_context/compaction.rs), [`options.rs`](../src/cli/task/options.rs) |
| Compaction input | At most 16 MiB serialized source before compaction; the selected output budget is checked against serialized bytes as well as the estimated observation ceiling | [`compaction.rs`](../src/contracts/model_context/compaction.rs) |
| Skills (composition API) | At most 4 activated skills and 2 KiB total description/instruction text, shared evenly | [`activation.rs`](../src/tools/skills/activation.rs) |
| Memory (host opt-in) | At most 4 KiB rendered context; default recall policy is 16 records / 4 KiB; a query may request up to 64 records / 32 KiB | [`integration.rs`](../src/memory/integration.rs), [`contract.rs`](../src/memory/contract.rs), [`retrieval.rs`](../src/memory/retrieval.rs) |
| External repository-context JSON | At most 8 KiB for the JSON file and 4 KiB for the encoded `snippets` or `modules` array; declared bytes must match measured entry bytes | [`repository_context.rs`](../src/cli/task/repository_context.rs), [`model_context.rs`](../src/contracts/model_context.rs) |
| Rust module map | At most 64 source files / 2 MiB of source reads, 128 module entries and 4 KiB encoded map entries | [`repository_map.rs`](../src/harness/repository_map.rs) |
| Checkpoint | At most 1 MiB encoded TaskSession checkpoint | [`checkpoint.rs`](../src/core/lifecycle/checkpoint.rs) |
| Provider request/response | At most 4 MiB encoded request and 2 MiB response; Anthropic requests cap output at 4,096 tokens | [`limits.rs`](../src/brain/limits.rs), [`http.rs`](../src/brain/http.rs), [`request.rs`](../src/brain/request.rs) |

These limits belong to separate layers. There is no shared allocator or tokenizer-based input-token
budget for the assembled prompt. The provider request has a final 4 MiB encoded-body ceiling;
exceeding it rejects the request rather than reallocating context. Provider usage output reports
token counts only when the selected provider returns them.

## Provenance, stale results and unknown content

- A repository snippet includes `path`, inclusive `start_line`/`end_line`, query, excerpt and a
  revision formed from the first six bytes of SHA-256 over the file content read for that snippet.
  Goal-derived queries preserve token order and are de-duplicated. A term above the existing
  4 KiB search-query limit is skipped without shortening it, and collection reports truncation
  while still considering later eligible terms. This does not claim that filesystem
  search-result order is stable. The collector validates the task and running turn even if no eligible
  query remains.
- After search, the collector safely reads each candidate again. An unsafe path, unreadable file,
  zero/out-of-range line or line that no longer contains the query is skipped and increments
  `stale_skipped` unless the read hit the file-size cap. A file above 1 MiB during search or
  excerpt reading, or a 16 MiB search scan-limit error, increments `oversized_skipped`.
  A size limit that ends a search marks the collection incomplete without skipping later
  eligible searches. A size rejection during excerpt reading does not itself end a search.
  Other search failures stop context collection.
- Repository snippet paths must be representable as UTF-8. A native path that cannot be
  represented is skipped before the excerpt read and counted with stale/unusable candidates.
  The collector does not substitute a replacement-character path that might name another file.
- Repository lines containing one of five known instruction-like markers are replaced with a
  neutralized placeholder and counted. Empty results are rendered explicitly as “no bounded matches
  were available”; the prompt does not invent replacement content. If an empty result has stale or
  unsafe skips, size-related skips, or a collection limit, the prompt keeps those warnings without
  displaying omitted paths or query text. An empty excerpt set is not proof that no file matches.
- A snippet line clipped to its byte budget ends in `[line clipped]`, within the same budget and
  at a valid UTF-8 boundary. This describes the excerpt, not the full source line or the
  collection-level `truncated` flag.
- At this pin, exceeding the 4 KiB encoded-snippet budget removes the last candidate and sets
  `truncated`. Reaching the four-snippet cap also sets it when that leaves an unexamined file hit or
  an unrun selected query. Filling four slots alone does not set the flag; other causes, such as an
  omitted oversized query, can still set it.
  The flag is not a count of valid omitted matches or a statement that the entire repository was
  covered. More than 10,000 search result locations is still an error, not a truncated result.
- The module map independently reports stale, oversized and truncated sources. It parses only
  bounded Rust module declarations and remains opt-in; its path-candidate output does not show that
  a model will select the right file. Like excerpts, the map skips source paths that cannot be
  represented as UTF-8 rather than publishing a substitute path. This opt-in map can skip an
  individual regular file whose size already exceeds 1 MiB before opening it; it reports that
  omission and marks the map incomplete. Invalid UTF-8 in a successfully read regular source
  also counts as an unusable omission, without emitting its path or contents. Its bytes still
  count toward the scan cap. Containment, ignore-file validation, read-time errors and aggregate
  ceilings are unchanged. Direct/native search and ordinary snippets remain strict.
  Delimited macro token groups are not top-level declarations. The map does not expand
  macros. Outer attributes may end on the declaration line. A direct or conditional Rust path
  override still suppresses conventional candidates without reading an override target;
  the map does not evaluate build settings. When more than 64 Rust source paths qualify, the map first
  considers matching files named lib.rs or main.rs, which can hold useful root declarations.
  These names are hints, not proof of Cargo crate roots. The remaining source paths are
  ordered from shallower to deeper, with native path order among equal depths and among
  conventional roots. At or below the cap, native path order is unchanged. Source limits,
  byte ceilings and path rules do not change.
- Observation compaction changes only a model-facing copy. It preserves structured outcome
  metadata, compacts older text first, and annotates shortened text with original byte count and a
  digest. The TaskSession observations remain authoritative. If required structure cannot fit, the
  context build fails instead of silently dropping it.
- Skill activation reports truncation and neutralizes known directive-like lines. Invalid JSON
  manifests are skipped individually; schema-invalid manifests and workspace-boundary errors fail
  closed. These composition helpers currently have no in-tree production request caller.
- Memory recall is deterministically ordered by newest provenance, then record ID. It reports
  truncation, expired records and provenance in the rendered context; it is advisory and only runs
  when a host supplies a store.
- `AGENTS.md` guidance is read through the workspace-safety boundary, in root-to-target order for
  planned targets. Symlinks, non-regular files, invalid UTF-8, oversized or changed-during-read
  guidance fail closed. Guidance is lower-priority and untrusted; it cannot change the task goal,
  permissions or execution policy.

## Checkpoint and resume semantics

TaskSession writes a version 5 checkpoint only at a safe boundary with no running turn and accepts
versions 1 through 5 on restore. Its bounded record contains task descriptions/states, lifecycle
events and history, turn outcomes, metadata-only activity summaries, and canonical workspace path
plus device/inode identity. Version 5 adds the metadata-only Agent question activity category. It
excludes workspace action inputs and observations. Serialization
stops at the 1 MiB encoded-output bound. Restore validates the workspace binding and reconstructs
state without repeating a workspace action. CLI resume requires exactly one task in the checkpoint,
and that task must be running. It creates a fresh running turn and builds the next model prompt from
that turn's inputs. Observation compaction and repository excerpts do not persist across resumes.
CLI resume neither collects repository excerpts nor accepts `--repository-context-json` with
`--resume`. A host that opts into repository retrieval must explicitly collect fresh excerpts.

## Measured retrieval and remaining gaps

The module-map retrieval comparison is documented in
[`context-module-map-evaluation.md`](context-module-map-evaluation.md). It uses small hand-authored
fixtures and measures path reachability, bytes read and retrieval time only; it is not a held-out
model-quality or user-outcome result. A separate opt-in same-model evaluation protocol is documented
in [`context-model-evaluation.md`](context-model-evaluation.md); live mode contacts Cloudflare and
can incur provider charges, so this source-mapping task did not run it.

The CLI summary reports retrieved-entry bytes, but leaves model-window occupancy unknown. Catalog
context-window and output-token metadata can participate in explicitly requested routing eligibility;
this is not a shared input-token budget for assembled prompts. Observation compaction remains a
model-facing per-request copy and is not stored in checkpoint state; checkpoint history remains
authoritative.

## Pinned source map

These links point to the exact source pin above and anchor the source observations in this document.

| Area | Pinned evidence |
| --- | --- |
| Shared prompt fields, optional project guidance, repository-context JSON and observation ceiling | [`model_context.rs`](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/contracts/model_context.rs#L11-L20), [task prompt and repository context](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/contracts/model_context.rs#L56-L164), [observation size enforcement](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/contracts/model_context.rs#L270-L289) |
| Provider framing and byte/token limits | [request adapter](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/brain/request.rs#L54-L80), [shared request and Anthropic output limits](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/brain/limits.rs#L18-L34), [request-size check](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/brain/request.rs#L508-L518), [response-size check](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/brain/http.rs#L285-L299), [routing context-window filters](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/routing.rs#L156-L167), [eligibility checks](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/routing.rs#L527-L544) |
| Observation compaction | [CLI budget parsing](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/task/options.rs#L334-L352), [compaction bounds and copy semantics](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/contracts/model_context/compaction.rs#L7-L16), [compaction algorithm](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/contracts/model_context/compaction.rs#L60-L120) |
| Bounded repository snippets and truncation | [query extraction and limits](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/context.rs#L15-L20), [collector](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/context.rs#L120-L203), [stale-hit checks, snippet cap and byte cap](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/context.rs#L210-L297), [workspace-search ceilings](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/workspace_safety/search.rs#L17-L23) |
| Host opt-in repository context helper | [plan helper](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/execution/planned/planning.rs#L364-L380), [in-tree CLI collection path](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/context.rs#L190-L229) |
| Opt-in Rust module map | [scope and bounds](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/repository_map.rs#L18-L36), [source selection and scan caps](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/repository_map.rs#L162-L205), [entry and encoded-byte caps](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/repository_map.rs#L266-L292) |
| Workspace search | [query/file/tree bounds](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/workspace_safety/search.rs#L17-L23), [recursive traversal and omissions](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/workspace_safety/search.rs#L368-L430), [result-location limit](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/workspace_safety/search.rs#L549-L560), [file and listing limits](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/workspace_safety/types.rs#L10-L14) |
| Guidance collection and recheck | [root-to-target traversal and aggregate cap](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/workspace_safety/read.rs#L107-L190), [safe file read and per-file cap](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/workspace_safety/read.rs#L287-L346), [per-decision guidance and target re-read](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/execution/turn/bounded_loop.rs#L42-L91) |
| CLI context output and external JSON input | [summary field allowlist](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/context.rs#L12-L26), [search/map export and summary](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/context.rs#L190-L229), [external JSON validator](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/task/repository_context.rs#L117-L152), [resume/checkpoint restriction and provider dispatch](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/task/selection.rs#L137-L142), [provider dispatch](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/task/selection.rs#L308-L316) |
| Optional skill and memory composition helpers | [skill count and byte caps](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/skills/activation.rs#L16-L30), [skill truncation and rendering](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/skills/activation.rs#L132-L174), [skill composition](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/skill_context.rs#L47-L82), [memory query limits](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/memory/contract.rs#L22-L25), [host recall policy](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/memory/integration.rs#L12-L42), [memory ordering and context cap](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/memory/retrieval.rs#L1-L5), [memory composition](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/memory_context.rs#L19-L80) |
| Checkpoint and resume | [incremental output bound](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/core/lifecycle/checkpoint.rs#L501-L545), [export and supported restore versions](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/core/lifecycle/checkpoint.rs#L547-L631), [fresh resume turn](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/recovery.rs#L73-L129) |

## Tests present at this pin

These source references identify tests for the mapped paths; this documentation refresh did not run
the Rust test suite.

- Prompt assembly and bounded repository context: [`harness/context.rs` unit tests](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/context.rs#L592-L660),
  [retrieval and truncation cases](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/context.rs#L814-L868),
  [provider request context cases](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/brain/tests/requests.rs#L29-L114),
  [compaction cases](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/contracts/model_context/compaction.rs#L323-L453).
- Search and guidance boundaries: [search limits](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/workspace_safety/tests/search.rs#L309-L425),
  [ignore-rule behavior](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/workspace_safety/tests/search.rs#L482-L512),
  [guidance ordering and recheck cases](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/tools/workspace_safety/tests/guidance.rs#L90-L220).
- CLI summary and resume behavior: [context summary integration cases](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/tests/context_summary.rs#L67-L148),
  [resume prompt/guidance cases](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/tests/context_resume.rs#L183-L253),
  [external JSON loader contract cases](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/task_tests.rs#L194-L275),
  [duplicate accounting-field checks](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/cli/task/repository_context.rs#L155-L180),
  [module-map bounds and omissions](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/harness/repository_map.rs#L1012-L1082).
- Checkpoint size, metadata and recovery: [metadata-only activity test](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/core/lifecycle/checkpoint_tests.rs#L18-L70),
  [exact-size and oversized checkpoint cases](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/src/core/lifecycle/checkpoint_tests.rs#L720-L758),
  [checkpoint lifecycle integration cases](https://github.com/rejenttai/rejentt/blob/d7b18f0becbaab194d71599d4b83b0c46b37eecc/tests/task_lifecycle/checkpoint.rs#L32-L199).
