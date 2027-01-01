# Provider streaming evaluation

Checked 2026-12-04 against the Product provider catalog and current official
provider documentation. This evaluates protocol claims for the built-in routes;
it does not make live requests or establish account/model interoperability.

## Rejentt status at the time of evaluation

Rejentt currently declares native decision streaming for OpenAI Responses, xAI
Responses, Anthropic Messages, Ollama, Gemini, and the built-in Groq route for
`openai/gpt-oss-120b`, plus the built-in DeepSeek route for `deepseek-flash`
with explicit `thinking.type: disabled`.
The other five built-in OpenAI-compatible chat-completions selectors declare
it unsupported. Gemini uses the `:generateContent` endpoint; other compatible
chat adapters default to `stream: false`. Groq and DeepSeek streaming are
opt-in and limited to their fixture-validated models; local streamed-action
fixtures do not verify hosted interoperability. See
[`DEVELOPMENT.md`](../DEVELOPMENT.md#structured-streaming-foundation), the
[provider descriptors](../src/brain/providers/provider_catalog.rs), and the
[compatible request builder](../src/brain/providers/compatible.rs). Ollama is
the delivered local NDJSON baseline; this note does not re-evaluate it.

The provider docs below establish that a route or model family advertises a
streaming API. They do not prove that every model, account, gateway policy, or
Rejentt response parser supports it. Keep declared, verified, and observed
capabilities distinct as required by the
[provider architecture contract](provider-architecture-contract.md#p6-implementation-capability-resolution-and-runtime-evidence).

## Subscribed frontend transport

On built-in Responses, Anthropic, Gemini and Ollama routes, a subscribed
frontend requests the adapter's native streaming transport without requiring
an environment flag. A configured false or invalid stream flag disables it.
Groq and DeepSeek negotiate the same way only where the selected route/model
declares native decision streaming and has the matching wire decoder.
Unobserved calls keep their prior transport. Custom profiles do not acquire
native capabilities from a matching model name. NVIDIA retains its pinned
transport because that selection is bound to the account/configuration probe
revision. Generic successful decision probes and descriptive catalog metadata
do not establish streaming support for arbitrary aliases. No automatic
second inference is attempted after an invalid or interrupted stream.

Interim Anthropic usage (message start/delta) and Gemini usageMetadata are
reported separately as transient current-decision counts. These samples never
contribute to final decision or session accounting, even on success; a
cancelled stream does not invent a final count. The UI labels remaining
capacity as estimated only where both a provider-reported total and a
host-declared window exist; no byte or token-rate extrapolation is used.
Only the owner-observed native workstream receives interim samples; opting
into final usage snapshots in a metadata client does not add a new event
to its stream. A new decision or terminal failure restores the most recent
settled display rather than leaving stale counters marked as current.

## Frontend public summaries

The frontend JSONL path on the built-in Responses adapter forwards only text
that the provider designates as a public reasoning summary. With SSE enabled,
the event and body must both identify `response.reasoning_summary_text.delta`.
Without SSE, only typed `summary_text` parts of a reasoning item's `summary`
are projected, after validating the completed decision. The task, turn,
decision, output item index and summary part index identify each fragment.
Summaries have their own bounded character budget, separate from the answer.
They are display data, never a tool result, success signal or Runtime decision.

No model or account is assumed to support summary generation. An operator
with a supported built-in OpenAI model/account can request
`reasoning.summary=auto` for that model by setting
`REJENTT_OPENAI_PUBLIC_SUMMARY_MODEL` to the exact selected model ID.
`REJENTT_RESPONSES_STREAM=1` can override SSE transport. An unset or nonmatching
summary option leaves normal requests unchanged. Explicit public summaries
returned by an eligible route can still be displayed without this option.
Other adapter protocols do not project any reasoning content. Hidden thought,
reasoning text, opaque data and signatures are not fallback summaries.
On the opt-in native Gemini SSE and Ollama NDJSON paths, a complete,
advertised structured answer can arrive before its terminal record. The owner
workstream projects that answer once as provisional text (not simulated
token-by-token output). It never forwards free text, thought blocks, opaque
signatures, arbitrary tool arguments or tool output in its place. The original
validator still determines the outcome: a later cancellation, truncation or
invalid finish does not become a successful answer.

The negotiated owner workstream emits a numeric `task_usage_snapshot` per
model decision, keyed by session, task, turn and decision. Runtime tracks each
reported field separately; a missing count or arithmetic overflow makes that
aggregate unavailable, not zero. Input and output are not combined into an
invented provider total. Tracked prior turns survive private chat restore;
older or portable checkpoints without accounting are marked incomplete.
Latest request input is provider-reported. Remaining context, when present, is
an **estimate** from declared capacity minus that input, not a billing total or
a live measurement of subsequent output. Compaction indicates the request was
actually projected with a summary. No prompt, provider text or credentials
are included in this record.

Token usage and host progress remain distinct events. Loopback tests exercise
these protocol paths; they do not establish live account availability.
See the [Responses reasoning guide](https://developers.openai.com/api/docs/guides/reasoning/)
and [Codex Responses SSE decoding](https://github.com/openai/codex/blob/68d847b/codex-rs/codex-api/src/sse/responses.rs).

## Presentation capabilities are independent

| Provider or host evidence | Owner workstream behavior |
| --- | --- |
| Verified incremental public answer field | The adapter can send answer fragments; the Runtime still settles the decision. |
| Complete structured answer before finish (native Gemini/Ollama) | One provisional answer, not token deltas or a success signal. |
| Authorized, typed Responses summary | A separately identified public summary. Private thoughts and opaque signatures are never substituted. |
| Numeric usage on a completed decision | Only reported fields are counted, even when the route cannot produce incremental answers. |
| Unknown wire capability or missing usage | Normal supported final-result behavior; no fabricated progress or counters. |

The compatible streaming gates for Groq, DeepSeek and NVIDIA NIM belong to
the verified provider route/model/opt-in combinations, not the TUI. A model
name alone does not authorize a previously unverified wire variant. The same
owner snapshot is available to the opt-in headless CLI and negotiated App
Server owner stream. Delegated viewers/controllers do not receive it in live
events or metadata history. Portable v3 checkpoints cannot introduce
provider-reported usage.

## Provider findings

### `gemini`

**Evidence.** The current adapter uses `models/{model}:generateContent`; Google
documents the parallel `:streamGenerateContent` method. GenerateContent
function calls are `functionCall` parts with structured `args`. Google’s
first-party GenAI SDK types mark `streamFunctionCallArguments` / `partialArgs`
unsupported in the Gemini API, so do not assume Vertex-style partial argument
streaming. Google’s current streaming guide is for the newer Interactions API,
which has a different step/event and function-result protocol; the API overview
labels GenerateContent legacy.

**Rejentt status.** For built-in Gemini action decisions, set
`REJENTT_GEMINI_STREAM=1` (or `true`) to use
`:streamGenerateContent?alt=sse`. Without the flag, the adapter uses
`:generateContent`; configured Gemini profiles stay non-streaming. This is
not an Interactions adapter and does not enable CLI text previews or streamed
argument fragments.

**Verification.** Offline fixtures cover split frames and keepalives, action
parity with the JSON response, and a single completed structured function call
with a normal `STOP` finish. The adapter finishes the stream and validates the
call before returning an action. Ambiguous candidates, incomplete calls, late
errors and cancellation do not dispatch the buffered call or retry it through
the ordinary route. The [Gemini adapter](../src/brain/providers/gemini.rs),
[SSE parser](../src/brain/providers/streaming/gemini.rs) and
[local fixtures](../src/brain/providers/tests.rs) establish these boundaries;
live model and account compatibility remain unverified.

**Sources:** [GenerateContent API](https://ai.google.dev/api/generate-content),
[function calling](https://ai.google.dev/gemini-api/docs/function-calling),
[SDK types](https://github.com/googleapis/js-genai/blob/main/src/types.ts),
[streaming guide](https://ai.google.dev/gemini-api/docs/streaming),
[API overview](https://ai.google.dev/gemini-api/docs).

### `cloudflare` (Workers AI direct)

**Evidence.** Cloudflare documents the account-scoped OpenAI Chat Completions
endpoint and says **most** text-generation models support it. Its changelog
records streaming chunk behavior and fixes for tool-call IDs and final
`finish_reason: "tool_calls"`; Cloudflare separately marks function calling
on individual models. This supports an endpoint-level stream path, not
universal model/tool compatibility.

**Assessment.** Supportable per model, gated by declared tool capability and
verified fixtures. Keep the direct Workers AI descriptor URL. Assemble
indexed `delta.tool_calls`, retain the original call ID, and accept only a
terminal tool-call finish record. Unverified in Rejentt.

**Sources:** [OpenAI-compatible endpoint](https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/),
[tool calling](https://developers.cloudflare.com/workers-ai/features/function-calling/),
[changelog](https://developers.cloudflare.com/workers-ai/changelog/).

### `cloudflare-ai-gateway`

**Evidence.** AI Gateway’s account REST `/ai/v1/chat/completions` endpoint
documents the OpenAI Chat Completions shape and an explicit `stream: true`
example. This differs from older Gateway compatibility routes. Gateway
settings can enable multi-provider routing and provider fallback, so they
affect the effective upstream route.

**Assessment.** Supportable, but verify independently from direct Workers AI.
Keep the Gateway selector, gateway ID header, model ID, and descriptor
endpoint intact. Test tool-call chunks and configured Gateway behavior on
that exact route; do not infer them from direct Workers AI. Unverified in
Rejentt.

**Sources:** [AI Gateway REST API](https://developers.cloudflare.com/ai-gateway/usage/rest-api/),
[Gateway changelog](https://developers.cloudflare.com/ai-gateway/changelog/).

### `groq`

**Evidence.** Groq documents Chat Completions SSE with `stream: true`, and its
local tool-use guide includes a streamed tool-use loop. The API supports only
`n = 1`; models and tool features remain model-specific. Chunks may carry
content and tool-call deltas.

**Assessment.** Rejentt implements an opt-in stream path for the built-in
fixed Groq Chat Completions endpoint using `REJENTT_GROQ_STREAM=1` or `true`
when the selected model is `openai/gpt-oss-120b`.
It assembles one call at index zero, preserves an optional validated ID and
name/argument fragments, treats null optional call metadata and standard usage
as absent, and rejects any supplied delta role other than `assistant`.
It validates only after
`finish_reason: "tool_calls"`, `[DONE]`, and clean EOF. It accepts usage-only
metadata and nested `x_groq.usage` even when standard `usage` is null, rejects
non-null `x_groq.error`, and does not request `stream_options`. Other Groq
models, configured profiles, and custom compatible endpoints stay non-streaming.
Mid-stream errors, late choices, truncation, and missing terminal markers
fail without a second request or workspace action. Local fixtures verify the
request, parser, failure mapping, and workspace action boundary; they do not
prove live compatibility for any particular Groq model or account.

**Sources:** [Chat API reference](https://console.groq.com/docs/api-reference),
[streaming tool use](https://console.groq.com/docs/tool-use/local-tool-calling),
[Groq streaming chunk schema](https://github.com/groq/groq-python/blob/main/src/groq/types/chat/chat_completion_chunk.py).

### `openrouter`

**Evidence.** OpenRouter documents `stream: true` as SSE and standardizes
client tool calling, while tool support is a model-level property. It
documents comments/keepalives, `[DONE]`, and errors that may arrive after
HTTP 200. Rejentt sets `provider.allow_fallbacks: false`, which disables
backup-provider fallback; OpenRouter can still choose an upstream provider for
the model.

**Assessment.** Supportable conditionally for the selected model and
OpenRouter route. Handle SSE comments, data-only chunks, late error chunks,
and terminal markers; aggregate by tool-call index and reject incomplete
calls. Keep the existing fallback restriction without claiming a pinned
upstream. Unverified in Rejentt.

**Sources:** [streaming](https://openrouter.ai/docs/api_reference/streaming),
[client tool calling](https://openrouter.ai/docs/guides/features/tool-calling),
[tool-call streaming guidance](https://openrouter.ai/docs/guides/features/tool-calling-best-practices),
[provider selection](https://openrouter.ai/docs/guides/routing/provider-selection).

### `deepseek`

**Evidence.** DeepSeek’s Chat Completions API explicitly supports `stream: true`
SSE and documents streamed `tool_calls`: the first tool-call chunk carries
ID/type/function metadata and later chunks carry argument text. The final
chunk carries usage **on the same chunk as the terminal choice**, including
when `stream_options.include_usage` is omitted; no separate usage-only chunk
is emitted. A data-only `[DONE]` marker follows. Documented finish reasons
include `tool_calls`, `length`, `aborted`, and resource interruption.
`reasoning_content` may be present in thinking mode.

**Assessment.** The built-in Chat Completions route now has an experimental
opt-in for `deepseek-flash` with `REJENTT_DEEPSEEK_STREAM=1` (or `true`).
The request explicitly sets `thinking.type: "disabled"`. The default, other
models (including legacy aliases), and configured profiles remain non-streaming.
The provider-specific framing preserves terminal usage and indexed call identity.
The three required token counts must be non-negative integers, and the total
must equal prompt plus completion. An action also requires a successful finish,
`[DONE]`, clean EOF and existing tool-action validation. It does not surface reasoning text or stream CLI previews. Local
fixtures verify the route, request, response and rejection without `[DONE]`;
authenticated live compatibility remains unverified.

**Sources:** [Chat Completions API](https://api-docs.deepseek.com/api/create-chat-completion/),
[tool calls](https://api-docs.deepseek.com/guides/tool_calls/).

### `nvidia_nim`

**Evidence.** The hosted model's Chat Completions reference documents
`text/event-stream` responses and `stream_options` for usage. The experimental
built-in opt-in `REJENTT_NVIDIA_STREAM=1` (or `true`) is limited to
`nvidia/nemotron-3.5-super-vl-120b-a12b`; the default and other models remain
non-streaming. The adapter assembles exactly one validated tool call before
returning it, requires the terminal marker and clean EOF, and never sends
private reasoning or retries a partial response. It requests final usage,
without enabling continuous usage, and publishes only the reported counts.

**Verification.** Local provider fixtures exercise the HTTP request and
fragmented tool arguments. A separate CLI loopback fixture verifies final
usage after `[DONE]` and rejects a truncated stream without emitting final
usage. One authenticated Ubuntu pseudo-terminal test also confirmed a
successful decision and final provider-reported usage on the exact opt-in
model in [the reviewed streaming change](https://github.com/rejenttai/rejentt/pull/945).
This is not evidence of assistant-text deltas, interactive composer support,
cancellation against the hosted API, or compatibility with other models or
platforms. The separate non-streaming usage smoke does not verify this opt-in.

**Source:** [NVIDIA hosted model API](https://docs.api.nvidia.com/nim/reference/nvidia-nemotron-3_5-super-vl-120b-a12b-infer).

### `zai` (Z.AI)

**Evidence.** Z.AI documents Chat Completions streaming via `stream: true` and
a separate `tool_stream: true` switch for streamed function-call output. Its
current API reference lists model-family-specific `tool_stream` support; the
dedicated guide has an older, narrower model list, so model coverage is not
stable across docs. Chunks can include `reasoning_content`, `content`, and
indexed `tool_calls`; the streaming example appends argument fragments.

**Assessment.** Supportable only when the exact Z.AI model supports both flags.
Send both flags only for an explicitly eligible model; assemble by index and
preserve final JSON/action validation. Keep the built-in `/api/paas/v4` route.
The model-list discrepancy requires fixtures and catalog evidence before a
declared capability. Unverified in Rejentt.

**Sources:** [Chat Completion API](https://docs.z.ai/api-reference/llm/chat-completion),
[Stream Tool Call](https://docs.z.ai/guides/tools/stream-tool).

### `mistral`

**Evidence.** Mistral documents streamed Chat Completions, function calling,
model-dependent feature availability, and tool calls/citations interleaved
with streamed tokens. It distinguishes its native `/v1/chat/completions`
endpoint from the separate public-preview OpenAI-compatible
`/openai/v1/chat/completions` endpoint. The docs do not fully specify
incremental tool-call chunks for the current built-in native endpoint.

**Assessment.** Supportable, with endpoint-dialect verification required.
Keep the current fixed `/v1/chat/completions` endpoint and verify its exact
streamed tool-call shape against the existing parser. Do not switch to the
preview `/openai/v1` endpoint as an implicit compatibility fix. Gate by model
tool support. Unverified in Rejentt.

**Sources:** [Chat Completions](https://docs.mistral.ai/inference/conversations/chat-completion),
[function calling](https://docs.mistral.ai/inference/conversations/function-calling).

## Recommendation and acceptance checks

New, unqualified routes retain their non-streaming request and parser. Native
owner-observed routes use the verified capability policy above; other consumers
retain their original transport selection. “Fallback” should mean the
explicitly selected non-streaming mode (`stream: false`, or Gemini’s existing
`generateContent` URL), not an automatic second request after a partial stream.
A stream can fail after the provider has received and charged the request; an
automatic replay can duplicate cost and produce a different action. On a
streaming error, cancellation, missing terminal marker, malformed event, or
incomplete tool arguments, return a typed failure and leave reconciliation to
the caller. This follows the existing no-replay guidance for ambiguous or
partial provider results in the [architecture contract](provider-architecture-contract.md#acceptance-matrix-for-staged-work).

Before setting any descriptor capability to true, add local HTTP fixtures for
the exact built-in endpoint and request shape. Compare the resulting single
validated action with the existing non-stream parser, and preserve provider-
supplied tool-call IDs where that adapter exposes them. ID presence is
provider-specific. Cover
split SSE frames, keepalive comments, malformed and unknown events, EOF before
terminal completion, provider errors after HTTP 200, cancellation, output
limits, usage-only/final chunks, non-tool finish reasons, multiple calls or
choices, duplicate/missing IDs, invalid/fragmented JSON, and extension calls.
Check that reasoning/thinking, tool arguments, prompts, and tool results never
enter presentation events or logs. For Cloudflare direct/Gateway, test each
route separately; for OpenRouter, pin a model and record that the serving
upstream may vary; for Z.AI and Mistral, pin the model and exact endpoint
dialect. Do not use a successful non-streaming request as evidence that
streaming or tool calling is verified.

Profile endpoints remain on their existing non-streaming behavior unless an
explicit profile capability and endpoint-specific verification are added.
Manual provider/model selection remains authoritative, and adding a stream
parser must not change provider metadata, endpoint, gateway ID, or model
selection. Provider capability evidence should mark API-doc claims as declared;
only fixtures or explicit per-configuration checks can raise them to verified.

## Remaining uncertainty

- Provider documentation and model matrices change. Refresh this evaluation
  before implementation and verify the exact current model/tenant combination
  locally without turning documentation claims into runtime support claims.
- Google’s Developer API streams GenerateContent, but its streamed function
  argument fragments are explicitly unsupported; the newer Interactions stream
  is a different protocol and needs a separate adapter decision.
- OpenRouter can choose among upstream providers even with its fallback setting
  disabled, and capability/argument behavior may vary across those upstreams.
- Cloudflare Gateway policies can affect retries or upstream selection; Z.AI
  documentation disagrees on the `tool_stream` model set; Mistral’s fixed
  built-in endpoint differs from its separately documented public-preview
  OpenAI-compatible endpoint.
