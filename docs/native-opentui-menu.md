# Native OpenTUI menu (experimental)

Parts of Rejentt’s terminal UI are inspired by [OpenCode](https://github.com/anomalyco/opencode).

The standalone menu is isolated from streaming/runtime changes. The provider
integration adds configured catalog-linked profiles to the existing built-in
model groups and directory. The existing CLI host remains the connection
and route authority. Unconfigured catalog entries are never usable routes.
OpenCode service entries are excluded from the presentation.

The shared command palette, composer-anchored slash completion, searchable
grouped provider/model lists, nested settings, and native layout and selection
tests belong to the native menu. Unsupported follow-up modes remain disabled.
Modal surfaces share `DialogHost` for stacking, backdrop dismissal, resize and
focus restoration; the existing Browser remains shared by the palette and
composer-anchored suggestions. See the [native UI component system](native-ui-component-system.md)
for the pinned OpenCode source and Rejentt interaction ownership.

The provider integration extends this baseline with shared catalog-linked
profile setup, full destination review, and exact host-issued connection
binding. It uses the existing authorized profile store and rechecks the
connection at selection and submission. No secret entry, live verification,
or unsupported cloud authentication is claimed. No duplicate provider
registry, credential store, or runtime is introduced.

OpenTUI Rust 0.9.19 remains the only renderer for the terminal companion.
Exact-head CI, terminal evidence, provider integration and independent
review are required before delivery. No release or live access is claimed.

Search prompts identify the active menu without a duplicated title. Highlighting
a row shows one short blue explanation beside its name, with no repeated
explanation below the list. Hidden descriptions still match searches.
Setting values and required permission disclosures are not explanations.
Only selection applies a change. Back returns to the previous list, query
and highlight.
Committed modes, permissions and reasoning choices are marked separately from
the highlight; configured model metadata is catalog information, not live
verification. Runtime-owned `/permissions` selects Codex's `untrusted`,
`on-request`, `granular`, or `never` approval policy. `/sandbox` independently
selects `read-only`, `workspace-write`, or `danger-full-access`; Build/Plan
changes only the effective sandbox scope for a turn. `never` does not remove
sandbox restrictions. Workspace permissions and provider capabilities remain
owned by the existing Runtime/host. The `danger-full-access` disclosure is
shown only when that sandbox scope is highlighted and must fit before it can be
applied.
