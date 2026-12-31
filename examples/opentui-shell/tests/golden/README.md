# Native presentation frames

These are OpenTUI framebuffer captures, not terminal transcripts from a live
provider. Scenarios mount the production components, supply explicit public
events and use a controlled viewport and headless clock.

Each row contains its text followed by zero-based column/style transitions.
The palette below the frame records the native foreground, background and
attribute bits. Wide-grapheme continuation columns are recorded separately;
the frame dimensions define trailing blanks. This catches changes that text
alone misses (focus, selection, styled spaces or a one-column shift).

Run the shell's ordinary runtime-host tests with the qualified OpenTUI
library. No CI job or environment switch replaces the expected frames.
For an intentional appearance change, inspect the changed native frame
and submit the updated expectation in the same reviewed diff as its cause.
The Unix PTY smoke separately exercises terminal output and cleanup.
