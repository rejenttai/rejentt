//! Numeric, display-only Runtime accounting. A subtotal is exact only if that
//! field was reported on every observed decision; cached/reasoning counts are
//! subsets and are never added to aggregates. No counters grant authority.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedTokens {
    pub input: Option<u64>,
    pub output: Option<u64>,
    pub total: Option<u64>,
}

impl ReportedTokens {
    fn plus(self, other: Self) -> Self {
        let add = |a: Option<u64>, b: Option<u64>| a?.checked_add(b?);
        Self {
            input: add(self.input, other.input),
            output: add(self.output, other.output),
            total: add(self.total, other.total),
        }
    }
}

/// Fixed-size per-turn accumulator; prior uninstrumented turns never count as zero.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionUsage {
    pub decisions: u64,
    pub reported: ReportedTokens,
}

impl DecisionUsage {
    pub(crate) fn include(&mut self, other: Self) {
        if other.decisions == 0 {
            return;
        }
        self.reported = if self.decisions == 0 {
            other.reported
        } else {
            self.reported.plus(other.reported)
        };
        self.decisions = self.decisions.saturating_add(other.decisions);
    }

    pub(crate) fn observe(&mut self, tokens: ReportedTokens) {
        self.include(Self {
            decisions: 1,
            reported: tokens,
        });
    }
}

/// Capacity is catalog-declared, not provider-measured. The occupancy and
/// remaining figures describe the last request, not subsequent generated text.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestContextUsage {
    pub reported_input_tokens: Option<u64>,
    pub declared_window_tokens: Option<u64>,
    pub estimated_remaining_tokens: Option<u64>,
    pub projected_with_summary: bool,
}

impl RequestContextUsage {
    pub(crate) fn new(prompt: Option<u64>, window: Option<u64>, summary: bool) -> Self {
        let window = window.filter(|n| *n != 0);
        Self {
            reported_input_tokens: prompt,
            declared_window_tokens: window,
            estimated_remaining_tokens: window.zip(prompt).and_then(|(w, p)| w.checked_sub(p)),
            projected_with_summary: summary,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_fields_and_overflow_never_become_exact_zeros_or_wrap() {
        let mut usage = DecisionUsage::default();
        usage.observe(ReportedTokens {
            input: Some(0),
            output: None,
            total: Some(u64::MAX),
        });
        usage.observe(ReportedTokens {
            input: Some(3),
            output: Some(1),
            total: Some(4),
        });
        assert_eq!(
            usage,
            DecisionUsage {
                decisions: 2,
                reported: ReportedTokens {
                    input: Some(3),
                    output: None,
                    total: None
                }
            }
        );
        assert_eq!(
            RequestContextUsage::new(Some(8), Some(32), true).estimated_remaining_tokens,
            Some(24)
        );
        assert_eq!(
            RequestContextUsage::new(Some(33), Some(32), false).estimated_remaining_tokens,
            None
        );
        assert_eq!(
            RequestContextUsage::new(None, Some(32), false).estimated_remaining_tokens,
            None
        );
    }
}
