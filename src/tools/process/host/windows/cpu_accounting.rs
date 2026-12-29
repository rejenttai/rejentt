//! Test-only aggregate Job CPU state and final accounting proof.
use std::io;

const TICKS_PER_MS: u64 = 10_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct CpuTicks {
    pub(super) user: u64,
    pub(super) kernel: u64,
}

impl CpuTicks {
    pub(super) fn from_signed(user: i64, kernel: i64) -> io::Result<Self> {
        Ok(Self {
            user: u64::try_from(user)
                .map_err(|_| io::Error::other("negative Job user CPU accounting"))?,
            kernel: u64::try_from(kernel)
                .map_err(|_| io::Error::other("negative Job kernel CPU accounting"))?,
        })
    }
    pub(super) fn total(self) -> io::Result<u64> {
        self.user
            .checked_add(self.kernel)
            .ok_or_else(|| io::Error::other("aggregate Job CPU accounting overflow"))
    }
    pub(super) fn covers(self, previous: Self) -> bool {
        self.user >= previous.user && self.kernel >= previous.kernel
    }
}

pub(super) fn budget_ticks(ms: u64) -> io::Result<u64> {
    ms.checked_mul(TICKS_PER_MS)
        .filter(|ticks| *ticks != 0)
        .ok_or_else(|| io::Error::other("invalid aggregate Job CPU budget"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SampleStatus {
    Below,
    Reached,
    Unavailable,
}

pub(super) fn observe(
    previous: &mut CpuTicks,
    selected: u64,
    next: io::Result<CpuTicks>,
) -> SampleStatus {
    let Ok(next) = next else {
        return SampleStatus::Unavailable;
    };
    if !next.covers(*previous) {
        return SampleStatus::Unavailable;
    }
    let Ok(total) = next.total() else {
        return SampleStatus::Unavailable;
    };
    *previous = next;
    if total >= selected {
        SampleStatus::Reached
    } else {
        SampleStatus::Below
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CpuSettlement {
    pub(super) total_ticks: Option<u64>,
    pub(super) exhausted: bool,
    pub(super) accounting_failed: bool,
}

/// Owned accounting state; no Job handle held in a settlement. The owner
/// must take the final native sample while its exact Job is still pinned,
/// and only publish settlement after independent empty-Job verification.
pub(super) struct CpuBudget {
    selected: u64,
    previous: CpuTicks,
    exhausted: bool,
    accounting_failed: bool,
}

impl CpuBudget {
    pub(super) fn new(ms: u64) -> io::Result<Self> {
        Ok(Self {
            selected: budget_ticks(ms)?,
            previous: CpuTicks::default(),
            exhausted: false,
            accounting_failed: false,
        })
    }

    /// Terminal causes are sticky even if a later accounting read succeeds.
    /// Accounting errors outrank budget exhaustion for outcome attribution.
    pub(super) fn sample(&mut self, next: io::Result<CpuTicks>) -> SampleStatus {
        match observe(&mut self.previous, self.selected, next) {
            SampleStatus::Below => {}
            SampleStatus::Reached => self.exhausted = true,
            SampleStatus::Unavailable => self.accounting_failed = true,
        }
        if self.accounting_failed {
            SampleStatus::Unavailable
        } else if self.exhausted {
            SampleStatus::Reached
        } else {
            SampleStatus::Below
        }
    }

    /// An occupied or unverified Job is not cleaned and cannot settle.
    /// Once the exact Job is known empty, even failed accounting must remain
    /// distinguishable from a successful cleanup and successful budget proof.
    pub(super) fn settle(
        &mut self,
        next: io::Result<CpuTicks>,
        active: Option<u32>,
    ) -> Option<CpuSettlement> {
        self.sample(next);
        if active != Some(0) {
            return None;
        }
        Some(CpuSettlement {
            total_ticks: if self.accounting_failed {
                None
            } else {
                self.previous.total().ok()
            },
            exhausted: self.exhausted,
            accounting_failed: self.accounting_failed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticks(user: i64, kernel: i64) -> io::Result<CpuTicks> {
        CpuTicks::from_signed(user, kernel)
    }

    #[test]
    fn terminal_budget_persists_and_requires_empty_job() {
        let mut state = CpuBudget::new(10).unwrap();
        assert_eq!(state.sample(ticks(30_000, 40_000)), SampleStatus::Below);
        assert_eq!(state.sample(ticks(50_000, 50_000)), SampleStatus::Reached);
        assert!(state.settle(ticks(60_000, 60_000), Some(1)).is_none());
        assert!(state.settle(ticks(60_000, 60_000), None).is_none());
        let receipt = state.settle(ticks(70_000, 60_000), Some(0)).unwrap();
        drop(state);
        assert_eq!(receipt.total_ticks, Some(130_000));
        assert!(receipt.exhausted);
        assert!(!receipt.accounting_failed);
    }

    #[test]
    fn final_sample_detects_short_lived_exhaustion_and_retains_error() {
        let mut state = CpuBudget::new(10).unwrap();
        assert_eq!(state.sample(ticks(30_000, 40_000)), SampleStatus::Below);
        let receipt = state.settle(ticks(50_000, 50_000), Some(0)).unwrap();
        assert!(receipt.exhausted);
        assert_eq!(receipt.total_ticks, Some(100_000));
        assert_eq!(
            state.sample(ticks(49_999, 100_000)),
            SampleStatus::Unavailable
        );
        let receipt = state.settle(ticks(100_000, 100_000), Some(0)).unwrap();
        assert!(receipt.exhausted);
        assert!(receipt.accounting_failed);
        assert_eq!(receipt.total_ticks, None);
    }

    #[test]
    fn failed_accounting_never_becomes_success_after_recovery() {
        let mut state = CpuBudget::new(10).unwrap();
        assert_eq!(
            state.sample(Err(io::Error::other("query failed"))),
            SampleStatus::Unavailable
        );
        assert_eq!(
            state.sample(ticks(10_000, 20_000)),
            SampleStatus::Unavailable
        );
        let receipt = state.settle(ticks(20_000, 30_000), Some(0)).unwrap();
        assert!(receipt.accounting_failed);
        assert_eq!(receipt.total_ticks, None);
        assert!(!receipt.exhausted);
    }

    #[test]
    fn clean_under_budget_settlement_keeps_total() {
        let mut state = CpuBudget::new(10).unwrap();
        let receipt = state.settle(ticks(30_000, 40_000), Some(0)).unwrap();
        assert_eq!(receipt.total_ticks, Some(70_000));
        assert!(!receipt.exhausted);
        assert!(!receipt.accounting_failed);
    }
}
