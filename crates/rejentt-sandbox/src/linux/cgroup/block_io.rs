//! Kernel-accounted cgroup v2 block I/O, not logical file read/write accounting.
//! Values follow the Linux cgroup-v2 io.stat rbytes/wbytes interface. A cache hit,
//! tmpfs, or filesystem writeback accounted to another group does not count.
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const MAX_IO_STAT_BYTES: u64 = 64 * 1024;

#[derive(Debug, Default)]
pub(in crate::linux) struct BlockIoSample {
    devices: BTreeMap<(u32, u32), (u64, u64)>,
    pub(in crate::linux) total: u64,
}

impl BlockIoSample {
    /// Reject a missing device or reset of either counter even when growth
    /// on another device would hide it in the aggregate sum.
    pub(in crate::linux) fn covers(&self, previous: &Self) -> bool {
        previous.devices.iter().all(|(device, (read, written))| {
            self.devices
                .get(device)
                .is_some_and(|(new_read, new_written)| new_read >= read && new_written >= written)
        })
    }
}

pub(in crate::linux) fn block_io_sample(group: &Path) -> io::Result<BlockIoSample> {
    let mut contents = String::new();
    File::open(group.join("io.stat"))?
        .take(MAX_IO_STAT_BYTES + 1)
        .read_to_string(&mut contents)?;
    if contents.len() as u64 > MAX_IO_STAT_BYTES {
        return Err(io::Error::other(
            "native block I/O accounting exceeds bounded input",
        ));
    }
    parse_block_io_bytes(&contents)
}

fn parse_block_io_bytes(contents: &str) -> io::Result<BlockIoSample> {
    let invalid = || io::Error::other("invalid native block I/O accounting");
    let mut devices = BTreeMap::new();
    let mut total = 0_u64;
    for line in contents.lines().filter(|line| !line.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        let (major, minor) = fields
            .next()
            .and_then(|device| device.split_once(':'))
            .ok_or_else(invalid)?;
        let major = major.parse::<u32>().map_err(|_| invalid())?;
        let minor = minor.parse::<u32>().map_err(|_| invalid())?;
        let mut read = None;
        let mut written = None;
        for field in fields {
            let (key, value) = field.split_once('=').ok_or_else(invalid)?;
            let slot = match key {
                "rbytes" => &mut read,
                "wbytes" => &mut written,
                _ => continue,
            };
            if slot
                .replace(value.parse::<u64>().map_err(|_| invalid())?)
                .is_some()
            {
                return Err(invalid());
            }
        }
        let read = read.ok_or_else(invalid)?;
        let written = written.ok_or_else(invalid)?;
        if devices.insert((major, minor), (read, written)).is_some() {
            return Err(invalid());
        }
        total = total
            .checked_add(read)
            .and_then(|value| value.checked_add(written))
            .ok_or_else(invalid)?;
    }
    Ok(BlockIoSample { devices, total })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_io_sums_read_and_write_counters_across_devices() {
        assert_eq!(parse_block_io_bytes("").unwrap().total, 0);
        assert_eq!(parse_block_io_bytes("8:0 rbytes=8 wbytes=12 rios=2 wios=3 dbytes=99 dios=1\n8:16 wbytes=20 rbytes=5 future=7\n").unwrap().total, 45);
    }

    #[test]
    fn per_device_accounting_must_be_monotonic_even_when_total_increases() {
        let before = parse_block_io_bytes("8:0 rbytes=8 wbytes=4\n8:16 rbytes=2 wbytes=6").unwrap();
        let after = parse_block_io_bytes(
            "8:0 rbytes=8 wbytes=5\n8:16 rbytes=2 wbytes=6\n8:32 rbytes=1 wbytes=1",
        )
        .unwrap();
        assert!(after.covers(&before));
        for invalid in [
            "8:0 rbytes=100 wbytes=100",
            "8:0 rbytes=7 wbytes=100\n8:16 rbytes=2 wbytes=6",
            "8:0 rbytes=100 wbytes=4\n8:16 rbytes=100 wbytes=5",
        ] {
            let sample = parse_block_io_bytes(invalid).unwrap();
            assert!(sample.total > before.total);
            assert!(!sample.covers(&before));
        }
    }

    #[test]
    fn block_io_rejects_missing_duplicate_malformed_and_overflow_counters() {
        for invalid in [
            "8:0 rbytes=1",
            "8:0 wbytes=2",
            "8:0 rbytes=1 rbytes=2 wbytes=3",
            "8:0 wbytes=1 wbytes=2 rbytes=3",
            "8:0 rbytes=1 wbytes=2\n8:0 rbytes=3 wbytes=4",
            "bad:0 rbytes=1 wbytes=2",
            "8:0 rbytes=bad wbytes=2",
            "8:0 rbytes=18446744073709551615 wbytes=1",
            "8:0 rbytes=18446744073709551615 wbytes=0\n8:16 rbytes=1 wbytes=0",
        ] {
            assert!(parse_block_io_bytes(invalid).is_err(), "{invalid}");
        }
    }
}
