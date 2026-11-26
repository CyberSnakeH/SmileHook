//! Determine stack bounds from actual writable mappings. An optimized function
//! may use RBP for ordinary data, even when its value is aligned and near RSP.

use std::fs::File;
use std::io::{self, Read};

/// Reserve storage before parking other threads. Refresh the snapshot once
/// everyone is parked, when heap allocation could deadlock on a parked owner.
pub(super) struct StackMaps {
    file: File,
    bytes: Vec<u8>,
    used: usize,
}

impl StackMaps {
    pub(super) fn prepare() -> io::Result<Self> {
        let mut bytes = std::fs::read("/proc/self/maps")?;
        // Allow for mappings created between sizing the buffer and parking.
        bytes.resize(bytes.len() * 2 + 4096, 0);
        Ok(Self {
            file: File::open("/proc/self/maps")?,
            bytes,
            used: 0,
        })
    }

    pub(super) fn capture(&mut self) -> bool {
        while self.used < self.bytes.len() {
            match self.file.read(&mut self.bytes[self.used..]) {
                Ok(0) => return self.used != 0,
                Ok(count) => self.used += count,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        false // incomplete snapshot; abort before changing the target
    }

    pub(super) fn stack_end(&self, rsp: u64) -> Option<u64> {
        writable_mapping_end(&self.bytes[..self.used], rsp)
    }
}

/// Only parse the ASCII address and permission fields: filenames can contain
/// arbitrary bytes. Do not follow a frame across the mapping containing RSP.
fn writable_mapping_end(maps: &[u8], rsp: u64) -> Option<u64> {
    for line in maps.split(|&b| b == b'\n').filter(|line| !line.is_empty()) {
        let mut fields = line.split(|&b| b == b' ');
        let (lo, hi) = std::str::from_utf8(fields.next()?).ok()?.split_once('-')?;
        let lo = u64::from_str_radix(lo, 16).ok()?;
        let hi = u64::from_str_radix(hi, 16).ok()?;
        if lo <= rsp && rsp < hi {
            return fields.next()?.starts_with(b"rw").then_some(hi);
        }
    }
    None
}

/// A frame pointer names two consecutive words: saved RBP and return address.
pub(super) fn frame_fits(rsp: u64, rbp: u64, limit: u64) -> bool {
    rbp >= rsp && rbp & 7 == 0 && limit.checked_sub(rbp).is_some_and(|len| len >= 16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_walk_requires_both_words_inside_the_stack() {
        let rsp = 0x1800;
        let end = 0x2000;
        assert!(frame_fits(rsp, rsp, end));
        assert!(frame_fits(rsp, end - 16, end));
        for rbp in [rsp - 8, rsp + 1, end - 8, end, end + 8, u64::MAX] {
            assert!(!frame_fits(rsp, rbp, end));
        }
    }

    #[test]
    fn stack_walk_stops_at_the_owning_mapping() {
        let maps =
            b"1000-2000 rw-p 0 0:0 0 /path/\xff\n2000-3000 ---p 0 0:0 0\n3000-4000 rw-p 0 0:0 0\n";
        assert_eq!(writable_mapping_end(maps, 0x1ff8), Some(0x2000));
        assert_eq!(writable_mapping_end(maps, 0x2000), None);
        assert_eq!(writable_mapping_end(maps, 0x3050), Some(0x4000));
        assert_eq!(writable_mapping_end(maps, 0x4000), None);
    }
}
