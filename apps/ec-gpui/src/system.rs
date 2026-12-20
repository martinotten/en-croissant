//! Host system information used by engine and board controls.

/// Total physical memory in MiB (Tauri `memory_size` command).
pub(crate) fn memory_size() -> u32 {
    let total_bytes = sysinfo::System::new_all().total_memory();
    (total_bytes / 1024 / 1024) as u32
}

/// Largest power-of-two Hash size in MiB within half of total system memory,
/// matching React `HashSlider.tsx` (`max = log2(memory_size()/2)`, with a
/// 16 MiB fallback when the host reports no memory).
pub(crate) fn max_hash_mb(total_memory_mb: u32) -> i64 {
    if total_memory_mb == 0 {
        return 16;
    }
    let half = (total_memory_mb / 2).max(1) as i64;
    let exponent = 63 - half.leading_zeros() as i64;
    1i64 << exponent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_hash_is_half_ram_rounded_down_to_power_of_two() {
        assert_eq!(max_hash_mb(0), 16);
        assert_eq!(max_hash_mb(16), 8);
        assert_eq!(max_hash_mb(64), 32);
        assert_eq!(max_hash_mb(1000), 256);
        assert_eq!(max_hash_mb(16_384), 8192);
        assert_eq!(max_hash_mb(32_768), 16_384);
    }

    #[test]
    fn host_memory_size_is_reported_in_mib() {
        let memory = memory_size();
        assert!(memory > 0, "expected non-zero total system memory");
        assert!(max_hash_mb(memory) >= 1);
    }
}
