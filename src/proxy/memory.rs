//! The process's memory, as jetsam counts it, and the thresholds derived from its limit.

use std::sync::Arc;
use std::time::Duration;

pub const MEBIBYTE: usize = 1 << 20;
/// The default thresholds are set against the 15 MiB limit measured on an iPhone 16
/// running iOS 27.3; a device with another limit gets every threshold scaled by the
/// same ratio.
pub const REFERENCE_LIMIT: usize = 15 * MEBIBYTE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thresholds {
    /// The footprint at which jetsam ends the process.
    pub limit: usize,
    /// Bytes connections may hold in memory at once (the byte budget).
    pub in_flight: usize,
    /// Below this much headroom a new connection is passed through even when its host is
    /// on the decrypt list.
    pub decrypt_floor: usize,
    /// Below this much headroom connections stop reading until memory comes back.
    pub read_floor: usize,
    /// What the engine's heap may hold before decrypting connections stop reading.
    pub engine_heap: usize,
}

impl Thresholds {
    /// None or zero falls back to the reference limit.
    pub fn new(limit: Option<usize>) -> Thresholds {
        let limit = limit.filter(|l| *l > 0).unwrap_or(REFERENCE_LIMIT);
        let scaled = |mib: usize| ((mib * MEBIBYTE) as f64 * limit as f64 / REFERENCE_LIMIT as f64).round() as usize;
        Thresholds {
            limit,
            in_flight: scaled(2),
            decrypt_floor: scaled(4),
            read_floor: scaled(2),
            engine_heap: scaled(4),
        }
    }
}

/// How much the footprint can still grow before jetsam. None where the call does not
/// exist (macOS).
pub type Available = Arc<dyn Fn() -> Option<usize> + Send + Sync>;

pub fn system_available() -> Available {
    Arc::new(available)
}

#[cfg(target_os = "ios")]
fn available() -> Option<usize> {
    extern "C" {
        fn os_proc_available_memory() -> usize;
    }
    Some(unsafe { os_proc_available_memory() })
}

#[cfg(not(target_os = "ios"))]
fn available() -> Option<usize> {
    None
}

/// How often a paused connection looks at the headroom again.
pub const HEADROOM_POLL: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, Default)]
pub struct Sample {
    /// What jetsam counts against the limit.
    pub footprint: u64,
    /// The kernel's high-water mark of the footprint: unlike any sampling it misses no
    /// spike.
    pub kernel_peak: u64,
    /// Anonymous memory: the malloc heap and anything else the process allocated.
    pub internal: u64,
    /// Memory tagged as network that counts toward the footprint.
    pub network: u64,
}

/// `struct task_vm_info` from <mach/task_info.h>, through revision 3 and padded past
/// the later revisions; the kernel fills what it knows and says how much.
#[repr(C)]
#[derive(Default)]
struct TaskVmInfo {
    virtual_size: u64,
    region_count: i32,
    page_size: i32,
    resident_size: u64,
    resident_size_peak: u64,
    device: u64,
    device_peak: u64,
    internal: u64,
    internal_peak: u64,
    external: u64,
    external_peak: u64,
    reusable: u64,
    reusable_peak: u64,
    purgeable_volatile_pmap: u64,
    purgeable_volatile_resident: u64,
    purgeable_volatile_virtual: u64,
    compressed: u64,
    compressed_peak: u64,
    compressed_lifetime: u64,
    phys_footprint: u64,
    min_address: u64,
    max_address: u64,
    ledger_phys_footprint_peak: i64,
    ledger_purgeable_nonvolatile: i64,
    ledger_purgeable_novolatile_compressed: i64,
    ledger_purgeable_volatile: i64,
    ledger_purgeable_volatile_compressed: i64,
    ledger_tag_network_nonvolatile: i64,
    ledger_tag_network_nonvolatile_compressed: i64,
    later_revisions: [i64; 32],
}

const TASK_VM_INFO: u32 = 22;

extern "C" {
    static mach_task_self_: u32;
    fn task_info(target_task: u32, flavor: u32, task_info_out: *mut i32, task_info_count: *mut u32) -> i32;
}

pub fn sample() -> Option<Sample> {
    let mut info = TaskVmInfo::default();
    let mut count = (std::mem::size_of::<TaskVmInfo>() / std::mem::size_of::<i32>()) as u32;
    let result =
        unsafe { task_info(mach_task_self_, TASK_VM_INFO, &mut info as *mut TaskVmInfo as *mut i32, &mut count) };
    if result != 0 {
        return None;
    }
    Some(Sample {
        footprint: info.phys_footprint,
        kernel_peak: info.ledger_phys_footprint_peak.max(0) as u64,
        internal: info.internal,
        network: (info.ledger_tag_network_nonvolatile + info.ledger_tag_network_nonvolatile_compressed).max(0) as u64,
    })
}

/// The limit this process runs under: footprint plus what is still available.
pub fn limit(available: &Available) -> Option<usize> {
    let available = available()?;
    if available == 0 {
        return None;
    }
    Some(sample()?.footprint as usize + available)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_scale_with_the_limit() {
        let reference = Thresholds::new(None);
        assert_eq!(reference.in_flight, 2 * MEBIBYTE);
        assert_eq!(reference.decrypt_floor, 4 * MEBIBYTE);
        let double = Thresholds::new(Some(30 * MEBIBYTE));
        assert_eq!(double.in_flight, 4 * MEBIBYTE);
        assert_eq!(double.read_floor, 4 * MEBIBYTE);
        assert_eq!(Thresholds::new(Some(0)), reference);
    }

    #[test]
    fn the_footprint_is_readable() {
        let s = sample().expect("task_info");
        assert!(s.footprint > 0 && s.kernel_peak >= s.footprint / 2);
    }
}
