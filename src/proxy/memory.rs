//! The process's memory, as jetsam counts it, and the thresholds derived from its limit.

use std::sync::Arc;
use std::time::Duration;

pub const MEBIBYTE: usize = 1 << 20;
/// The default thresholds are set against the 15 MiB limit measured on an iPhone 16
/// running iOS 27.3; a device with another limit gets every threshold scaled by the
/// same ratio.
pub const REFERENCE_LIMIT: usize = 15 * MEBIBYTE;
/// Connections decrypted at once under the reference limit. 48 connections peaked at 11.8
/// to 13.4 MiB while each sent 1 MiB over HTTP/1.1, and at 13.1 with four HTTP/2 downloads
/// each, 6 MiB of headroom left once those ran. With 64, the same downloads left 2 MiB,
/// where every read waits (iPhone 16, iOS 27.3).
const REFERENCE_DECRYPTS: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thresholds {
    /// The footprint at which jetsam ends the process.
    pub limit: usize,
    /// Bytes connections may hold in memory at once (the byte budget).
    pub in_flight: usize,
    /// Below this much headroom a new connection waits before it is decrypted, and is
    /// passed through if memory does not come back meanwhile.
    pub decrypt_floor: usize,
    /// Below this much headroom each read waits for memory to come back, up to
    /// `HEADROOM_HOLD`.
    pub read_floor: usize,
    /// Connections decrypted at once.
    pub max_decrypts: usize,
}

impl Thresholds {
    /// None or zero falls back to the reference limit.
    pub fn new(limit: Option<usize>) -> Thresholds {
        let limit = limit.filter(|l| *l > 0).unwrap_or(REFERENCE_LIMIT);
        let ratio = limit as f64 / REFERENCE_LIMIT as f64;
        let scaled = |mib: usize| ((mib * MEBIBYTE) as f64 * ratio).round() as usize;
        Thresholds {
            limit,
            in_flight: scaled(2),
            decrypt_floor: scaled(4),
            read_floor: scaled(2),
            max_decrypts: ((REFERENCE_DECRYPTS as f64 * ratio).round() as usize).max(1),
        }
    }

    /// The host's explicit values, each in place of the scaled one.
    pub fn overridden(mut self, overrides: &Overrides) -> Thresholds {
        let pick = |value: Option<usize>, default: usize| value.unwrap_or(default);
        self.in_flight = pick(overrides.in_flight, self.in_flight);
        self.decrypt_floor = pick(overrides.decrypt_floor, self.decrypt_floor);
        self.read_floor = pick(overrides.read_floor, self.read_floor);
        self.max_decrypts = pick(overrides.max_decrypts, self.max_decrypts);
        self
    }
}

/// Thresholds the host sets outright, for a process whose memory is not limited the way
/// an iOS extension's is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Overrides {
    pub in_flight: Option<usize>,
    pub decrypt_floor: Option<usize>,
    pub read_floor: Option<usize>,
    pub max_decrypts: Option<usize>,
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

/// Headroom under a limit the host chose, where the system enforces none (macOS): the
/// limit minus the footprint now.
pub fn available_under(limit: usize) -> Available {
    Arc::new(move || Some(limit.saturating_sub(sample()?.footprint as usize)))
}

/// How often a paused connection looks at the headroom again.
pub const HEADROOM_POLL: Duration = Duration::from_millis(50);
/// The longest a read waits for headroom. What is on its way through is gone by then; what
/// the open connections themselves hold is not, and reads that waited for that would stop
/// every connection for good.
pub const HEADROOM_HOLD: Duration = Duration::from_millis(250);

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
        assert_eq!(reference.max_decrypts, 48);
        let double = Thresholds::new(Some(30 * MEBIBYTE));
        assert_eq!(double.in_flight, 4 * MEBIBYTE);
        assert_eq!(double.read_floor, 4 * MEBIBYTE);
        assert_eq!(double.max_decrypts, 96);
        assert_eq!(Thresholds::new(Some(MEBIBYTE)).max_decrypts, 3);
        assert_eq!(Thresholds::new(Some(0)), reference);
    }

    #[test]
    fn explicit_values_replace_the_scaled_ones() {
        let overrides = Overrides { max_decrypts: Some(500), read_floor: Some(32 * MEBIBYTE), ..Overrides::default() };
        let t = Thresholds::new(Some(256 * MEBIBYTE)).overridden(&overrides);
        assert_eq!((t.max_decrypts, t.read_floor), (500, 32 * MEBIBYTE));
        assert_eq!(t.decrypt_floor, Thresholds::new(Some(256 * MEBIBYTE)).decrypt_floor);
    }

    #[test]
    fn a_chosen_limit_gives_headroom_below_it() {
        // Other tests allocate meanwhile, so the footprint moves between the samples.
        let footprint = sample().unwrap().footprint as usize;
        let available = available_under(footprint + 100 * MEBIBYTE)().unwrap();
        assert!(available.abs_diff(100 * MEBIBYTE) < 30 * MEBIBYTE, "{available}");
        assert_eq!(available_under(0)(), Some(0));
    }

    #[test]
    fn the_footprint_is_readable() {
        let s = sample().expect("task_info");
        assert!(s.footprint > 0 && s.kernel_peak >= s.footprint / 2);
    }
}
