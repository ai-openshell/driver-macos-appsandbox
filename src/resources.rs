// SPDX-License-Identifier: Apache-2.0
//! Native rlimits and explicitly sampled account-wide watchdog budgets.
use serde::{Deserialize, Serialize};

/// Native watchdog guarantees, separate from portable hard limits.
pub fn capabilities() -> openshell_core::proto::compute::v1::ResourceCapabilities {
    use openshell_core::proto::compute::v1::{
        CpuResourceCapabilities, MemoryResourceCapabilities, ResourceCapabilities,
    };
    use openshell_core::proto::sandbox::v1::{
        ResourceEnforcement, ResourceEnforcementKind, ResourceEnforcementScope,
        SampledResourceBudgetCapabilities,
    };
    let unsupported = Some(ResourceEnforcement {
        kind: ResourceEnforcementKind::Unsupported as i32,
        scope: ResourceEnforcementScope::SandboxAccount as i32,
    });
    ResourceCapabilities {
        cpu: Some(CpuResourceCapabilities {
            limit_supported: false,
            limit_enforcement: unsupported,
            request_enforcement: unsupported,
        }),
        memory: Some(MemoryResourceCapabilities {
            limit_supported: false,
            limit_enforcement: unsupported,
            request_enforcement: unsupported,
        }),
        sampled_budget: Some(SampledResourceBudgetCapabilities {
            cpu_time_supported: true,
            resident_bytes_supported: true,
            scope: ResourceEnforcementScope::SandboxAccount as i32,
            sampling_interval: Some(prost_types::Duration {
                seconds: 0,
                nanos: 100_000_000,
            }),
            terminate_on_excess: true,
            cpu_time_resolution: Some(prost_types::Duration {
                seconds: 0,
                nanos: 1_000_000,
            }),
            per_process_cpu_limit: true,
        }),
        ..Default::default()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeLimits {
    pub max_processes: Option<u32>,
    pub max_resident_bytes: Option<u64>,
    pub max_cpu_time_millis: Option<u64>,
    pub max_open_files: Option<u32>,
}

#[cfg(target_os = "macos")]
pub fn configure(command: &mut std::process::Command, limits: &NativeLimits) {
    use std::os::unix::process::CommandExt as _;
    let mut values = Vec::new();
    if let Some(n) = limits.max_processes {
        values.push((libc::RLIMIT_NPROC, u64::from(n)));
    }
    if let Some(n) = limits.max_open_files {
        values.push((libc::RLIMIT_NOFILE, u64::from(n)));
    }
    if let Some(n) = limits.max_cpu_time_millis {
        values.push((libc::RLIMIT_CPU, n.div_ceil(1000)));
    }
    // SAFETY: the post-fork closure only invokes setrlimit with owned scalar
    // storage and returns an OS error. No allocation, locks or logging occur.
    unsafe {
        command.pre_exec(move || {
            for (kind, n) in &values {
                let limit = libc::rlimit {
                    rlim_cur: *n,
                    rlim_max: *n,
                };
                if libc::setrlimit(*kind, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

#[cfg(all(target_os = "macos", feature = "runtime"))]
unsafe extern "C" {
    fn native_cpu_timebase(numer: *mut u32, denom: *mut u32) -> i32;
    fn native_process_zombie(pid: i32, uid: u32) -> i32;
}

#[cfg(all(target_os = "macos", feature = "runtime"))]
#[derive(Clone, Copy)]
struct CpuTimebase {
    numer: u32,
    denom: u32,
}

#[cfg(all(target_os = "macos", feature = "runtime"))]
impl CpuTimebase {
    fn new(numer: u32, denom: u32) -> Result<Self, String> {
        if numer == 0 || denom == 0 {
            return Err("native CPU timebase is invalid".into());
        }
        Ok(Self { numer, denom })
    }

    fn read() -> Result<Self, String> {
        let (mut numer, mut denom) = (0, 0);
        // SAFETY: the public SDK wrapper writes these two complete scalars.
        if unsafe { native_cpu_timebase(&mut numer, &mut denom) } != 0 {
            return Err("native CPU timebase is unavailable".into());
        }
        Self::new(numer, denom)
    }

    fn nanos(self, user: u64, system: u64) -> Result<u64, String> {
        // PROC_PIDTASKINFO exposes Mach absolute-time ticks, not nanoseconds:
        // xnu/osfmk/kern/bsd_kern.c: fill_taskprocinfo uses recount_times_mach.
        // Widen before addition/multiplication so large valid totals cannot wrap.
        let nanos = (u128::from(user) + u128::from(system)) * u128::from(self.numer)
            / u128::from(self.denom);
        u64::try_from(nanos).map_err(|_| "native CPU time counter overflow".into())
    }
}

#[cfg(all(target_os = "macos", feature = "runtime"))]
#[derive(Default)]
struct Accounting {
    previous: std::collections::BTreeMap<(i32, u64, u64), u64>,
    cpu_nanos: u64,
}

#[cfg(all(target_os = "macos", feature = "runtime"))]
impl Accounting {
    fn observe(&mut self, records: Vec<UsageRecord>, limits: &NativeLimits) -> Result<(), String> {
        let count = records.len();
        let mut resident = 0u64;
        let mut current = std::collections::BTreeMap::new();
        for (identity, cpu, rss) in records {
            let previous = self.previous.get(&identity).copied().unwrap_or(0);
            self.cpu_nanos = self.cpu_nanos.saturating_add(cpu.saturating_sub(previous));
            resident = resident.saturating_add(rss);
            current.insert(identity, cpu);
        }
        self.previous = current;
        if limits.max_processes.is_some_and(|n| count > n as usize)
            || limits.max_resident_bytes.is_some_and(|n| resident > n)
            || limits
                .max_cpu_time_millis
                .is_some_and(|n| self.cpu_nanos / 1_000_000 > n)
        {
            return Err("native account exceeded its sampled resource budget".into());
        }
        Ok(())
    }
}

#[cfg(all(target_os = "macos", feature = "runtime"))]
pub async fn watch(uid: crate::uid::DedicatedUid, limits: NativeLimits) -> Result<(), String> {
    if limits.max_processes.is_none()
        && limits.max_resident_bytes.is_none()
        && limits.max_cpu_time_millis.is_none()
    {
        std::future::pending::<()>().await;
    }
    let timebase = CpuTimebase::read()?;
    let mut accounting = Accounting::default();
    loop {
        let records = tokio::task::spawn_blocking(move || sample(uid, timebase))
            .await
            .map_err(|_| "native resource inspector failed")??;
        accounting.observe(records, &limits)?;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[cfg(all(target_os = "macos", feature = "runtime"))]
type UsageRecord = ((i32, u64, u64), u64, u64);

#[cfg(all(target_os = "macos", feature = "runtime"))]
fn sample(
    uid: crate::uid::DedicatedUid,
    timebase: CpuTimebase,
) -> Result<Vec<UsageRecord>, String> {
    let mut pids = vec![0i32; 8192];
    let bytes = (pids.len() * std::mem::size_of::<i32>()) as i32;
    // SAFETY: bounded writable PID array, public libproc selector and exact bytes.
    let received = unsafe { libc::proc_listpids(4, uid.get(), pids.as_mut_ptr().cast(), bytes) };
    if received <= 0 || received >= bytes {
        return Err("native resource inventory is incomplete".into());
    }
    let mut records = Vec::new();
    for pid in pids
        .into_iter()
        .take(received as usize / std::mem::size_of::<i32>())
    {
        if pid <= 0 || pid == std::process::id() as i32 {
            continue;
        }
        let before = match crate::uid::inspect_process(pid) {
            Ok(v) => v,
            Err(_) => {
                if process_gone(pid) || process_is_zombie(pid, uid.get()) {
                    continue;
                }
                return Err("native resource identity is unavailable".into());
            }
        };
        if before.real_uid != uid.get()
            || before.effective_uid != uid.get()
            || before.saved_uid != uid.get()
        {
            return Err("native resource identity changed".into());
        }
        let mut value = std::mem::MaybeUninit::<libc::proc_taskinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_taskinfo>() as i32;
        // SAFETY: exact aligned public ABI storage, read only after a complete reply.
        let received = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTASKINFO,
                0,
                value.as_mut_ptr().cast(),
                size,
            )
        };
        if received != size {
            if process_gone(pid) {
                continue;
            }
            if process_is_zombie(pid, uid.get()) {
                records.push((
                    (
                        pid,
                        before.start_time_seconds,
                        before.start_time_microseconds,
                    ),
                    0,
                    0,
                ));
                continue;
            }
            return Err("native resource counters are unavailable".into());
        }
        if crate::uid::inspect_process(pid).ok().as_ref() != Some(&before) {
            continue;
        }
        // SAFETY: libproc returned the complete task record.
        let value = unsafe { value.assume_init() };
        records.push((
            (
                pid,
                before.start_time_seconds,
                before.start_time_microseconds,
            ),
            timebase.nanos(value.pti_total_user, value.pti_total_system)?,
            value.pti_resident_size,
        ));
    }
    Ok(records)
}

#[cfg(all(test, target_os = "macos", feature = "runtime"))]
mod tests {
    use super::*;
    #[test]
    fn cpu_accounting_converts_mach_ticks_without_truncation_or_wrap() -> Result<(), String> {
        // 24 MHz Apple silicon clock: 24 million ticks are one second.
        let arm = CpuTimebase::new(125, 3)?;
        assert_eq!(arm.nanos(18_000_000, 6_000_000)?, 1_000_000_000);
        assert_eq!(arm.nanos(1, 0)?, 41);
        let intel = CpuTimebase::new(1, 1)?;
        assert_eq!(intel.nanos(750_000_000, 250_000_000)?, 1_000_000_000);
        assert!(arm.nanos(u64::MAX, u64::MAX).is_err());
        assert!(CpuTimebase::new(0, 1).is_err());
        assert!(CpuTimebase::new(1, 0).is_err());
        CpuTimebase::read()?;
        let mut account = Accounting::default();
        let limits = NativeLimits {
            max_cpu_time_millis: Some(250),
            ..Default::default()
        };
        account.observe(vec![((1, 1, 0), arm.nanos(4_800_000, 0)?, 0)], &limits)?;
        assert!(
            account
                .observe(vec![((1, 1, 0), arm.nanos(7_200_000, 0)?, 0)], &limits)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn exited_zombies_are_distinguished_from_live_unavailable_processes()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut child = std::process::Command::new("/usr/bin/true").spawn()?;
        let pid = i32::try_from(child.id())?;
        // SAFETY: getuid only reads the current process's scalar real UID.
        let uid = unsafe { libc::getuid() };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let observed = loop {
            if process_is_zombie(pid, uid) {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        let live_is_zombie = process_is_zombie(std::process::id() as i32, uid);
        let wrong_uid_is_zombie = process_is_zombie(pid, uid.saturating_add(1));
        child.wait()?;
        assert!(observed, "unreaped child was not recognized as a zombie");
        assert!(!live_is_zombie);
        assert!(!wrong_uid_is_zombie);
        Ok(())
    }

    #[test]
    fn cpu_accounting_retains_exited_work_and_separates_pid_reuse() {
        let mut account = Accounting::default();
        let limits = NativeLimits {
            max_cpu_time_millis: Some(10),
            ..Default::default()
        };
        assert!(
            account
                .observe(vec![((1, 1, 0), 6_000_000, 0)], &limits)
                .is_ok()
        );
        assert!(account.observe(vec![], &limits).is_ok());
        assert!(
            account
                .observe(vec![((1, 2, 0), 5_000_000, 0)], &limits)
                .is_err()
        );
    }
    #[test]
    fn kernel_file_limit_is_inherited_by_child() -> Result<(), Box<dyn std::error::Error>> {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "ulimit -n"]);
        configure(
            &mut command,
            &NativeLimits {
                max_open_files: Some(64),
                ..Default::default()
            },
        );
        let output = command.output()?;
        assert!(output.status.success());
        assert_eq!(output.stdout, b"64\n");
        Ok(())
    }
}

#[cfg(all(target_os = "macos", feature = "runtime"))]
fn process_gone(pid: i32) -> bool {
    // SAFETY: signal zero checks existence and permissions without delivering a signal.
    unsafe {
        libc::kill(pid, 0) < 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
}

#[cfg(all(target_os = "macos", feature = "runtime"))]
fn process_is_zombie(pid: i32, uid: u32) -> bool {
    // SAFETY: the SDK wrapper only observes this PID and validates all user IDs.
    unsafe { native_process_zombie(pid, uid) == 1 }
}
