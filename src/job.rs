//! Job objects that bind a child's lifetime and resources to the parent.
#![allow(unsafe_code)]

use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle, RawHandle};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_LIMIT_PROCESS_TIME,
};

use crate::handle::{current_process, owned_from_creation};
use crate::security::SecurityDescriptor;

/// The limits a [`Job`] enforces.
///
/// Built with the setter methods, which can be chained:
///
/// ```
/// # #[cfg(windows)] {
/// use std::time::Duration;
/// use win_custody::JobLimits;
///
/// let limits = JobLimits::new()
///     .kill_on_close(true)
///     .active_processes(1)
///     .process_memory(256 * 1024 * 1024)
///     .job_user_time(Duration::from_secs(30 * 60));
/// assert!(limits.kills_on_close());
/// assert_eq!(limits.active_process_limit(), Some(1));
/// assert_eq!(limits.job_user_time_limit(), Some(Duration::from_secs(1800)));
/// # }
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JobLimits {
    kill_on_close: bool,
    die_on_unhandled_exception: bool,
    active_processes: Option<u32>,
    process_memory: Option<usize>,
    job_memory: Option<usize>,
    process_user_time: Option<Duration>,
    job_user_time: Option<Duration>,
}

impl JobLimits {
    /// No limits at all.
    pub const fn new() -> Self {
        Self {
            kill_on_close: false,
            die_on_unhandled_exception: false,
            active_processes: None,
            process_memory: None,
            job_memory: None,
            process_user_time: None,
            job_user_time: None,
        }
    }

    /// Kill every process in the job when the last handle to the job closes,
    /// including when the owning process is killed.
    #[must_use]
    pub const fn kill_on_close(mut self, enabled: bool) -> Self {
        self.kill_on_close = enabled;
        self
    }

    /// Makes every process in the job behave as if it called
    /// `SetErrorMode(SEM_NOGPFAULTERRORBOX)`. A debugger still gets a chance to
    /// handle an unhandled exception. Without one, the process ends with the
    /// exception code as its exit code instead of waiting behind the Windows
    /// Error Reporting fault dialog.
    #[must_use]
    pub const fn die_on_unhandled_exception(mut self, enabled: bool) -> Self {
        self.die_on_unhandled_exception = enabled;
        self
    }

    /// At most `limit` processes may be active in the job at once. Assigning
    /// or creating one more fails.
    #[must_use]
    pub const fn active_processes(mut self, limit: u32) -> Self {
        self.active_processes = Some(limit);
        self
    }

    /// Each process may commit at most `bytes` of memory.
    #[must_use]
    pub const fn process_memory(mut self, bytes: usize) -> Self {
        self.process_memory = Some(bytes);
        self
    }

    /// All processes in the job together may commit at most `bytes`.
    #[must_use]
    pub const fn job_memory(mut self, bytes: usize) -> Self {
        self.job_memory = Some(bytes);
        self
    }

    /// Each process may run for at most `limit` of user-mode CPU time. Windows
    /// then terminates that process and leaves the others in the job running.
    ///
    /// Only time spent running the process's own code counts: time in the
    /// kernel and time spent waiting do not. Windows checks the limit
    /// periodically, so a process can overrun it slightly before it ends. On
    /// the Windows versions this crate is tested on, the process exits with
    /// `STATUS_QUOTA_EXCEEDED` (`0xC0000044`). Windows counts CPU time in
    /// 100-nanosecond units, and a limit that falls between two of them is
    /// rounded up.
    #[must_use]
    pub const fn process_user_time(mut self, limit: Duration) -> Self {
        self.process_user_time = Some(limit);
        self
    }

    /// All processes in the job together may run for at most `limit` of
    /// user-mode CPU time. Windows then terminates every process in the job.
    ///
    /// As with [`process_user_time`](Self::process_user_time), only user-mode
    /// time counts, Windows checks the limit periodically, the terminated
    /// processes exit with `STATUS_QUOTA_EXCEEDED` on the Windows versions
    /// this crate is tested on, and a limit between two 100-nanosecond units
    /// is rounded up.
    #[must_use]
    pub const fn job_user_time(mut self, limit: Duration) -> Self {
        self.job_user_time = Some(limit);
        self
    }

    /// Whether the job kills its processes when its last handle closes.
    pub const fn kills_on_close(&self) -> bool {
        self.kill_on_close
    }

    /// Whether processes in the job end on an unhandled exception instead of
    /// waiting behind the fault dialog.
    pub const fn dies_on_unhandled_exception(&self) -> bool {
        self.die_on_unhandled_exception
    }

    /// The active-process limit, if one is set.
    pub const fn active_process_limit(&self) -> Option<u32> {
        self.active_processes
    }

    /// The per-process commit limit in bytes, if one is set.
    pub const fn process_memory_limit(&self) -> Option<usize> {
        self.process_memory
    }

    /// The whole-job commit limit in bytes, if one is set.
    pub const fn job_memory_limit(&self) -> Option<usize> {
        self.job_memory
    }

    /// The per-process user-mode CPU time limit, if one is set.
    pub const fn process_user_time_limit(&self) -> Option<Duration> {
        self.process_user_time
    }

    /// The whole-job user-mode CPU time limit, if one is set.
    pub const fn job_user_time_limit(&self) -> Option<Duration> {
        self.job_user_time
    }

    fn validate(&self) -> io::Result<()> {
        if self.active_processes == Some(0)
            || self.process_memory == Some(0)
            || self.job_memory == Some(0)
            || self.process_user_time == Some(Duration::ZERO)
            || self.job_user_time == Some(Duration::ZERO)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a zero job limit would refuse or end every process",
            ));
        }
        if [self.process_user_time, self.job_user_time]
            .into_iter()
            .flatten()
            .any(|limit| ticks(limit).is_none())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a CPU time limit is longer than Windows can count",
            ));
        }
        Ok(())
    }

    fn to_raw(self) -> JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        let mut raw = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let basic = &mut raw.BasicLimitInformation;
        if self.kill_on_close {
            basic.LimitFlags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        }
        if self.die_on_unhandled_exception {
            basic.LimitFlags |= JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        }
        if let Some(limit) = self.active_processes {
            basic.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            basic.ActiveProcessLimit = limit;
        }
        // `validate` has refused a limit too long for an `i64` of ticks.
        if let Some(limit) = self.process_user_time {
            basic.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_TIME;
            basic.PerProcessUserTimeLimit = ticks(limit).unwrap_or(i64::MAX);
        }
        if let Some(limit) = self.job_user_time {
            basic.LimitFlags |= JOB_OBJECT_LIMIT_JOB_TIME;
            basic.PerJobUserTimeLimit = ticks(limit).unwrap_or(i64::MAX);
        }
        if let Some(bytes) = self.process_memory {
            basic.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            raw.ProcessMemoryLimit = bytes;
        }
        if let Some(bytes) = self.job_memory {
            raw.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            raw.JobMemoryLimit = bytes;
        }
        raw
    }

    fn from_raw(raw: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION) -> Self {
        let flags = raw.BasicLimitInformation.LimitFlags;
        Self {
            kill_on_close: flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE != 0,
            die_on_unhandled_exception: flags & JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION != 0,
            active_processes: (flags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS != 0)
                .then_some(raw.BasicLimitInformation.ActiveProcessLimit),
            process_memory: (flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0)
                .then_some(raw.ProcessMemoryLimit),
            job_memory: (flags & JOB_OBJECT_LIMIT_JOB_MEMORY != 0).then_some(raw.JobMemoryLimit),
            process_user_time: (flags & JOB_OBJECT_LIMIT_PROCESS_TIME != 0)
                .then(|| duration(raw.BasicLimitInformation.PerProcessUserTimeLimit)),
            job_user_time: (flags & JOB_OBJECT_LIMIT_JOB_TIME != 0)
                .then(|| duration(raw.BasicLimitInformation.PerJobUserTimeLimit)),
        }
    }
}

/// Windows counts CPU time in 100-nanosecond ticks held in an `i64`. A limit
/// between two ticks is rounded up, so no nonzero limit becomes zero.
fn ticks(limit: Duration) -> Option<i64> {
    i64::try_from(limit.as_nanos().div_ceil(100)).ok()
}

fn duration(ticks: i64) -> Duration {
    const TICKS_PER_SECOND: u64 = 10_000_000;
    let ticks = u64::try_from(ticks).unwrap_or(0);
    // The remainder is below ten million, so it and its nanoseconds fit a u32.
    let subsecond = (ticks % TICKS_PER_SECOND) as u32;
    Duration::new(ticks / TICKS_PER_SECOND, subsecond * 100)
}

/// An anonymous job object whose limits are in force before the first
/// process can join it.
#[derive(Debug)]
pub struct Job(OwnedHandle);

impl Job {
    /// Creates a job with `limits` and the creator's default security.
    pub fn create(limits: &JobLimits) -> io::Result<Self> {
        Self::create_inner(limits, None)
    }

    /// Creates a job with `limits`, protected by `descriptor`.
    pub fn create_with_security(
        limits: &JobLimits,
        descriptor: &SecurityDescriptor,
    ) -> io::Result<Self> {
        Self::create_inner(limits, Some(descriptor))
    }

    fn create_inner(
        limits: &JobLimits,
        descriptor: Option<&SecurityDescriptor>,
    ) -> io::Result<Self> {
        limits.validate()?;
        let attributes = descriptor.map(|descriptor| descriptor.attributes(false));
        let attributes_pointer = attributes
            .as_ref()
            .map_or(null(), |attributes| attributes.as_ptr());
        // SAFETY: the attribute block, when present, and the descriptor it
        // points at outlive the call; no name is passed.
        let handle = unsafe { CreateJobObjectW(attributes_pointer, null()) };
        let job = Self(owned_from_creation(handle)?);
        let raw = limits.to_raw();
        // SAFETY: the job handle is live; the buffer pointer and length
        // describe exactly the local limit structure.
        let set = unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectExtendedLimitInformation,
                (&raw as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if set == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    /// Assigns `process` to the job. The handle needs `PROCESS_SET_QUOTA`
    /// and `PROCESS_TERMINATE`, which a process this one created has.
    ///
    /// Until this returns, the process is outside the job. For a child you
    /// are about to create, use [`Launch::spawn_in_job`](crate::Launch::spawn_in_job)
    /// or [`Launch::spawn_suspended_in_job`](crate::Launch::spawn_suspended_in_job),
    /// which create it inside the job; a child created first and assigned
    /// afterwards outlives a kill-on-close job if this process is killed
    /// between the two steps.
    pub fn assign(&self, process: &impl AsHandle) -> io::Result<()> {
        let process = process.as_handle().as_raw_handle();
        // SAFETY: both handles are live for the call.
        if unsafe { AssignProcessToJobObject(self.raw(), process) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Puts the calling process in the job and keeps the job handle open for
    /// the rest of its life. With [`JobLimits::kill_on_close`], every
    /// descendant then dies with this process, however it ends.
    pub fn assign_current_process(self) -> io::Result<()> {
        // SAFETY: the job handle is live; GetCurrentProcess returns a valid
        // pseudo-handle that does not need to be closed.
        if unsafe { AssignProcessToJobObject(self.raw(), current_process()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // The handle must outlive every process in the job, and this process
        // is one of them, so it is deliberately never closed.
        std::mem::forget(self);
        Ok(())
    }

    /// Terminates every process in the job with `exit_code`.
    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
        // SAFETY: the handle is live; the call takes no pointers.
        if unsafe { TerminateJobObject(self.raw(), exit_code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Reads the limits back from the kernel.
    pub fn limits(&self) -> io::Result<JobLimits> {
        let mut raw = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // SAFETY: the handle is live; the buffer pointer and length describe
        // exactly the local limit structure and the returned-length pointer is
        // null, which the API permits.
        let queried = unsafe {
            QueryInformationJobObject(
                self.raw(),
                JobObjectExtendedLimitInformation,
                (&mut raw as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                null_mut(),
            )
        };
        if queried == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(JobLimits::from_raw(&raw))
    }

    fn raw(&self) -> RawHandle {
        self.0.as_raw_handle()
    }
}

impl AsHandle for Job {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl AsRawHandle for Job {
    fn as_raw_handle(&self) -> RawHandle {
        self.raw()
    }
}

impl From<Job> for OwnedHandle {
    fn from(job: Job) -> Self {
        job.0
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{duration, ticks, Job, JobLimits};

    #[test]
    fn limits_read_back_as_they_were_set() {
        let limits = JobLimits::new()
            .kill_on_close(true)
            .die_on_unhandled_exception(true)
            .active_processes(1)
            .process_memory(256 * 1024 * 1024)
            .job_memory(512 * 1024 * 1024)
            .process_user_time(Duration::from_secs(90))
            .job_user_time(Duration::from_millis(1500));
        let job = Job::create(&limits).unwrap();
        assert_eq!(job.limits().unwrap(), limits);
    }

    #[test]
    fn a_cpu_time_limit_between_two_ticks_reads_back_rounded_up() {
        let job = Job::create(&JobLimits::new().job_user_time(Duration::from_nanos(150))).unwrap();
        assert_eq!(
            job.limits().unwrap().job_user_time_limit(),
            Some(Duration::from_nanos(200))
        );
    }

    #[test]
    fn cpu_time_converts_to_whole_ticks_and_back() {
        assert_eq!(ticks(Duration::from_nanos(1)), Some(1));
        assert_eq!(ticks(Duration::from_nanos(100)), Some(1));
        assert_eq!(ticks(Duration::from_nanos(101)), Some(2));
        assert_eq!(ticks(Duration::from_secs(30 * 60)), Some(18_000_000_000));
        assert_eq!(ticks(Duration::MAX), None);
        assert_eq!(duration(15_000_001), Duration::new(1, 500_000_100));
        let longest = duration(i64::MAX);
        assert_eq!(longest, Duration::new(922_337_203_685, 477_580_700));
        assert_eq!(ticks(longest), Some(i64::MAX));
        assert_eq!(ticks(longest + Duration::from_nanos(1)), None);
    }

    #[test]
    fn an_empty_limit_set_reads_back_empty() {
        let job = Job::create(&JobLimits::new()).unwrap();
        assert_eq!(job.limits().unwrap(), JobLimits::new());
    }

    #[test]
    fn zero_limits_are_refused_before_the_job_exists() {
        for limits in [
            JobLimits::new().active_processes(0),
            JobLimits::new().process_memory(0),
            JobLimits::new().job_memory(0),
            JobLimits::new().process_user_time(Duration::ZERO),
            JobLimits::new().job_user_time(Duration::ZERO),
        ] {
            let error = Job::create(&limits).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn cpu_time_limits_windows_cannot_count_are_refused() {
        for limits in [
            JobLimits::new().process_user_time(Duration::MAX),
            JobLimits::new().job_user_time(Duration::MAX),
        ] {
            let error = Job::create(&limits).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }
    }
}
