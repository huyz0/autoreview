//! Watches a run of reviewed code and says when to stop it: before it uses up
//! the computer's memory or disk, or fills it with processes. A time limit
//! alone doesn't do: a test can collect 45 GB in less than two minutes, and
//! the system then ends programs of the user.
//!
//! What is left on the computer counts first, as it covers all ways to use it
//! up, such as files in a `/tmp` that is in memory. The run's own processes
//! are looked at less often, as that means reading about all processes.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use autoreview_schema::LimitsConfig;

const GB: u64 = 1 << 30;
const MB: u64 = 1 << 20;
/// More than any build tool starts, on computers with many processors too.
const PROCESSES: usize = 2048;
/// An environment variable with another value in each run. What a run starts
/// inherits it.
const MARK: &str = "AUTOREVIEW_RUN";

/// Why a run was stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Its processes used more than this many bytes together.
    Memory(u64),
    /// It had more processes than this.
    Processes(usize),
    /// No more programs could be started.
    ProcessesLeft,
    /// Little of the computer's memory was left.
    MemoryLeft,
    /// Little of the disk was left that it writes to.
    DiskLeft,
    /// The system killed it, for want of memory if `is_oom`.
    System { is_oom: bool },
}

impl Stop {
    /// Whether the run itself is the reason, and not perhaps another program.
    pub fn is_own_use(self) -> bool {
        matches!(self, Self::Memory(_) | Self::Processes(_))
    }

    /// Whether a test that limits itself might not be stopped. Signal 9 alone
    /// can have any reason.
    pub fn could_be_limited(self) -> bool {
        self != Self::System { is_oom: false }
    }
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Memory(limit) => write!(f, "stopped, as it used more than {} MB of memory (execution.limits.memoryMb)", limit / MB),
            Self::Processes(limit) => write!(f, "stopped, as it had more than {limit} processes (execution.limits.processes)"),
            Self::ProcessesLeft => write!(f, "cut short, as the computer could not start more programs"),
            Self::MemoryLeft => write!(f, "cut short, as the computer was running out of memory"),
            Self::DiskLeft => write!(f, "cut short, as the disk was running full"),
            Self::System { is_oom: true } => write!(f, "killed by the system, as memory ran out"),
            Self::System { is_oom: false } => write!(f, "killed by signal 9, as the system does when memory runs out"),
        }
    }
}

/// What a run may use. Made just before it, as what has to stay free depends on
/// what is there.
#[derive(Debug, Clone, Default)]
pub struct Limits {
    memory_reserve: Option<u64>,
    memory: Option<u64>,
    processes: Option<usize>,
    /// Where the run writes to disk, and how much of that disk has to stay free.
    writes: Vec<(PathBuf, u64)>,
}

impl Limits {
    /// The defaults, where `config` names no others.
    pub fn new(config: &LimitsConfig, writes: Vec<PathBuf>) -> Self {
        let memory = match config.memory_mb {
            Some(limit) => Some(limit.saturating_mul(MB)),
            None => total_memory().map(|total| total / 4 * 3),
        };
        let processes = config.processes.map_or(PROCESSES, |limit| limit as usize);
        Self {
            memory_reserve: left_memory(Path::new("/")).map(Space::reserve),
            memory: memory.filter(|limit| *limit > 0),
            processes: Some(processes).filter(|limit| *limit > 0),
            writes: writes.into_iter().filter_map(|path| fixed_disk_reserve(&path).map(|reserve| (path, reserve))).collect(),
        }
    }

    /// For a linter in an ordinary review. It is seldom at fault, and a large
    /// project can need most of a small computer. So it may use all but the last
    /// memory and disk, unless `config` names a limit.
    pub(super) fn for_linter(config: &LimitsConfig, writes: Vec<PathBuf>) -> Self {
        let half = |space: Space| space.reserve() / 2;
        Self {
            memory_reserve: left_memory(Path::new("/")).map(half),
            memory: config.memory_mb.map(|limit| limit.saturating_mul(MB)).filter(|limit| *limit > 0),
            writes: writes.into_iter().filter_map(|path| disk_space(&path).map(|(_, space)| (path, half(space)))).collect(),
            ..Self::new(config, Vec::new())
        }
    }

    #[cfg(test)]
    pub(super) fn never_enough() -> Self {
        Self { memory_reserve: Some(u64::MAX), ..Default::default() }
    }

    /// Starts `command` and watches it.
    pub(super) fn start(&self, command: &mut Command) -> std::io::Result<(Child, Watch<'_>)> {
        static STARTED: AtomicU64 = AtomicU64::new(0);
        let mark = format!("{}-{}", std::process::id(), STARTED.fetch_add(1, Ordering::Relaxed));
        let child = command.env(MARK, &mark).spawn()?;
        let family = Family { mark: Some(format!("{MARK}={mark}")), ..Family::new(child.id()) };
        Ok((child, self.watch(family)))
    }

    fn watch(&self, family: Family) -> Watch<'_> {
        Watch { limits: self, family, next_family: Instant::now(), oom_kills: oom_kills(Path::new("/")), failures: 0 }
    }

    /// What there is too little of for the run to go on.
    pub(super) fn shortage(&self) -> Option<Stop> {
        let left = self.memory_reserve.and_then(|reserve| Some((left_memory(Path::new("/"))?.left, reserve)));
        if left.is_some_and(|(left, reserve)| left < reserve) {
            return Some(Stop::MemoryLeft);
        }
        self.writes.iter().any(|(path, reserve)| disk_space(path).is_some_and(|(_, space)| space.left < *reserve)).then_some(Stop::DiskLeft)
    }
}

/// How much there is of something, and how much of that is left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Space {
    left: u64,
    total: u64,
}

impl Space {
    /// How much has to stay free. Never more than half of what is there now,
    /// or no run could start on a computer that is nearly full.
    fn reserve(self) -> u64 {
        (self.total / 10).min(2 * GB).min(self.left / 2)
    }
}

/// Looks after one run, from its start.
pub(super) struct Watch<'a> {
    limits: &'a Limits,
    family: Family,
    next_family: Instant,
    oom_kills: Option<u64>,
    /// How often in a row the processes could not be listed, as no program can
    /// be started.
    failures: u32,
}

impl Watch<'_> {
    /// Why the run has to end now, if it has to.
    pub(super) fn look(&mut self) -> Option<Stop> {
        let shortage = self.limits.shortage();
        let now = Instant::now();
        if shortage.is_some() || now < self.next_family {
            return shortage;
        }
        let processes = processes::all();
        self.failures = if processes.is_err() { self.failures + 1 } else { 0 };
        let processes = processes.unwrap_or_default();
        self.family.update(&processes);
        // Once can be chance.
        let stop = if self.failures > 2 { Some(Stop::ProcessesLeft) } else { self.family.over(&processes, self.limits) };
        // At most a twentieth of the time on a computer with many processes, but
        // soon again if it takes long because the run is making them.
        self.next_family = Instant::now() + (now.elapsed() * 20).clamp(processes::INTERVAL, Duration::from_secs(2));
        stop
    }

    /// Why what is left of a run that ended by itself can't stay.
    pub(super) fn look_at_rest(&mut self) -> Option<Stop> {
        let processes = processes::all().unwrap_or_default();
        self.family.update(&processes);
        self.family.over(&processes, self.limits)
    }

    /// Ends all that is left of the run.
    pub(super) fn end(&mut self) {
        // They stand still first. Else what one starts just before its end has
        // no parent that tells where it belongs.
        self.family.update(&processes::all().unwrap_or_default());
        for _ in 0..10 {
            self.family.pause();
            // None is left to stand still, or none was started in the meantime.
            if self.family.known.is_empty() || !self.family.update(&processes::all().unwrap_or_default()) {
                break;
            }
        }
        // What starts while others are ended is found the next time.
        for _ in 0..5 {
            if !self.family.kill() {
                break;
            }
            self.family.update(&processes::all().unwrap_or_default());
        }
    }

    /// What can be the reason that a run failed, whatever it says itself, such as
    /// that a worker is gone or that a file can't be written.
    pub(super) fn outer_cause(&self) -> Option<Stop> {
        // That can have been a process of another program. It costs a result,
        // but shows nothing wrong.
        if oom_kills(Path::new("/")).zip(self.oom_kills).is_some_and(|(now, before)| now > before) {
            return Some(Stop::System { is_oom: true });
        }
        self.limits.shortage()
    }
}

#[derive(Debug)]
struct NoMorePrograms;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Process {
    id: i32,
    parent: i32,
    group: i32,
    /// When it started, to tell it from a later one with the same number.
    started: String,
    /// In bytes, what it shares with others included.
    memory: u64,
    is_dead: bool,
}

/// The processes of a run. One that was seen stays known when its parent ends,
/// after which nothing else would tell that it belongs to the run. So do
/// process groups: what a process started just before its end is still in its
/// group. On Linux, one that was never seen before its parent ended is still
/// known by its environment. This finds what builds and tests do by accident. A
/// program that means to hide still can, unless bubblewrap ends all with it.
struct Family {
    /// The first one, which mostly leads a process group of its own.
    first: i32,
    /// With when they started.
    known: HashMap<i32, String>,
    /// Those that one of the family leads or led.
    groups: HashSet<i32>,
    /// What its environment has.
    mark: Option<String>,
    /// Processes without that, and when they started.
    others: HashMap<i32, String>,
}

impl Family {
    fn new(first: u32) -> Self {
        let first = first as i32;
        Self { first, known: HashMap::new(), groups: HashSet::from([first]), mark: None, others: HashMap::new() }
    }

    /// Takes in what `all`, the processes there are now, says. Whether there is
    /// a new one of the family.
    fn update(&mut self, all: &[Process]) -> bool {
        // They could not be listed. What is known stays so.
        if all.is_empty() {
            return false;
        }
        let alive: HashMap<i32, &Process> = all.iter().filter(|process| !process.is_dead).map(|process| (process.id, process)).collect();
        self.known.retain(|id, started| alive.get(id).is_some_and(|process| process.started == *started));
        // The number of an empty group can be given to another one.
        let in_use: HashSet<i32> = alive.values().map(|process| process.group).chain([self.first]).collect();
        self.groups.retain(|group| in_use.contains(group));
        self.others.retain(|id, started| alive.get(id).is_some_and(|process| process.started == *started));
        let mut marked = HashSet::new();
        if let Some(mark) = &self.mark {
            for (id, process) in &alive {
                if self.known.contains_key(id) || self.others.contains_key(id) {
                    continue;
                }
                match processes::has_in_environment(*id, mark) {
                    Some(true) => drop(marked.insert(*id)),
                    Some(false) => drop(self.others.insert(*id, process.started.clone())),
                    None => {}
                }
            }
        }
        let mut has_new = false;
        loop {
            let is_new = |process: &&&Process| {
                !self.known.contains_key(&process.id)
                    && (process.id == self.first || marked.contains(&process.id) || self.known.contains_key(&process.parent) || self.groups.contains(&process.group))
            };
            let new: Vec<&Process> = alive.values().filter(is_new).copied().collect();
            if new.is_empty() {
                return has_new;
            }
            has_new = true;
            // A group that it only joined can be that of another program.
            self.groups.extend(new.iter().filter(|process| process.group == process.id).map(|process| process.id));
            self.known.extend(new.into_iter().map(|process| (process.id, process.started.clone())));
        }
    }

    fn over(&self, all: &[Process], limits: &Limits) -> Option<Stop> {
        // One that has ended keeps its number until its parent asks for it.
        let is_own_dead = |process: &&Process| process.is_dead && (self.groups.contains(&process.group) || self.known.contains_key(&process.parent));
        let count = self.known.len() + all.iter().filter(is_own_dead).count();
        if let Some(limit) = limits.processes.filter(|limit| count > *limit) {
            return Some(Stop::Processes(limit));
        }
        let limit = limits.memory?;
        let own = || all.iter().filter(|process| self.known.contains_key(&process.id));
        // The first sum counts what processes share once for each. The exact
        // one takes longer.
        let is_over = own().map(|process| process.memory).sum::<u64>() > limit && own().map(processes::exact_memory).sum::<u64>() > limit;
        is_over.then_some(Stop::Memory(limit))
    }

    #[cfg(unix)]
    fn pause(&self) {
        for id in self.known.keys().filter_map(|id| rustix::process::Pid::from_raw(*id)) {
            let _ = rustix::process::kill_process(id, rustix::process::Signal::STOP);
        }
    }

    #[cfg(not(unix))]
    fn pause(&self) {}

    /// Whether there was anything to end.
    #[cfg(unix)]
    fn kill(&self) -> bool {
        // With system calls, as no program can be started when the run has
        // used up all processes.
        let group = rustix::process::Pid::from_raw(self.first).is_some_and(|group| rustix::process::kill_process_group(group, rustix::process::Signal::KILL).is_ok());
        let ids = self.known.keys().filter_map(|id| rustix::process::Pid::from_raw(*id));
        ids.filter(|id| rustix::process::kill_process(*id, rustix::process::Signal::KILL).is_ok()).count() > 0 || group
    }

    /// Processes aren't followed here, but the system can end the first one
    /// with those that it started. A program can be only a launcher, as `cargo`
    /// of rustup is.
    #[cfg(not(unix))]
    fn kill(&self) -> bool {
        let _ = Command::new("taskkill").args(["/T", "/F", "/PID", &self.first.to_string()]).output();
        false
    }
}

#[cfg(target_os = "linux")]
mod processes {
    use super::*;

    pub(super) const INTERVAL: Duration = Duration::from_millis(250);

    pub(super) fn all() -> Result<Vec<Process>, NoMorePrograms> {
        let entries = std::fs::read_dir("/proc").into_iter().flatten().flatten();
        let ids = entries.filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok());
        Ok(ids.filter_map(|id| parse(id, &read(format!("/proc/{id}/stat"))?)).collect())
    }

    /// `stat` is as `12 (name) S 1 12 …`, and the name can hold anything.
    pub(super) fn parse(id: i32, stat: &str) -> Option<Process> {
        let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
        let pages: u64 = fields.get(21)?.parse().ok()?;
        Some(Process {
            id,
            parent: fields.get(1)?.parse().ok()?,
            group: fields.get(2)?.parse().ok()?,
            started: fields.get(19)?.to_string(),
            memory: pages * rustix::param::page_size() as u64,
            is_dead: matches!(fields[0], "Z" | "X"),
        })
    }

    /// `None` if that can't be told: it is another user's, or just starting a
    /// program, when it has no environment for a moment.
    pub(super) fn has_in_environment(id: i32, variable: &str) -> Option<bool> {
        let environment = std::fs::read(format!("/proc/{id}/environ")).ok().filter(|found| !found.is_empty())?;
        Some(environment.split(|byte| *byte == 0).any(|found| found == variable.as_bytes()))
    }

    /// Without files, which the system can drop, and with a share of what
    /// others use too.
    pub(super) fn exact_memory(process: &Process) -> u64 {
        let rollup = read(format!("/proc/{}/smaps_rollup", process.id)).unwrap_or_default();
        let own = |name: &str| number_after(&rollup, name).map(|kb| kb * 1024);
        match own("Pss_Anon:").zip(own("Pss_Shmem:")) {
            Some((private, shared)) => private + shared + own("SwapPss:").unwrap_or(0),
            None => process.memory,
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
mod processes {
    use super::*;

    pub(super) const INTERVAL: Duration = Duration::from_secs(1);

    pub(super) fn all() -> Result<Vec<Process>, NoMorePrograms> {
        match Command::new("ps").args(["-axo", "pid=,ppid=,pgid=,rss=,stat=,lstart="]).output() {
            Ok(output) => Ok(String::from_utf8_lossy(&output.stdout).lines().filter_map(parse).collect()),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Err(NoMorePrograms),
            // A sandbox can forbid it, for example.
            Err(_) => Ok(Vec::new()),
        }
    }

    pub(super) fn parse(line: &str) -> Option<Process> {
        let mut fields = line.split_whitespace();
        let mut number = || fields.next()?.parse::<i64>().ok();
        let (id, parent, group, kilobytes) = (number()?, number()?, number()?, number()?);
        Some(Process {
            id: id as i32,
            parent: parent as i32,
            group: group as i32,
            memory: kilobytes as u64 * 1024,
            is_dead: fields.next()?.starts_with('Z'),
            started: fields.collect::<Vec<_>>().join(" "),
        })
    }

    pub(super) fn has_in_environment(_id: i32, _variable: &str) -> Option<bool> {
        None
    }

    pub(super) fn exact_memory(process: &Process) -> u64 {
        process.memory
    }
}

#[cfg(not(unix))]
mod processes {
    use super::*;

    pub(super) const INTERVAL: Duration = Duration::from_secs(1);

    pub(super) fn all() -> Result<Vec<Process>, NoMorePrograms> {
        Ok(Vec::new())
    }

    pub(super) fn has_in_environment(_id: i32, _variable: &str) -> Option<bool> {
        None
    }

    pub(super) fn exact_memory(process: &Process) -> u64 {
        process.memory
    }
}

/// Not only text: a process can have a name with any bytes.
fn read(path: impl AsRef<Path>) -> Option<String> {
    Some(String::from_utf8_lossy(&std::fs::read(path).ok()?).into_owned())
}

/// The first number after `name` in lines such as `MemTotal:   16 kB`.
fn number_after(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|line| line.strip_prefix(name)?.split_whitespace().next()?.parse().ok())
}

/// The memory of the computer, or of the container if that is less.
fn total_memory() -> Option<u64> {
    if cfg!(target_os = "macos") {
        let output = Command::new("sysctl").args(["-n", "hw.memsize"]).output().ok()?;
        return String::from_utf8_lossy(&output.stdout).trim().parse().ok();
    }
    left_memory(Path::new("/")).map(|space| space.total)
}

/// The least that the computer and each cgroup around autoreview have. Only
/// on Linux: other systems have no such number that is cheap to get. `root`
/// is where `/proc` and `/sys` are.
///
/// Swap doesn't count. A computer that begins to use it for a test is slow
/// already, and `systemd-oomd` ends programs then.
fn left_memory(root: &Path) -> Option<Space> {
    let info = read(root.join("proc/meminfo"))?;
    let kilobytes = |name: &str| number_after(&info, name).map(|kb| kb * 1024);
    let host = Space { left: kilobytes("MemAvailable:")?, total: kilobytes("MemTotal:")? };
    let cgroups = read(root.join("proc/self/cgroup")).unwrap_or_default();
    let spaces = cgroups.lines().flat_map(|line| cgroup_spaces(root, line));
    Some(spaces.fold(host, |least, space| Space { left: least.left.min(space.left), total: least.total.min(space.total) }))
}

/// Where the memory of the cgroup that `line` of `/proc/self/cgroup` names, and
/// of all above it, is described, and whether it is in the old way. In a
/// container, the path can be that on the host, which isn't there; the
/// container's own part is at the top then.
fn memory_cgroups(root: &Path, line: &str) -> (Vec<PathBuf>, bool) {
    let mut parts = line.splitn(3, ':').skip(1);
    let (Some(controllers), Some(path)) = (parts.next(), parts.next()) else { return Default::default() };
    let is_old = controllers.split(',').any(|name| name == "memory");
    if !is_old && !controllers.is_empty() {
        return Default::default();
    }
    let top = root.join(if is_old { "sys/fs/cgroup/memory" } else { "sys/fs/cgroup" });
    (Path::new(path.trim_start_matches('/')).ancestors().map(|dir| top.join(dir)).collect(), is_old)
}

fn cgroup_spaces(root: &Path, line: &str) -> Vec<Space> {
    let (dirs, is_old) = memory_cgroups(root, line);
    let (limit, usage, prefix) = if is_old { ("memory.limit_in_bytes", "memory.usage_in_bytes", "total_") } else { ("memory.max", "memory.current", "") };
    let space = |dir: &PathBuf| {
        let number = |name: &str| read(dir.join(name))?.trim().parse::<u64>().ok();
        // `max`, or a huge number, is no limit.
        let (total, used) = (number(limit)?, number(usage)?);
        let stat = read(dir.join("memory.stat")).unwrap_or_default();
        // The system drops these when it needs memory. `file` would also
        // count files that are only in memory.
        let cache = |name: &str| number_after(&stat, &format!("{prefix}{name} ")).unwrap_or(0);
        // What the system knows about files goes too. The old way only tells the
        // memory of the kernel as a whole, which is mostly that.
        let kernel = if is_old { number("memory.kmem.usage_in_bytes").unwrap_or(0) } else { cache("slab_reclaimable") };
        let dropped = cache("inactive_file") + cache("active_file") + kernel;
        Some(Space { left: total.saturating_sub(used.saturating_sub(dropped)), total })
    };
    dirs.iter().filter_map(space).collect()
}

/// How often the system has killed a process for want of memory: one of
/// autoreview's own cgroup, which runs are in too, or else any.
fn oom_kills(root: &Path) -> Option<u64> {
    let kills = |file: PathBuf| number_after(&read(file)?, "oom_kill ");
    let cgroups = read(root.join("proc/self/cgroup")).unwrap_or_default();
    let own = cgroups.lines().find_map(|line| {
        let (dirs, is_old) = memory_cgroups(root, line);
        dirs.iter().find_map(|dir| kills(dir.join(if is_old { "memory.oom_control" } else { "memory.events" })))
    });
    own.or_else(|| kills(root.join("proc/vmstat")))
}

/// Whether files in `path` are kept in memory.
#[cfg(target_os = "linux")]
pub(super) fn is_in_memory(path: &Path) -> bool {
    const TMPFS: i64 = 0x0102_1994;
    // The type of the field depends on the processor.
    #[allow(clippy::unnecessary_cast)]
    rustix::fs::statfs(path).is_ok_and(|found| found.f_type as i64 == TMPFS)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn is_in_memory(_path: &Path) -> bool {
    false
}

/// How much of the disk with `path` has to stay free for as long as autoreview
/// runs. What one run leaves behind is still there for the next, and each could
/// take half of the rest.
fn fixed_disk_reserve(path: &Path) -> Option<u64> {
    use std::sync::{Mutex, PoisonError};

    /// By the number of the disk.
    static RESERVES: Mutex<Option<HashMap<u64, u64>>> = Mutex::new(None);

    let (disk, space) = disk_space(path)?;
    let mut reserves = RESERVES.lock().unwrap_or_else(PoisonError::into_inner);
    Some(*reserves.get_or_insert_default().entry(disk).or_insert_with(|| space.reserve()))
}

/// The number of the disk with `path`, and its space.
#[cfg(unix)]
fn disk_space(path: &Path) -> Option<(u64, Space)> {
    use std::os::unix::fs::MetadataExt as _;

    let disk = path.metadata().ok()?.dev();
    let found = rustix::fs::statvfs(path).ok()?;
    let space = Space { left: found.f_bavail * found.f_frsize, total: found.f_blocks * found.f_frsize };
    // Some file systems don't tell their size.
    (space.total > 0).then_some((disk, space))
}

#[cfg(not(unix))]
fn disk_space(_path: &Path) -> Option<(u64, Space)> {
    None
}

#[cfg(test)]
mod tests;
