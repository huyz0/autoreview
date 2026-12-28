use super::*;

/// A made-up `/proc` and `/sys` with a computer of 16 GB, 10 of them free.
fn computer(cgroup: &str, files: &[(&str, &str)]) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let write = |path: &str, text: &str| {
        let path = root.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write("proc/meminfo", "MemTotal:       16777216 kB\nMemFree:         1000 kB\nMemAvailable:   10485760 kB\nSwapFree: 99999999 kB\n");
    write("proc/self/cgroup", cgroup);
    files.iter().for_each(|(path, text)| write(&format!("sys/fs/cgroup/{path}"), text));
    root
}

#[test]
fn the_tightest_limit_counts() {
    let gb = |count: u64| (count * GB).to_string();
    let stat = format!("anon 5\nfile {}\nshmem {}\ninactive_file {}\nactive_file {}\nslab_reclaimable {}\n", 4 * GB, 2 * GB, GB, GB / 2, GB / 2);
    let old = format!("inactive_file 0\nactive_file 0\ntotal_shmem {}\ntotal_inactive_file {}\ntotal_active_file 0\n", GB, GB);
    let v2 = "0::/user.slice/app.scope\n";
    let v1 = "5:cpu:/a\n4:memory:/docker/x\n0::/\n";
    for (cgroup, files, left, total) in [
        (v2, vec![], 10, 16),
        ("", vec![], 10, 16),
        (v2, vec![("user.slice/app.scope/memory.max", "max".to_string()), ("user.slice/app.scope/memory.current", gb(3))], 10, 16),
        // Page cache can go, files in memory can't.
        (v2, vec![("user.slice/app.scope/memory.max", gb(8)), ("user.slice/app.scope/memory.current", gb(7)), ("user.slice/app.scope/memory.stat", stat.clone())], 3, 8),
        // One above it.
        (v2, vec![("user.slice/memory.max", gb(6)), ("user.slice/memory.current", gb(2))], 4, 6),
        // More than the limit, for a moment.
        (v2, vec![("user.slice/memory.max", gb(6)), ("user.slice/memory.current", gb(7))], 0, 6),
        (v1, vec![("memory/docker/x/memory.limit_in_bytes", gb(4)), ("memory/docker/x/memory.usage_in_bytes", gb(3)), ("memory/docker/x/memory.stat", old)], 2, 4),
        (v1, vec![("memory/docker/x/memory.limit_in_bytes", "9223372036854771712".into()), ("memory/docker/x/memory.usage_in_bytes", gb(3))], 10, 16),
        (v1, vec![("memory/memory.limit_in_bytes", gb(8)), ("memory/memory.usage_in_bytes", gb(5)), ("memory/memory.kmem.usage_in_bytes", gb(2))], 5, 8),
        // In the container, only its own part is there.
        (v1, vec![("memory/memory.limit_in_bytes", gb(2)), ("memory/memory.usage_in_bytes", gb(1))], 1, 2),
        // Not one for memory.
        (v1, vec![("cpu/a/memory.limit_in_bytes", gb(1)), ("cpu/a/memory.usage_in_bytes", gb(1))], 10, 16),
    ] {
        let files: Vec<_> = files.iter().map(|(path, text)| (*path, text.as_str())).collect();
        let root = computer(cgroup, &files);
        assert_eq!(left_memory(root.path()), Some(Space { left: left * GB, total: total * GB }), "{cgroup:?} {files:?}");
    }
    assert_eq!(left_memory(tempfile::tempdir().unwrap().path()), None);
}

#[test]
fn kills_in_the_own_cgroup_count() {
    for (cgroup, files, kills) in [
        ("0::/a/b\n", vec![("a/b/memory.events", "low 0\noom 9\noom_kill 2\n"), ("a/memory.events", "oom_kill 5\n")], Some(2)),
        ("0::/host/x\n", vec![("memory.events", "oom_kill 3\n")], Some(3)),
        ("4:memory:/a\n0::/\n", vec![("memory/a/memory.oom_control", "oom_kill_disable 0\nunder_oom 0\noom_kill 4\n")], Some(4)),
        ("0::/\n", vec![], Some(7)),
    ] {
        let root = computer(cgroup, &files);
        std::fs::write(root.path().join("proc/vmstat"), "nr_free 1\noom_kill 7\n").unwrap();
        assert_eq!(oom_kills(root.path()), kills, "{cgroup:?}");
    }
    assert_eq!(oom_kills(tempfile::tempdir().unwrap().path()), None);
}

#[test]
fn what_stays_free_depends_on_what_there_is() {
    let reserve = |left, total| Space { left, total }.reserve();
    assert_eq!(reserve(60 * GB, 64 * GB), 2 * GB);
    assert_eq!(reserve(7 * GB, 10 * GB), GB);
    assert_eq!(reserve(GB, 64 * GB), GB / 2);
    assert_eq!(reserve(0, 64 * GB), 0);
}

fn process(id: i32, parent: i32, group: i32) -> Process {
    Process { id, parent, group, started: id.to_string(), memory: MB, is_dead: false }
}

fn known(family: &Family) -> Vec<i32> {
    let mut known: Vec<_> = family.known.keys().copied().collect();
    known.sort();
    known
}

#[test]
fn a_family_keeps_those_that_leave() {
    let mut family = Family::new(10);
    // 5 is autoreview, 13 a grandchild with a group of its own, 14 one whose
    // parent is gone.
    let others = [process(1, 0, 1), process(5, 1, 5), process(6, 5, 5), process(99, 1, 99)];
    let first = [process(13, 12, 13), process(10, 5, 10), process(12, 10, 10), process(14, 1, 10)];
    family.update(&[&others[..], &first[..]].concat());
    assert_eq!(known(&family), [10, 12, 13, 14]);
    // 13 is an orphan now and has a child. 12 is another process.
    let later = [process(13, 1, 13), process(15, 13, 15), Process { started: "later".into(), ..process(12, 1, 12) }];
    family.update(&[&others[..], &later[..]].concat());
    assert_eq!(known(&family), [13, 15]);
    // One that 15 started just before its end, and one with its own group.
    family.update(&[&others[..], &[process(13, 1, 13), process(16, 1, 15), process(17, 16, 17)]].concat());
    assert_eq!(known(&family), [13, 16, 17]);
    // They could not be listed.
    assert!(!family.update(&[]));
    assert_eq!(known(&family), [13, 16, 17]);
    // 15 is a group of another program by now, and 13 has joined that of 99.
    family.update(&[&others[..], &[process(13, 1, 99), process(17, 1, 17)]].concat());
    assert_eq!(known(&family), [13, 17]);
    family.update(&[&others[..], &[process(13, 1, 99), process(15, 1, 15)]].concat());
    assert_eq!(known(&family), [13]);
    family.update(&[&others[..], &[Process { is_dead: true, ..process(13, 1, 99) }]].concat());
    family.update(&others);
    assert!(known(&family).is_empty());
}

#[test]
fn a_family_can_be_too_large() {
    let dead = |id, parent, group| Process { is_dead: true, ..process(id, parent, group) };
    // Two that live, and two that have ended.
    let all = [process(1, 0, 1), process(10, 1, 10), process(11, 10, 10), dead(12, 1, 10), dead(13, 11, 13), dead(14, 1, 1)];
    let mut family = Family::new(10);
    family.update(&all);
    let over = |memory, processes| family.over(&all, &Limits { memory, processes, ..Default::default() });
    assert_eq!((over(None, None), over(None, Some(4)), over(None, Some(3))), (None, None, Some(Stop::Processes(3))));
    assert_eq!(over(Some(2 * MB), None), None);
}

#[test]
fn defaults_apply_where_nothing_is_set() {
    let limits = |memory_mb, processes| Limits::new(&LimitsConfig { memory_mb, processes }, Vec::new());
    assert_eq!((limits(Some(100), Some(7)).memory, limits(Some(100), Some(7)).processes), (Some(100 * MB), Some(7)));
    assert_eq!((limits(Some(0), Some(0)).memory, limits(Some(0), Some(0)).processes), (None, None));
    let default = limits(None, None);
    assert_eq!(default.processes, Some(PROCESSES));
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        assert!(default.memory.unwrap() > 512 * MB);
    }
}

#[cfg(unix)]
#[test]
fn a_linter_gets_more() {
    let here = std::env::temp_dir();
    let run = Limits::new(&LimitsConfig::default(), vec![here.clone(), "/no/such/place".into()]);
    let linter = Limits::for_linter(&LimitsConfig::default(), vec![here]);
    assert_eq!((run.writes.len(), linter.writes.len()), (1, 1));
    // Half of it, but the space changes while tests run.
    assert!(linter.writes[0].1 < run.writes[0].1 && linter.memory_reserve < run.memory_reserve.or(Some(1)));
    assert_eq!((linter.memory, linter.processes), (None, Some(PROCESSES)));
    let config = LimitsConfig { memory_mb: Some(7), processes: Some(0) };
    let linter = Limits::for_linter(&config, Vec::new());
    assert_eq!((linter.memory, linter.processes), (Some(7 * MB), None));
}

#[cfg(unix)]
#[test]
fn a_shortage_is_told() {
    let here = std::env::temp_dir();
    let mut limits = Limits { writes: vec![(here.clone(), 1), ("/no/such/place".into(), 1)], ..Default::default() };
    assert_eq!(limits.shortage(), None);
    limits.writes[1].0 = here;
    limits.writes[1].1 = u64::MAX;
    assert_eq!(limits.shortage(), Some(Stop::DiskLeft));
    limits.writes.clear();
    limits.memory_reserve = Some(u64::MAX);
    // Other systems don't tell how much is left.
    assert_eq!(limits.shortage(), cfg!(target_os = "linux").then_some(Stop::MemoryLeft));
}

#[cfg(target_os = "linux")]
#[test]
fn a_process_can_have_any_name() {
    let rest = " S 7 8 9 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 4711 9000 25 18446744073709551615";
    let parsed = processes::parse(6, &format!("6 (a) S 1 (b\n){rest}")).unwrap();
    let memory = 25 * rustix::param::page_size() as u64;
    assert_eq!(parsed, Process { id: 6, parent: 7, group: 8, started: "4711".into(), memory, is_dead: false });
    assert!(processes::parse(6, "6 (a) S 1").is_none() && processes::parse(6, "").is_none());
}

#[cfg(unix)]
#[test]
fn this_process_is_found_with_its_memory() {
    let filled = vec![1u8; 64 << 20];
    let own = processes::all().unwrap().into_iter().find(|process| process.id == std::process::id() as i32).unwrap();
    assert!(own.memory > 64 * MB && !own.is_dead && !own.started.is_empty());
    assert!((64 * MB..=own.memory + 64 * MB).contains(&processes::exact_memory(&own)), "{own:?}");
    drop(filled);
}

#[cfg(target_os = "linux")]
#[test]
fn files_in_memory_are_told_apart() {
    assert!(!is_in_memory(Path::new("/proc")) && !is_in_memory(Path::new("/does/not/exist")));
    let shared = Path::new("/dev/shm");
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap();
    assert_eq!(is_in_memory(shared), mounts.contains(" /dev/shm tmpfs "));
}
