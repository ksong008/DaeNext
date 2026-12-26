use super::host::read_bounded_text;
use super::{MEBIBYTE, ResidentMemoryHeadroom, TcpAdmissionMemoryPressure};
use std::{
    io,
    path::{Component, Path, PathBuf},
};

const PROC_SELF_CGROUP: &str = "/proc/self/cgroup";
const PROC_SELF_MOUNTINFO: &str = "/proc/self/mountinfo";
const PROC_CONTROL_FILE_READ_LIMIT: u64 = 256 * 1024;
const CGROUP_VALUE_READ_LIMIT: u64 = 4096;
pub(super) const CGROUP_V1_UNLIMITED_THRESHOLD: u64 = 1 << 60;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum MemoryCgroupAvailability {
    Mounted(ProcessMemoryCgroup),
    HostOnly,
    UnavailableAtRoot,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ProcessMemoryCgroup {
    pub(super) path: PathBuf,
    pub(super) mount: PathBuf,
    pub(super) source: &'static str,
    pub(super) limit_file: &'static str,
}

impl ProcessMemoryCgroup {
    fn visible_paths(&self) -> impl Iterator<Item = &Path> {
        self.path
            .ancestors()
            .take_while(|path| path.starts_with(&self.mount))
    }

    // Startup sizing uses hard ceilings only. A missing or unreadable child
    // must not hide a known parent limit (or vice versa).
    pub(super) fn hard_limit(&self) -> Option<u64> {
        self.visible_paths()
            .filter_map(|path| read_memory_limit(path, self.limit_file).ok().flatten())
            .min()
    }

    pub(super) fn sample_headroom(&self, sample: &mut ResidentMemoryHeadroom) {
        for path in self.visible_paths() {
            match cgroup_memory_headroom(path, self.limit_file, sample) {
                Ok(Some((available, pressure))) => {
                    sample.udp_available_bytes =
                        sample.udp_available_bytes.map(|bytes| bytes.min(available));
                    if available == 0 {
                        sample.udp_cgroup_pressure = Some(true);
                    }
                    sample.tcp_pressure = sample.tcp_pressure.max(pressure);
                }
                Ok(None) => {}
                Err(_) => sample.mark_incomplete(),
            }
        }
    }
}

pub(super) fn read_process_cgroup_memory_limit() -> io::Result<Option<(u64, &'static str)>> {
    let MemoryCgroupAvailability::Mounted(group) = process_cgroup_memory_path()? else {
        return Ok(None);
    };
    Ok(group.hard_limit().map(|bytes| (bytes, group.source)))
}

pub(super) fn process_cgroup_memory_path() -> io::Result<MemoryCgroupAvailability> {
    let cgroup = match read_bounded_text(Path::new(PROC_SELF_CGROUP), PROC_CONTROL_FILE_READ_LIMIT)
    {
        // Linux omits this file when built without cgroups.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(MemoryCgroupAvailability::UnavailableAtRoot);
        }
        result => result?,
    };
    if memory_cgroup_membership(&cgroup).is_none() {
        return Ok(MemoryCgroupAvailability::HostOnly);
    }
    let mountinfo =
        read_bounded_text(Path::new(PROC_SELF_MOUNTINFO), PROC_CONTROL_FILE_READ_LIMIT)?;
    resolve_process_memory_cgroup(&cgroup, &mountinfo)
}

pub(super) fn resolve_process_memory_cgroup(
    cgroup: &str,
    mountinfo: &str,
) -> io::Result<MemoryCgroupAvailability> {
    if let Some(group) = resolve_memory_limit_path(cgroup, mountinfo) {
        return Ok(MemoryCgroupAvailability::Mounted(group));
    }
    // A host can report root membership without mounting the controller.
    // A non-root membership with no visible mount may hide an active limit.
    match memory_cgroup_membership(cgroup) {
        None => Ok(MemoryCgroupAvailability::HostOnly),
        Some(("/", _)) => Ok(MemoryCgroupAvailability::UnavailableAtRoot),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "process memory cgroup mount is unavailable",
        )),
    }
}

fn cgroup_memory_headroom(
    path: &Path,
    file_name: &str,
    sample: &mut ResidentMemoryHeadroom,
) -> io::Result<Option<(u64, TcpAdmissionMemoryPressure)>> {
    let (maximum, high, usage_file) = if file_name == "memory.max" {
        // The root and groups with the v2 memory controller disabled omit these files.
        let mut optional_limit = |name| match read_memory_limit(path, name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => {
                // Preserve usable siblings, especially a hard limit when memory.high is malformed.
                sample.mark_incomplete();
                None
            }
            Ok(limit) => limit,
        };
        (
            optional_limit(file_name),
            optional_limit("memory.high"),
            "memory.current",
        )
    } else {
        (
            read_memory_limit(path, file_name)?,
            None,
            "memory.usage_in_bytes",
        )
    };
    let Some(limit) = maximum.into_iter().chain(high).min() else {
        // A missing group is different from a visible group without limits.
        path.metadata()?;
        return Ok(None);
    };
    let used = read_bounded_text(&path.join(usage_file), CGROUP_VALUE_READ_LIMIT)?;
    let used = parse_memory_limit(used.trim(), usage_file)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "cgroup usage missing"))?;
    for (limit, remaining) in [
        (maximum, &mut sample.hard_available_bytes),
        (high, &mut sample.soft_available_bytes),
    ] {
        if let Some(limit) = limit {
            let free = limit.saturating_sub(used);
            *remaining = Some(remaining.map_or(free, |previous| previous.min(free)));
        }
    }
    // Leave room for queued packets and other allocations below a soft limit.
    // A proportional reserve also works for small appliance cgroups.
    let soft_target = high.map_or(u64::MAX, |high| high - (high / 32).min(16 * MEBIBYTE));
    let hard_target = maximum.map_or(u64::MAX, |max| max - max / 8);
    let udp_target = soft_target.min(hard_target);
    Ok(Some((
        udp_target.saturating_sub(used),
        TcpAdmissionMemoryPressure::from_available(limit.saturating_sub(used), limit),
    )))
}

fn read_memory_limit(path: &Path, file_name: &str) -> io::Result<Option<u64>> {
    let value = read_bounded_text(&path.join(file_name), CGROUP_VALUE_READ_LIMIT)?;
    parse_memory_limit(value.trim(), file_name)
}

pub(super) fn parse_memory_limit(value: &str, file_name: &str) -> io::Result<Option<u64>> {
    if value == "max" {
        return Ok(None);
    }
    let bytes = value
        .parse::<u64>()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if file_name == "memory.limit_in_bytes" && bytes >= CGROUP_V1_UNLIMITED_THRESHOLD {
        Ok(None)
    } else {
        Ok(Some(bytes))
    }
}

pub(super) fn resolve_memory_limit_path(
    cgroup: &str,
    mountinfo: &str,
) -> Option<ProcessMemoryCgroup> {
    let (cgroup_path, v1) = memory_cgroup_membership(cgroup)?;
    let path = Path::new(cgroup_path);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return None;
    }
    let (filesystem, controller, source, limit_file) = if v1 {
        (
            "cgroup",
            Some("memory"),
            "cgroup-v1-memory.limit_in_bytes",
            "memory.limit_in_bytes",
        )
    } else {
        ("cgroup2", None, "cgroup-v2-memory.max", "memory.max")
    };
    let (mount_root, mount_point) =
        parse_cgroup_mount(mountinfo, filesystem, controller, cgroup_path)?;
    Some(ProcessMemoryCgroup {
        path: join_cgroup_mount(&mount_root, &mount_point, cgroup_path),
        mount: PathBuf::from(mount_point),
        source,
        limit_file,
    })
}

fn memory_cgroup_membership(cgroup: &str) -> Option<(&str, bool)> {
    // In a hybrid setup only the v1 controller accounts for memory.
    parse_v1_memory_cgroup_path(cgroup)
        .map(|path| (path, true))
        .or_else(|| parse_unified_cgroup_path(cgroup).map(|path| (path, false)))
}

fn parse_unified_cgroup_path(cgroup: &str) -> Option<&str> {
    cgroup.lines().find_map(|line| {
        let mut fields = line.splitn(3, ':');
        match (fields.next(), fields.next(), fields.next()) {
            (Some("0"), Some(""), Some(path)) => Some(path),
            _ => None,
        }
    })
}

fn parse_v1_memory_cgroup_path(cgroup: &str) -> Option<&str> {
    cgroup.lines().find_map(|line| {
        let mut fields = line.splitn(3, ':');
        let _hierarchy = fields.next()?;
        let controllers = fields.next()?;
        let path = fields.next()?;
        controllers
            .split(',')
            .any(|controller| controller == "memory")
            .then_some(path)
    })
}

fn parse_cgroup_mount(
    mountinfo: &str,
    filesystem: &str,
    controller: Option<&str>,
    cgroup_path: &str,
) -> Option<(String, String)> {
    let mounts = mountinfo.lines().filter_map(|line| {
        let (before, after) = line.split_once(" - ")?;
        let mut after_fields = after.split_whitespace();
        if after_fields.next()? != filesystem {
            return None;
        }
        let _source = after_fields.next()?;
        let super_options = after_fields.next().unwrap_or_default();
        if let Some(controller) = controller
            && !super_options.split(',').any(|item| item == controller)
        {
            return None;
        }
        let mut before_fields = before.split_whitespace();
        let mount_root = before_fields.nth(3)?;
        let mount_point = before_fields.next()?;
        Some((
            decode_mountinfo_path(mount_root),
            decode_mountinfo_path(mount_point),
        ))
    });
    // Prefer the mount exposing the most ancestors. A cgroup namespace may
    // report '/' even when its single mount is a subtree of the host hierarchy.
    let mut namespaced_root = None;
    let mut root_mounts = 0;
    let covering = mounts
        .filter_map(|(root, point)| {
            if Path::new(cgroup_path).starts_with(&root) {
                Some((root, point))
            } else {
                if cgroup_path == "/" {
                    root_mounts += 1;
                    namespaced_root = Some((root, point));
                }
                None
            }
        })
        .min_by_key(|(root, _)| Path::new(root).components().count());
    covering.or_else(|| namespaced_root.filter(|_| root_mounts == 1))
}

fn join_cgroup_mount(mount_root: &str, mount_point: &str, cgroup_path: &str) -> PathBuf {
    let relative = Path::new(cgroup_path)
        .strip_prefix(Path::new(mount_root))
        .unwrap_or_else(|_| Path::new(cgroup_path));
    let mut path = PathBuf::from(mount_point);
    for component in relative.components() {
        if let Component::Normal(value) = component {
            path.push(value);
        }
    }
    path
}

fn decode_mountinfo_path(path: &str) -> String {
    let mut decoded = String::with_capacity(path.len());
    let mut chars = path.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            decoded.push(ch);
            continue;
        }
        let digits: String = chars.by_ref().take(3).collect();
        if digits.len() == 3
            && let Ok(value) = u8::from_str_radix(&digits, 8)
        {
            decoded.push(value as char);
        } else {
            decoded.push('\\');
            decoded.push_str(&digits);
        }
    }
    decoded
}
