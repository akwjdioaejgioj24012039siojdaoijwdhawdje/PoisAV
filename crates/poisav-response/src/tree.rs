//! Finding a process's descendants without being fooled by reused pids.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::os::{ProcessEntry, ProcessOps};

/// `root` followed by all its descendants, parents before children.
///
/// Windows reuses process ids. A process whose recorded parent pid matches is only
/// accepted as a child if it started *after* that parent: a process that started
/// earlier must have had a different parent that has since exited. A process whose
/// start time can't be read is left out, because it can't be verified.
pub fn process_tree<O: ProcessOps + ?Sized>(os: &O, root: u32) -> Vec<u32> {
    descendants_from(os, &os.processes(), &[root])
}

/// Like [`process_tree`], but starting from several known members and using a
/// snapshot already taken.
pub(crate) fn descendants_from<O: ProcessOps + ?Sized>(
    os: &O,
    snapshot: &[ProcessEntry],
    known: &[u32],
) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for e in snapshot {
        if e.pid != e.parent_pid {
            children.entry(e.parent_pid).or_default().push(e.pid);
        }
    }
    let mut seen: HashSet<u32> = known.iter().copied().collect();
    let mut order: Vec<u32> = known.to_vec();
    let mut queue: VecDeque<u32> = known.iter().copied().collect();
    while let Some(parent) = queue.pop_front() {
        let Some(parent_start) = os.creation_time(parent) else {
            continue;
        };
        for &child in children.get(&parent).into_iter().flatten() {
            if seen.contains(&child) {
                continue;
            }
            match os.creation_time(child) {
                Some(start) if start >= parent_start => {
                    seen.insert(child);
                    order.push(child);
                    queue.push_back(child);
                }
                _ => {}
            }
        }
    }
    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::fake::FakeOs;

    #[test]
    fn finds_children_and_grandchildren() {
        let os = FakeOs::default();
        os.add(10, 1, "evil.exe", 100)
            .add(11, 10, "cmd.exe", 110)
            .add(12, 11, "vssadmin.exe", 120)
            .add(13, 10, "conhost.exe", 105)
            .add(20, 1, "other.exe", 50);
        assert_eq!(process_tree(&os, 10), vec![10, 11, 13, 12]);
    }

    #[test]
    fn ignores_reused_parent_pid() {
        // Process 30 was started by an earlier process 10 that has exited; the
        // current process 10 started later, so 30 is not its child.
        let os = FakeOs::default();
        os.add(10, 1, "evil.exe", 500)
            .add(30, 10, "innocent.exe", 200);
        assert_eq!(process_tree(&os, 10), vec![10]);
    }

    #[test]
    fn handles_self_parent_and_cycles() {
        let os = FakeOs::default();
        os.add(0, 0, "Idle", 0)
            .add(5, 6, "a.exe", 10)
            .add(6, 5, "b.exe", 10);
        assert_eq!(process_tree(&os, 5), vec![5, 6]);
        assert_eq!(process_tree(&os, 0), vec![0]);
    }
}
