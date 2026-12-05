"""Apply a crash that drops directory updates lacking a persistence barrier."""

import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

SUCCESSFUL_SYNC = re.compile(r"\b(?:fsync|fdatasync)\(\d+<(.+?)>\)\s+= 0\b")

def successful_replacement(line: str, staged: Path, destination: Path) -> bool:
    renamed = re.search(r"\brename(?:at2?)?\(.*\)\s+= 0\b", line)
    return renamed is not None and all(f'"{path}"' in line for path in (staged, destination))


def replay(trace: str, directory: Path) -> str:
    staged = directory / "state.next"
    destination = directory / "current.state"
    staged_at_barrier = False
    pending_entry = None
    durable_entry = "old"
    renamed = False
    for line in trace.splitlines():
        sync = SUCCESSFUL_SYNC.search(line)
        if sync and Path(sync[1]) == staged:
            staged_at_barrier = True
        elif sync and Path(sync[1]) == directory and pending_entry is not None:
            durable_entry = pending_entry
        elif successful_replacement(line, staged, destination):
            if not staged_at_barrier:
                raise AssertionError("file byte persistence was missing from the fixture")
            renamed = True
            pending_entry = "new"
    if not renamed:
        raise AssertionError("atomic replacement was not observed")
    return durable_entry

def check(classes: Path) -> None:
    for mode, expected in (("file-only", "old"), ("sync-directory", "new")):
        with TemporaryDirectory(prefix="durable-replace-") as scratch:
            directory = Path(scratch)
            namespace = directory / "state"
            namespace.mkdir()
            trace = directory / "syscalls.log"
            target = namespace / "current.state"
            target.write_text("old")
            execution = subprocess.run(
                ["strace", "-f", "-y", "-s", "256", "-e",
                 "trace=rename,renameat,renameat2,fsync,fdatasync",
                 "-o", str(trace), "java", "-cp", str(classes), "DurableReplace", str(namespace), mode],
                check=True, capture_output=True, text=True,
            )
            assert execution.stdout.strip() == "replacement reported as successful"
            assert target.read_text() == "new"
            recovered = replay(trace.read_text(), namespace)
            assert recovered == expected, (mode, recovered, expected, trace.read_text())
            print(f"J17 mode={mode} visible=new persisted_after_fault={recovered}")

if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve())
