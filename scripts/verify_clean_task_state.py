"""Verify exactly the durable, cleared workspace-admission record of a no-effect task."""
import argparse
import json
import os
from pathlib import Path
import stat


CLEAR = b"REJENTT_PROCESS_LIFETIME_CLEAR_V1\n"


def workspace_identity(workspace):
    if os.name != "nt":
        info = workspace.stat()
        # Match Rust's native u64 conversions of st_dev and st_ino.
        mask = (1 << 64) - 1
        return info.st_dev & mask, info.st_ino & mask

    # Match the Rust Windows backend's *legacy* file index and volume serial
    # from GetFileInformationByHandle; Python may expose a different-width
    # file ID on some filesystems. Open only the already-disposable workspace.
    import ctypes
    from ctypes import wintypes

    class FileInformation(ctypes.Structure):
        _fields_ = [
            ("attributes", wintypes.DWORD), ("creation", wintypes.FILETIME),
            ("access", wintypes.FILETIME), ("write", wintypes.FILETIME),
            ("volume", wintypes.DWORD), ("size_high", wintypes.DWORD),
            ("size_low", wintypes.DWORD), ("links", wintypes.DWORD),
            ("index_high", wintypes.DWORD), ("index_low", wintypes.DWORD),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                          ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    open_file.restype = wintypes.HANDLE
    get_info = kernel.GetFileInformationByHandle
    get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(FileInformation)]
    get_info.restype = wintypes.BOOL
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    # FILE_READ_ATTRIBUTES, share read/write/delete, OPEN_EXISTING,
    # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
    handle = open_file(str(workspace), 0x80, 7, None, 3, 0x02200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        info = FileInformation()
        if not get_info(handle, ctypes.byref(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        if info.attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise RuntimeError("workspace identity is a reparse point")
        return info.volume, (info.index_high << 32) | info.index_low
    finally:
        close(handle)


def assert_kind(path, directory, private=True):
    info = path.lstat()
    reparse = getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if reparse or (not stat.S_ISDIR(info.st_mode) if directory else not stat.S_ISREG(info.st_mode)):
        raise RuntimeError(f"unexpected link or type in task state: {path.name}")
    if not directory and info.st_nlink != 1:
        raise RuntimeError(f"unexpected hard-linked task state: {path.name}")
    if private and os.name == "posix" and stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600):
        raise RuntimeError(f"unexpected private task-state permissions: {path.name}")


def capture_roots(home, workspace):
    identities = {}
    for name, path in (("home", home), ("workspace", workspace)):
        assert_kind(path, directory=True, private=False)
        identities[name] = list(workspace_identity(path))
    return identities


def verify(home, workspace, expected_roots):
    actual_roots = capture_roots(home, workspace)
    if actual_roots != expected_roots:
        raise RuntimeError("isolated home or workspace root identity changed")
    if list(workspace.iterdir()):
        raise RuntimeError("smoke wrote to the isolated workspace")
    directory = home
    for component in (".config", "rejentt", "sessions"):
        if {item.name for item in directory.iterdir()} != {component}:
            raise RuntimeError(f"unexpected user settings beside task state: {directory.name}")
        directory = directory / component
        assert_kind(directory, directory=True)
    volume, file_index = actual_roots["workspace"]
    stem = f"workspace-{volume:016x}-{file_index:016x}"
    marker = directory / f"{stem}.process-workspace"
    lock = directory / f"{stem}.process-workspace-lock"
    if {item.name for item in directory.iterdir()} != {marker.name, lock.name}:
        raise RuntimeError("expected only the task workspace's lifetime marker and lock")
    for entry, expected in ((marker, CLEAR), (lock, b"")):
        assert_kind(entry, directory=False)
        if entry.stat().st_size != len(expected) or entry.read_bytes() != expected:
            raise RuntimeError(f"uncleared or malformed task admission state: {entry.name}")
    print("No-effect task left only its exact cleared private workspace admission marker and lock")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("home", type=Path)
    parser.add_argument("workspace", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture", action="store_true")
    mode.add_argument("--expected-file", type=Path)
    args = parser.parse_args()
    if args.capture:
        print(json.dumps(capture_roots(args.home, args.workspace), sort_keys=True))
    else:
        verify(args.home, args.workspace, json.loads(args.expected_file.read_text(encoding="utf-8")))
