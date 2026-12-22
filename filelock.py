"""Exclusive file lock. Same host only.

POSIX uses fcntl.flock on a descriptor of the data file. Windows uses
msvcrt.locking on that same descriptor. The lock follows the file, so a
symlink or a hardlink waits on the same lock.

If that mechanism cannot be imported, a lock file created with
O_CREAT|O_EXCL is the fallback. The sidecar is realpath(path) + '.lock',
which follows symlinks. A hardlink is a second name, so the fallback does
not treat two hardlinks as one lock. The fallback is not released by the
kernel when a process dies. flock and msvcrt are.

This is an advisory lock for processes on one machine. It is not a lock
on a network filesystem. A second host does not see it.

timeout is seconds. None waits. A number gives up and raises LockTimeout.
The default is to wait. Two locks on one file in one thread wait on each
other, because each holds its own descriptor.

still_current is false when the path now names a different file from the
descriptor this lock holds, which is what os.replace does. The O_EXCL
fallback locks a sidecar, so still_current stays true there. A lock
failure other than waiting is LOCK_TIMEOUT. On Windows the default wait
retries LK_LOCK, which otherwise gives up after a few tries.
"""
import os
import time


class LockTimeout(Exception):
    def __init__(self, reason="LOCK_TIMEOUT"):
        super().__init__(reason)
        self.reason = reason


class ExclusiveLock:
    """One exclusive lock for the file at `path`.

    mode "auto" uses flock or msvcrt, then the lock-file fallback.
    mode "flock" and mode "msvcrt" require that mechanism.
    mode "excl" always uses O_CREAT|O_EXCL on realpath(path) + '.lock'.
    """

    def __init__(self, path, mode="auto", timeout=None):
        if type(path) is not str or path == "":
            raise ValueError("lock path")
        if mode not in ("auto", "flock", "msvcrt", "excl"):
            raise ValueError("lock mode")
        if timeout is not None:
            if (type(timeout) is bool or type(timeout) not in (int, float)
                    or timeout < 0 or timeout != timeout):
                raise ValueError("lock timeout")
        self.path = path
        self._mode_request = mode
        self._timeout = timeout
        self._fd = None
        self._mode = None
        self._excl_path = None

    def acquire(self, blocking=True):
        """Take the lock. Return True.

        blocking False tries once and returns False. timeout, when blocking,
        waits that many seconds and then raises LockTimeout.
        """
        if self._fd is not None:
            return True
        kind = self._mode_request
        if kind == "auto":
            if os.name == "nt":
                kind = "msvcrt"
            else:
                kind = "flock"
        wait = None
        if not blocking:
            wait = 0
        elif self._timeout is not None:
            wait = self._timeout
        if kind == "excl":
            ok = self._acquire_excl(wait)
        elif kind == "msvcrt":
            ok = self._acquire_data(wait, "msvcrt")
        else:
            try:
                import fcntl  # noqa: F401
            except ImportError:
                if self._mode_request == "flock":
                    raise
                ok = self._acquire_excl(wait)
            else:
                ok = self._acquire_data(wait, "flock")
        if ok:
            return True
        if blocking and self._timeout is not None:
            raise LockTimeout("LOCK_TIMEOUT")
        return False

    def still_current(self):
        """True when this lock still guards the file at self.path.

        No descriptor, or the O_EXCL sidecar, is treated as current.
        A replaced path, or a stat error, is not.
        """
        if self._fd is None or self._mode == "excl":
            return True
        try:
            held = os.fstat(self._fd)
            live = os.stat(self.path)
        except OSError:
            return False
        return (held.st_dev, held.st_ino) == (live.st_dev, live.st_ino)

    def locks_data_file(self):
        """True when the descriptor is the data file, not the sidecar."""
        return self._fd is not None and self._mode != "excl"

    def read_bytes(self):
        """The locked data file, or None when this lock is not that file.

        None also means the path no longer names this descriptor.
        """
        if not self.locks_data_file():
            return None
        if not self.still_current():
            return None
        try:
            os.lseek(self._fd, 0, os.SEEK_SET)
            chunks = []
            while True:
                block = os.read(self._fd, 65536)
                if not block:
                    break
                chunks.append(block)
            return b"".join(chunks)
        except OSError:
            return None

    def append_bytes(self, data):
        """Append to the locked data file. False when that would miss it.

        The write uses this descriptor. A path replaced before or after
        the write returns False and does not report success.
        """
        if not self.locks_data_file():
            return False
        if not self.still_current():
            return False
        try:
            os.lseek(self._fd, 0, os.SEEK_END)
            written = 0
            while written < len(data):
                count = os.write(self._fd, data[written:])
                if count <= 0:
                    return False
                written += count
            os.fsync(self._fd)
        except OSError:
            return False
        return self.still_current()

    def release(self):
        """Drop the lock. A lock that is not held is left as it is."""
        fd = self._fd
        mode = self._mode
        excl = self._excl_path
        self._fd = None
        self._mode = None
        self._excl_path = None
        if fd is None:
            return
        try:
            if mode == "excl":
                os.close(fd)
                try:
                    os.unlink(excl)
                except OSError:
                    pass
                return
            if mode == "msvcrt":
                import msvcrt
                os.lseek(fd, self._windows_offset(), os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            if mode != "excl":
                os.close(fd)

    def _data_flags(self):
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        return flags

    def _windows_offset(self):
        """A byte past any ledger line, so the lock does not write data."""
        return 2 ** 31 - 1

    def _acquire_data(self, wait, mode):
        try:
            fd = os.open(self.path, self._data_flags(), 0o644)
        except OSError:
            raise LockTimeout("LOCK_TIMEOUT")
        try:
            if mode == "msvcrt":
                ok = self._msvcrt(fd, wait)
            else:
                ok = self._flock(fd, wait)
        except LockTimeout:
            os.close(fd)
            raise
        except OSError:
            os.close(fd)
            raise LockTimeout("LOCK_TIMEOUT")
        except Exception:
            os.close(fd)
            raise
        if not ok:
            os.close(fd)
            return False
        self._fd = fd
        self._mode = mode
        return True

    def _flock(self, fd, wait):
        import fcntl
        if wait is None:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    return True
                except InterruptedError:
                    continue
                except OSError:
                    raise LockTimeout("LOCK_TIMEOUT")
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return True
            except InterruptedError:
                continue
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                time.sleep(min(0.01, remaining))
            except OSError:
                raise LockTimeout("LOCK_TIMEOUT")

    def _msvcrt(self, fd, wait):
        import msvcrt
        offset = self._windows_offset()
        if wait is None:
            # LK_LOCK gives up after a few tries. The default is to wait.
            while True:
                try:
                    os.lseek(fd, offset, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                    return True
                except OSError:
                    time.sleep(0.05)
                    continue
        deadline = time.monotonic() + wait
        while True:
            try:
                os.lseek(fd, offset, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return True
            except OSError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                time.sleep(min(0.01, remaining))

    def _sidecar(self):
        try:
            real = os.path.realpath(self.path)
        except OSError:
            real = self.path
        return real + ".lock"

    def _acquire_excl(self, wait):
        target = self._sidecar()
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        deadline = None if wait is None else time.monotonic() + wait
        while True:
            try:
                fd = os.open(target, flags, 0o644)
            except FileExistsError:
                if deadline is not None and time.monotonic() >= deadline:
                    return False
                time.sleep(0.005)
                continue
            try:
                os.write(fd, b"1")
            except Exception:
                os.close(fd)
                try:
                    os.unlink(target)
                except OSError:
                    pass
                raise
            self._fd = fd
            self._mode = "excl"
            self._excl_path = target
            return True


class FileChangeWatch:
    """Linux inotify watch for one path. Other systems report unavailable.

    dirtied() is true when this watch saw a modify, attribute, replace, or
    delete event since the last drain. The caller drains after its own
    append so that write is not treated as an external change. A missing
    watch is unavailable: dirtied() then returns true so the caller
    re-reads the file.
    """

    def __init__(self, path):
        self.path = path
        self._fd = None
        self._wd = None
        self.available = False
        if os.name != "posix":
            return
        try:
            import ctypes
            import ctypes.util
        except ImportError:
            return
        libc_name = ctypes.util.find_library("c")
        if not libc_name:
            return
        try:
            libc = ctypes.CDLL(libc_name, use_errno=True)
            init1 = libc.inotify_init1
            add_watch = libc.inotify_add_watch
        except AttributeError:
            return
        init1.argtypes = [ctypes.c_int]
        init1.restype = ctypes.c_int
        add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        add_watch.restype = ctypes.c_int
        flags = 0x800 | 0x80000  # IN_NONBLOCK | IN_CLOEXEC
        fd = init1(flags)
        if fd < 0:
            fd = libc.inotify_init()
            if fd < 0:
                return
            try:
                import fcntl
                flags_fd = fcntl.fcntl(fd, fcntl.F_GETFL)
                fcntl.fcntl(fd, fcntl.F_SETFL, flags_fd | os.O_NONBLOCK)
            except (ImportError, OSError):
                os.close(fd)
                return
        # IN_CLOSE_WRITE is omitted: this process closes the data
        # descriptor after it drains the watch, and that close is not an
        # external edit. IN_MODIFY already arrives for the write itself.
        mask = (
            0x00000002 |  # IN_MODIFY
            0x00000004 |  # IN_ATTRIB
            0x00000040 |  # IN_MOVED_FROM
            0x00000080 |  # IN_MOVED_TO
            0x00000400 |  # IN_DELETE_SELF
            0x00000800    # IN_MOVE_SELF
        )
        wd = add_watch(fd, os.fsencode(path), mask)
        if wd < 0:
            os.close(fd)
            return
        self._fd = fd
        self._wd = wd
        self._libc = libc
        self.available = True

    def dirtied(self):
        """True when the file may have changed, or when no watch is held."""
        if not self.available or self._fd is None:
            return True
        dirty = False
        while True:
            try:
                chunk = os.read(self._fd, 4096)
            except BlockingIOError:
                break
            except OSError:
                self.available = False
                return True
            if not chunk:
                break
            dirty = True
        return dirty

    def drain(self):
        """Drop events caused by this process's own write."""
        self.dirtied()

    def close(self):
        fd = self._fd
        self._fd = None
        self._wd = None
        self.available = False
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    def __del__(self):
        self.close()
