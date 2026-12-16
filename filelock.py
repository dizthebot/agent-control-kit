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
        fd = os.open(self.path, self._data_flags(), 0o644)
        try:
            if mode == "msvcrt":
                ok = self._msvcrt(fd, wait)
            else:
                ok = self._flock(fd, wait)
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

    def _msvcrt(self, fd, wait):
        import msvcrt
        offset = self._windows_offset()
        if wait is None:
            os.lseek(fd, offset, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            return True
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
