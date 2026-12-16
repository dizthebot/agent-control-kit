"""Exclusive file lock. Same host only.

POSIX uses fcntl.flock. Windows uses msvcrt.locking. If that mechanism
cannot be imported, a lock file created with O_CREAT|O_EXCL is the
fallback. The fallback is not released by the kernel when a process
dies. flock and msvcrt are.

This is an advisory lock for processes on one machine. It is not a lock
on a network filesystem. A second host does not see it.
"""
import os
import time


class ExclusiveLock:
    """One exclusive lock named beside `path`.

    mode "auto" uses flock or msvcrt, then the lock-file fallback.
    mode "flock" and mode "msvcrt" require that mechanism.
    mode "excl" always uses O_CREAT|O_EXCL.
    """

    def __init__(self, path, mode="auto"):
        if type(path) is not str or path == "":
            raise ValueError("lock path")
        if mode not in ("auto", "flock", "msvcrt", "excl"):
            raise ValueError("lock mode")
        self.path = path + ".lock"
        self._mode_request = mode
        self._fd = None
        self._mode = None

    def acquire(self, blocking=True):
        """Take the lock. Return True, or False when nonblocking fails."""
        if self._fd is not None:
            return True
        kind = self._mode_request
        if kind == "auto":
            if os.name == "nt":
                kind = "msvcrt"
            else:
                kind = "flock"
        if kind == "excl":
            return self._acquire_excl(blocking)
        if kind == "msvcrt":
            return self._acquire_region(blocking, "msvcrt")
        try:
            import fcntl  # noqa: F401
        except ImportError:
            if self._mode_request == "flock":
                raise
            return self._acquire_excl(blocking)
        return self._acquire_region(blocking, "flock")

    def release(self):
        """Drop the lock. A lock that is not held is left as it is."""
        fd = self._fd
        mode = self._mode
        self._fd = None
        self._mode = None
        if fd is None:
            return
        try:
            if mode == "excl":
                os.close(fd)
                try:
                    os.unlink(self.path)
                except OSError:
                    pass
                return
            if mode == "msvcrt":
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            if mode != "excl":
                os.close(fd)

    def _flags(self):
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        return flags

    def _acquire_region(self, blocking, mode):
        fd = os.open(self.path, self._flags(), 0o644)
        try:
            if os.fstat(fd).st_size < 1:
                os.write(fd, b"\0")
            os.lseek(fd, 0, os.SEEK_SET)
            if mode == "msvcrt":
                import msvcrt
                if not blocking:
                    try:
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    except OSError:
                        os.close(fd)
                        return False
                else:
                    msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                flag = fcntl.LOCK_EX
                if not blocking:
                    flag |= fcntl.LOCK_NB
                while True:
                    try:
                        fcntl.flock(fd, flag)
                        break
                    except InterruptedError:
                        continue
                    except BlockingIOError:
                        os.close(fd)
                        return False
        except Exception:
            os.close(fd)
            raise
        self._fd = fd
        self._mode = mode
        return True

    def _acquire_excl(self, blocking):
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        while True:
            try:
                fd = os.open(self.path, flags, 0o644)
            except FileExistsError:
                if not blocking:
                    return False
                time.sleep(0.005)
                continue
            try:
                os.write(fd, b"1")
            except Exception:
                os.close(fd)
                raise
            self._fd = fd
            self._mode = "excl"
            return True
