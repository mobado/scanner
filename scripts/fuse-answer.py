"""A FUSE file system that answers, for scripts/fuse-test.sh: a root folder with two small files,
`bashrc` and `profile`. It serves the kernel's end of /dev/fuse on the descriptor it is given, and
writes the number of every request it gets to a log, one per line, so the test can tell whether a
file was ever opened or read.

    python3 -I scripts/fuse-answer.py FD LOG
"""

import errno
import os
import struct
import sys

LOOKUP, FORGET, GETATTR, OPEN, READ, STATFS = 1, 2, 3, 14, 15, 17
INIT, OPENDIR, READDIR, RELEASEDIR, INTERRUPT, DESTROY, BATCH_FORGET = 26, 27, 28, 29, 36, 38, 42
NO_REPLY = {FORGET, INTERRUPT, BATCH_FORGET}
TEXT = b"echo from fuse\n"
# node id -> (name, mode)
NODES = {1: ("", 0o040755), 2: ("bashrc", 0o100644), 3: ("profile", 0o100644)}


def attr(node):
    _, mode = NODES[node]
    size = 0 if mode & 0o040000 else len(TEXT)
    # ino size blocks atime mtime ctime, their nanoseconds, mode nlink uid gid rdev blksize flags
    return struct.pack("<6Q10I", node, size, 1, 0, 0, 0, 0, 0, 0, mode, 1, 0, 0, 0, 4096, 0)


def reply(fd, unique, error=0, data=b""):
    os.write(fd, struct.pack("<IiQ", 16 + len(data), -error, unique) + data)


def answer(opcode, node, body):
    """(error, data) for a request."""
    if opcode == INIT:
        major, minor = struct.unpack_from("<II", body)
        # major minor max_readahead flags max_background congestion_threshold max_write time_gran
        # max_pages map_alignment flags2 max_stack_depth unused[6]
        return 0, struct.pack("<4I2H2I2H2I6I", 7, min(minor, 31), 0, 0, 1, 1, 65536, 1, 16, 0, 0, 0, *[0] * 6)
    if opcode == LOOKUP:
        name = body.split(b"\0", 1)[0].decode(errors="replace")
        found = [n for n, (known, _) in NODES.items() if known == name and n != 1]
        if node != 1 or not found:
            return errno.ENOENT, b""
        # node generation entry_valid attr_valid entry_valid_nsec attr_valid_nsec attr
        return 0, struct.pack("<4Q2I", found[0], 0, 1, 1, 0, 0) + attr(found[0])
    if opcode == GETATTR and node in NODES:
        return 0, struct.pack("<QII", 1, 0, 0) + attr(node)
    if opcode == STATFS:
        return 0, struct.pack("<5Q4I6I", 100, 50, 50, 10, 7, 4096, 255, 4096, 0, *[0] * 6)
    if opcode in (OPEN, OPENDIR):
        return 0, struct.pack("<QIi", 0, 0, 0)
    if opcode == READ:
        offset, size = struct.unpack_from("<QI", body, 8)
        return 0, TEXT[offset : offset + size]
    if opcode in (READDIR, RELEASEDIR, DESTROY):
        return 0, b""
    return errno.ENOSYS, b""


def main():
    fd, log = int(sys.argv[1]), open(sys.argv[2], "a", buffering=1)
    while True:
        try:
            request = os.read(fd, 1 << 20)
        except OSError as e:
            # ENODEV: the file system was unmounted
            if e.errno in (errno.ENOENT, errno.EINTR, errno.EAGAIN):
                continue
            return
        if len(request) < 40:
            return
        _, opcode, unique, node = struct.unpack_from("<IIQQ", request)
        log.write(f"{opcode}\n")
        if opcode in NO_REPLY:
            continue
        error, data = answer(opcode, node, request[40:])
        try:
            reply(fd, unique, error, data)
        except OSError:
            pass
        if opcode == DESTROY:
            return


main()
