#!/usr/bin/env python3
"""Drive AF_ALG sends through the hooked path and report allowed/denied per case.

Cases map to msg_flags seen at lsm/socket_sendmsg:
  sendmsg            -> no MSG_SPLICE_PAGES (benign)
  splice             -> MSG_SPLICE_PAGES (fs/splice.c:874)
  splice_more        -> MSG_SPLICE_PAGES | MSG_MORE (SPLICE_F_MORE)
  splice_nonblock    -> MSG_SPLICE_PAGES | MSG_DONTWAIT (O_NONBLOCK socket)
"""
import errno
import fcntl
import json
import os
import socket

DATA = b"A" * 64


def alg_op():
    s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
    s.bind(("hash", "sha256"))
    op, _ = s.accept()
    return s, op


def try_case(name):
    s, op = alg_op()
    try:
        if name == "sendmsg":
            op.sendmsg([DATA])
            return "allowed"
        if name == "splice_nonblock":
            fl = fcntl.fcntl(op.fileno(), fcntl.F_GETFL)
            fcntl.fcntl(op.fileno(), fcntl.F_SETFL, fl | os.O_NONBLOCK)
        r, w = os.pipe()
        os.write(w, DATA)
        flags = os.SPLICE_F_MORE if name == "splice_more" else 0
        os.splice(r, op.fileno(), len(DATA), flags=flags)
        os.close(r)
        os.close(w)
        return "allowed"
    except OSError as e:
        return "denied" if e.errno in (errno.EACCES, errno.EPERM) else f"error:{errno.errorcode.get(e.errno, e.errno)}"
    finally:
        op.close()
        s.close()


print(json.dumps({c: try_case(c) for c in ("sendmsg", "splice", "splice_more", "splice_nonblock")}))
