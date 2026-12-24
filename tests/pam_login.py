"""One login through the real pam_fprintd, from a PAM configuration directory of
its own: `pam_login.py CONFDIR USER` prints the module's messages and exits
with the PAM result. Nothing of the machine's PAM setup is read or changed."""
import ctypes
import sys

libc, pam = ctypes.CDLL("libc.so.6"), ctypes.CDLL("libpam.so.0")
libc.calloc.restype = ctypes.c_void_p


class Message(ctypes.Structure):
    _fields_ = [("style", ctypes.c_int), ("text", ctypes.c_char_p)]


class Response(ctypes.Structure):
    _fields_ = [("text", ctypes.c_char_p), ("code", ctypes.c_int)]


CONVERSE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.POINTER(Message)),
                            ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)


class Conversation(ctypes.Structure):
    _fields_ = [("converse", CONVERSE), ("data", ctypes.c_void_p)]


@CONVERSE
def converse(n, messages, responses, _data):
    for i in range(n):
        print(messages[i].contents.text.decode(), flush=True)
    responses[0] = libc.calloc(n, ctypes.sizeof(Response))
    return 0


handle = ctypes.c_void_p()
assert pam.pam_start_confdir(b"emulated-reader", sys.argv[2].encode(), ctypes.byref(Conversation(converse, None)),
                             sys.argv[1].encode(), ctypes.byref(handle)) == 0
result = pam.pam_authenticate(handle, 0)
pam.pam_end(handle, result)
sys.exit(result)
