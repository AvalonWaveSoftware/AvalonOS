#!/usr/bin/env python3
"""faillock-pamauth.py SERVICE USER PWFILE : pam_authenticate + pam_acct_mgmt via libpam (ctypes).
The password is read from PWFILE (a throwaway test credential), never from argv."""
import ctypes, ctypes.util, sys
service, user, pwfile = sys.argv[1:4]
pw = open(pwfile, 'rb').read().strip()
libc = ctypes.CDLL(ctypes.util.find_library('c'))
libc.calloc.restype = ctypes.c_void_p; libc.strdup.restype = ctypes.c_void_p
libc.calloc.argtypes=[ctypes.c_size_t, ctypes.c_size_t]; libc.strdup.argtypes=[ctypes.c_char_p]
pam = ctypes.CDLL(ctypes.util.find_library('pam'))
class Msg(ctypes.Structure): _fields_ = [('msg_style', ctypes.c_int), ('msg', ctypes.c_char_p)]
class Resp(ctypes.Structure): _fields_ = [('resp', ctypes.c_void_p), ('resp_retcode', ctypes.c_int)]
CONV = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.POINTER(Msg)), ctypes.POINTER(ctypes.POINTER(Resp)), ctypes.c_void_p)
def conv(n, msgs, resp, _):
    arr = libc.calloc(n, ctypes.sizeof(Resp))
    for i in range(n):
        if msgs[i].contents.msg_style in (1, 2):  # PROMPT_ECHO_OFF/ON
            ctypes.cast(arr, ctypes.POINTER(Resp))[i].resp = libc.strdup(pw)
    resp[0] = ctypes.cast(arr, ctypes.POINTER(Resp))
    return 0
class Conv(ctypes.Structure): _fields_ = [('conv', CONV), ('appdata', ctypes.c_void_p)]
cb = CONV(conv); c = Conv(cb, None); h = ctypes.c_void_p()
pam.pam_start.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(Conv), ctypes.POINTER(ctypes.c_void_p)]
pam.pam_strerror.restype = ctypes.c_char_p
r = pam.pam_start(service.encode(), user.encode(), ctypes.byref(c), ctypes.byref(h))
if r: print('pam_start', r); sys.exit(3)
rc = pam.pam_authenticate(h, 0)
if rc == 0: rc = pam.pam_acct_mgmt(h, 0)
print('AUTH', 'OK' if rc == 0 else 'FAIL:' + pam.pam_strerror(h, rc).decode())
pam.pam_end(h, rc)
sys.exit(0 if rc == 0 else 1)
