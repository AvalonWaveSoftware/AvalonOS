#!/usr/bin/env python3
"""Fake SMTP relay for the Email Alerts E2E test. Fake values only.
Usage: fake-smtp.py PORT OUTDIR MODE [CERT KEY]
  MODE plain     no TLS at all (advertises AUTH PLAIN LOGIN, STARTTLS answers 454)
  MODE starttls  advertises STARTTLS (and AUTH, to catch a client that would
                 authenticate before TLS); upgrades with the test certificate
  MODE implicit  TLS from the first byte (port 465 style)
Files written to OUTDIR:
  ready         created when listening
  pre-tls.raw   every byte the client sent in clear text (before any TLS)
  session.log   decoded commands, tagged [clear] or [tls]
  auth.txt      decoded login of an AUTH that was accepted for processing
  auth-clear.txt  written only if an AUTH arrived outside TLS
  tls.txt       TLS version and cipher of each TLS session
  first-bytes.hex  first bytes of each connection (0x16 = TLS handshake, 'EHLO' = clear)
  rcpt.txt, message.eml"""
import base64, socket, ssl, sys, os, threading
port, out, mode = int(sys.argv[1]), sys.argv[2], sys.argv[3]
cert = key = None
if mode != 'plain':
    cert, key = sys.argv[4], sys.argv[5]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
lock = threading.Lock()
def W(name, data, m='a'):
    with lock, open(os.path.join(out, name), m + ('b' if isinstance(data, bytes) else '')) as f: f.write(data)
def handle(c):
    state = {'tls': False, 'sock': c}
    def rl():
        buf = b''
        while not buf.endswith(b'\n'):
            ch = state['sock'].recv(1)
            if not ch: return None
            buf += ch
        return buf
    def say(s): state['sock'].sendall((s + '\r\n').encode())
    try:
        if mode == 'implicit':
            first = c.recv(8, socket.MSG_PEEK); W('first-bytes.hex', first.hex() + '\n')
            state['sock'] = ctx.wrap_socket(c, server_side=True); state['tls'] = True
            W('tls.txt', f"implicit {state['sock'].version()} {state['sock'].cipher()[0]}\n")
        say('220 fake.example.test ESMTP ' + mode)
        data, inmsg, auth = [], False, None
        while True:
            raw = rl()
            if raw is None: break
            if not state['tls']: W('pre-tls.raw', raw)
            if mode != 'implicit' and not os.path.exists(os.path.join(out, 'first-bytes.hex')):
                W('first-bytes.hex', raw[:8].hex() + '\n')
            l = raw.decode(errors='replace').rstrip('\r\n')
            tag = 'tls' if state['tls'] else 'clear'
            W('session.log', f"[{tag}] C: " + ('<data>' if inmsg else l) + '\n')
            if inmsg:
                if l == '.':
                    inmsg = False; W('message.eml', '\n'.join(data) + '\n', 'w'); say('250 2.0.0 queued as FAKE1')
                else: data.append(l[1:] if l.startswith('..') else l)
                continue
            u = l.upper()
            def got(user, pw):
                nonlocal auth
                auth = (user, pw); W('auth.txt', f'{user}:{pw}\n')
                if not state['tls']: W('auth-clear.txt', f'{user}:{pw}\n')
                say('235 2.7.0 ok' if auth == ('test', 'not-a-real-password') else '535 5.7.8 bad')
            if u.startswith('EHLO'):
                ext = ['250-fake.example.test']
                if mode == 'starttls' and not state['tls']: ext.append('250-STARTTLS')
                ext += ['250-AUTH PLAIN LOGIN', '250 8BITMIME']
                state['sock'].sendall(('\r\n'.join(ext) + '\r\n').encode())
            elif u.startswith('HELO'): say('250 fake.example.test')
            elif u == 'STARTTLS':
                if mode == 'starttls' and not state['tls']:
                    say('220 2.0.0 ready to start TLS')
                    state['sock'] = ctx.wrap_socket(state['sock'], server_side=True); state['tls'] = True
                    W('tls.txt', f"starttls {state['sock'].version()} {state['sock'].cipher()[0]}\n")
                    auth = None
                else: say('454 4.7.0 TLS not available')
            elif u.startswith('AUTH PLAIN'):
                parts = l.split(' ', 2); tok = parts[2] if len(parts) > 2 else None
                if tok is None: say('334 '); tok = rl().decode().strip()
                z, user, pw = base64.b64decode(tok).decode().split('\0'); got(user, pw)
            elif u.startswith('AUTH LOGIN'):
                say('334 VXNlcm5hbWU6'); user = base64.b64decode(rl().strip()).decode()
                say('334 UGFzc3dvcmQ6'); pw = base64.b64decode(rl().strip()).decode(); got(user, pw)
            elif u.startswith('MAIL FROM'): say('250 ok' if auth else '530 5.7.0 authentication required')
            elif u.startswith('RCPT TO'): W('rcpt.txt', l + '\n'); say('250 ok')
            elif u == 'DATA': inmsg = True; data = []; say('354 go')
            elif u == 'QUIT': say('221 bye'); break
            else: say('250 ok')
    except Exception as e:
        W('session.log', f'[error] {type(e).__name__}: {e}\n')
    finally:
        try: state['sock'].close()
        except Exception: pass
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', port)); s.listen(5)
W('ready', 'ok\n', 'w')
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
