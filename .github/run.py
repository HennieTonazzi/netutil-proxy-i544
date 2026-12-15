#!/usr/bin/env python3
import json, base64, subprocess, os, time, socket, ssl

tasks = json.load(open('tasks.json'))['tasks']
DELAY = float(os.environ.get('SLOW', '1.6'))


def do_tcp(t):
    host, port = t['host'], int(t['port'])
    t0 = time.time()
    s = socket.socket()
    s.settimeout(6)
    try:
        s.connect((host, port))
        ok = True
        try:
            srv = s.getsockname()
        except Exception:
            srv = None
        return {'id': t.get('id'), 'status': 'OPEN', 'body_len': 0, 'body_b64': '',
                'headers': '', 'time_total': '%.2f' % (time.time() - t0), 'err': ''}
    except Exception as e:
        return {'id': t.get('id'), 'status': 'FAIL', 'body_len': 0, 'body_b64': '',
                'headers': '', 'time_total': '%.2f' % (time.time() - t0), 'err': str(e)[:200]}
    finally:
        try:
            s.close()
        except Exception:
            pass


def do_tls(t):
    host, port = t['host'], int(t['port'])
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
                cert = ss.getpeercert()
                raw = base64.b64encode(der).decode()
                # 用 openssl 解析证书文本（更全，含 SAN）
                p = subprocess.run(['openssl', 'x509', '-inform', 'DER', '-noout', '-subject', '-issuer', '-dates', '-ext', 'subjectAltName'],
                                   input=der, capture_output=True)
                txt = p.stdout.decode('latin1', 'replace')
                return {'id': t.get('id'), 'status': 'TLS_OK', 'body_len': len(txt),
                        'body_b64': base64.b64encode(txt.encode()).decode(),
                        'headers': 'derlen=%d' % len(der),
                        'time_total': '', 'err': ''}
    except Exception as e:
        return {'id': t.get('id'), 'status': 'TLS_FAIL', 'body_len': 0, 'body_b64': '',
                'headers': '', 'time_total': '', 'err': str(e)[:200]}


def one(t):
    delay = t.get('delay', DELAY)
    if t.get('kind') == 'tcp':
        time.sleep(min(delay, 0.3))
        return do_tcp(t)
    if t.get('kind') == 'tls':
        time.sleep(min(delay, 0.6))
        return do_tls(t)
    time.sleep(delay)
    hdr_p = '/tmp/h_%s' % t.get('id')
    body_p = '/tmp/b_%s' % t.get('id')
    rb_p = '/tmp/rb_%s' % t.get('id')
    for p in (hdr_p, body_p):
        if os.path.exists(p):
            os.remove(p)
    cmd = ['curl', '-sS', '--max-time', '30', '-D', hdr_p, '-o', body_p, '-w', '%{time_total}']
    if t.get('follow'):
        cmd.append('-L')
    cmd += ['-X', str(t.get('method', 'GET'))]
    for k, v in (t.get('headers') or {}).items():
        cmd += ['-H', str(k) + ': ' + str(v)]
    if t.get('body'):
        open(rb_p, 'w').write(t['body'])
        cmd += ['--data-binary', '@' + rb_p]
    cmd.append(t['url'])
    r = subprocess.run(cmd, capture_output=True, text=True)
    hdr = open(hdr_p, 'rb').read() if os.path.exists(hdr_p) else b''
    body = open(body_p, 'rb').read() if os.path.exists(body_p) else b''
    return {
        'id': t.get('id'), 'err': r.stderr[-300:], 'time_total': (r.stdout or '').strip(),
        'status': hdr.split(b'\n')[0].decode('latin1', 'replace').strip(),
        'headers': hdr.decode('latin1', 'replace')[:2500],
        'body_b64': base64.b64encode(body).decode(), 'body_len': len(body),
    }


print("###RESULT_START###")
for t in tasks:
    print('@@@TASK@@@' + json.dumps(one(t)))
print("###RESULT_END###")
