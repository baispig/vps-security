"""Private console tests. No HTTP listener or host policy changes."""
import json
import os
from pathlib import Path
import pty
import re
import select
import socket
import stat
import subprocess as sp
import sys
import time


def run(*args, **kw):
    return sp.check_output([app, '--json', *args], **kw)


def request(data=None, origin='http://127.0.0.1:18769', path='/api', host='127.0.0.1:18769'):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(25)
        s.connect(sock)
        payload = json.dumps(data).encode() if data else b''
        method = 'POST' if data else 'GET'
        header = (f'{method} {path} HTTP/1.1\r\nHost: {host}\r\n'
                  f'Content-Length: {len(payload)}\r\nOrigin: {origin}\r\n'
                  'Content-Type: application/json\r\nX-VPS: 6\r\n\r\n')
        s.sendall(header.encode() + payload)
        stream = s.makefile('rb')
        headers, body = stream.read().split(b'\r\n\r\n', 1)
        assert b'no-store' in headers and b'frame-ancestors' in headers
        if b'400 Bad' in headers:
            return False
        assert b'200 OK' in headers and b'confirmation_code' not in body
        return json.loads(body) if data else body


def call(op, **k):
    response = request(dict(token=token, op=op, **k))
    assert response and response['ok'], (op, response.get('error'))
    return response['data']


if __name__ == '__main__':
    app = str(Path(sys.argv[1]).resolve())
    guest = len(sys.argv) > 2 and sys.argv[2] == '--guest'
    if len(sys.argv) == 2:
        os.execvp('unshare', ['unshare', '--mount', '--net', '--propagation', 'private',
                              sys.executable, __file__, app, '--isolated'])
    if not guest:
        assert sys.argv[2] == '--isolated'
        for kind in ['mnt', 'net']:
            assert os.readlink('/proc/self/ns/'+kind) != os.readlink('/proc/1/ns/'+kind)
        for folder in ['/run', '/var/lib', '/etc/sysctl.d']:
            sp.run(['mount', '-t', 'tmpfs', 'tmpfs', folder], check=True)
        assert not os.environ.get('SSH_CONNECTION')
        run('init', '--mode', 'ssh', '--offline', '--ssh-port', '22')
    else:
        assert os.environ.get('SSH_CONNECTION') and Path('/run/vps6-guest-lab').is_file()
    master, slave = pty.openpty()
    with sp.Popen([app, 'web'] + (['--manage'] if guest else []), stdout=slave, stdin=slave) as p:
        os.close(slave)
        try:
            output = b''
            deadline = time.monotonic()+20
            while not re.search(rb'[0-9a-f]{32}\r?\n', output):
                assert time.monotonic()<deadline and p.poll() is None
                if select.select([master], [], [], 1)[0]:
                    output += os.read(master, 2048)
            sock = re.search(rb'/run/vps6-[a-f0-9]+\.sock', output)[0].decode()
            code = re.search(rb'([0-9a-f]{32})\r?\n', output)[1].decode()
            assert stat.S_IMODE(os.stat(sock).st_mode)==0o600
            child = Path(f'/proc/{p.pid}/task/{p.pid}/children').read_text().split()[0]
            uid = re.search(r'Uid:\s+(\d+)', Path(f'/proc/{child}/status').read_text())[1]
            assert int(uid)==65534
            assert request(path='/', host='example.com') is False
            assert request({'op':'pair','token':code},origin='https://example.com') is False
            assert b'app.js' in request(path='/') and b'nav' in request(path='/app.css')
            assert b'innerHTML' not in request(path='/app.js') and request(path='/../status') is False
            assert not request({'op':'status'})['ok']
            pair=request({'op':'pair','token':code})['data']
            assert pair['manage'] is guest
            token=pair['token']
            assert not request({'op':'pair','token':code})['ok']
            for op in ['status','policy','logins','events','poll']:
                call(op)
            ip='192.0.2.196'
            assert not request({'op':'events','token':token,'resolve':1})['ok']
            assert not request({'op':'apply','token':token,'receipt':'invalid'})['ok']
            if guest:
                assert call('policy')['mode']=='ssh'
                preview=call('preview',ip=ip,action='ban')
                assert any(x['after']=='block' for x in preview['rows'])
                call('apply',receipt=preview['receipt'])
                assert not request({'op':'apply','token':token,'receipt':preview['receipt']})['ok']
                current=call('check',ip=ip)
                assert current['policy_action']=='block'
                ident=current['actions'][0]['id']
                assert not request({'op':'preview','token':token,'ip':ip,'action':'remove_manual','id':ident+1})['ok']
                change=call('preview',ip=ip,action='remove_manual',id=ident)
                call('apply',receipt=change['receipt'])
            else:
                assert not request({'op':'preview','token':token,'action':'ban','ip':ip})['ok']
            doc=call('check',ip=ip)
            assert doc['policy_action']!='block'
            assert any(x['port']==443 and not x['covered'] for x in doc['comparison'])
            call('logout')
            assert p.wait(timeout=6)==0 and not os.path.exists(sock)
        finally:
            if p.poll() is None:
                p.terminate()
            os.close(master)
    assert json.loads(run('status'))['configured']
    print('PASS private Web console, isolation, authentication, permissions, scoped decisions and exit')
