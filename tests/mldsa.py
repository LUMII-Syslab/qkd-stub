#!/usr/bin/env python3
"""Modern-OpenSSL interoperability: cargo build && python3 tests/mldsa.py.

Requires OpenSSL CLI and Python ssl both linked to OpenSSL 3.5 or newer.
All network traffic stays on loopback.
"""
import re
import socket
import ssl
import subprocess
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from common import BINARY, free_port, serve, stop
from mtls import fetch


def run(cwd, *args, ok=True):
    result = subprocess.run(list(map(str, args)), cwd=cwd, capture_output=True, timeout=30)
    if (result.returncode == 0) != ok:
        raise AssertionError(f"{args}: {result.returncode}\n"
                             f"{result.stderr.decode(errors='replace')}")
    return result


def check_environment():
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        raise SystemExit(f"Python ssl needs OpenSSL >= 3.5, found {ssl.OPENSSL_VERSION}")
    try:
        result = subprocess.run(['openssl', 'version'], capture_output=True, text=True,
                                timeout=10, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"OpenSSL >= 3.5 CLI required: {exc}") from exc
    match = re.search(r'OpenSSL (\d+)\.(\d+)', result.stdout)
    if not match or tuple(map(int, match.groups())) < (3, 5):
        raise SystemExit(f"OpenSSL >= 3.5 CLI required, found: {result.stdout.strip()}")
    if not BINARY.is_file():
        raise SystemExit(f"Binary missing at {BINARY}; run cargo build first")


def check_demo_certificates(directory, level):
    for name in ('ca', 'server-a', 'server-b', 'client-a', 'client-b'):
        cert = f'demo/{name}.pem'
        text = run(directory, 'openssl', 'x509', '-in', cert, '-noout', '-text').stdout
        public_key = f'Public Key Algorithm: ML-DSA-{level}'.encode()
        assert public_key in text, f'{name} has the wrong public key algorithm'
        if name != 'ca':
            purpose = 'sslserver' if name.startswith('server') else 'sslclient'
            run(directory, 'openssl', 'verify', '-x509_strict', '-purpose', purpose,
                '-CAfile', 'demo/ca.pem', cert)


def install_external_chain(directory, level):
    # Generate a PKCS#8 key independently, then ask the stub to reuse it for a CSR.
    server_key = directory / 'demo/server-a.key.pem'
    run(directory, 'openssl', 'genpkey', '-algorithm', f'ML-DSA-{level}',
        '-out', server_key)
    key_before = server_key.read_bytes()
    run(directory, BINARY, '--config', 'demo/a.toml', 'tls', 'csr', '--dns', 'localhost',
        '--out', 'server.csr')
    assert server_key.read_bytes() == key_before
    run(directory, 'openssl', 'req', '-in', 'server.csr', '-verify', '-noout')

    run(directory, 'openssl', 'req', '-x509', '-newkey', f'ML-DSA-{level}', '-nodes',
        '-keyout', 'root.key', '-out', 'root.pem', '-subj', '/CN=External Root',
        '-days', '2', '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    (directory / 'ca.ext').write_text('basicConstraints=critical,CA:TRUE,pathlen:0\n'
                                      'keyUsage=critical,keyCertSign,cRLSign\n')
    for name, serial in [('intermediate', 1), ('impostor', 2)]:
        run(directory, 'openssl', 'req', '-new', '-newkey', f'ML-DSA-{level}', '-nodes',
            '-keyout', f'{name}.key', '-out', f'{name}.csr', '-subj', '/CN=Intermediate')
        run(directory, 'openssl', 'x509', '-req', '-in', f'{name}.csr', '-CA', 'root.pem',
            '-CAkey', 'root.key', '-set_serial', str(serial), '-days', '2',
            '-extfile', 'ca.ext', '-out', f'{name}.pem')
    (directory / 'leaf.ext').write_text('basicConstraints=critical,CA:FALSE\n'
                                        'keyUsage=critical,digitalSignature\n'
                                        'extendedKeyUsage=serverAuth\n'
                                        'subjectAltName=DNS:localhost,IP:127.0.0.1\n')
    run(directory, 'openssl', 'x509', '-req', '-in', 'server.csr',
        '-CA', 'intermediate.pem', '-CAkey', 'intermediate.key', '-set_serial', '42',
        '-days', '2', '-extfile', 'leaf.ext', '-out', 'leaf.pem')

    # Root alone cannot validate a leaf without the supplied intermediate.
    run(directory, 'openssl', 'verify', '-CAfile', 'root.pem', 'leaf.pem', ok=False)
    run(directory, 'openssl', 'verify', '-x509_strict', '-purpose', 'sslserver',
        '-CAfile', 'root.pem', '-untrusted', 'intermediate.pem', 'leaf.pem')
    run(directory, BINARY, '--config', 'demo/a.toml', 'tls', 'install',
        'leaf.pem', '--chain', 'intermediate.pem')
    installed_path = directory / 'demo/server-a.pem'
    installed = installed_path.read_bytes()
    assert installed.count(b'BEGIN CERTIFICATE') == 2
    # The impostor has the same subject but a different signing key.
    run(directory, BINARY, '--config', 'demo/a.toml', 'tls', 'install',
        'leaf.pem', '--chain', 'impostor.pem', ok=False)
    assert installed_path.read_bytes() == installed
    run(directory, BINARY, '--config', 'demo/a.toml', 'check')
    run(directory, BINARY, '--config', 'demo/b.toml', 'check')


@contextmanager
def running_server(directory, name, port, log):
    process = serve(directory / f'demo/{name}.toml', log, cwd=directory)
    try:
        deadline = time.monotonic() + 15
        while True:
            if process.poll() is not None:
                raise AssertionError(f'server {name} exited: {process.returncode}')
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.2):
                    break
            except OSError:
                if time.monotonic() >= deadline:
                    raise AssertionError(f'server {name} did not start')
                time.sleep(.05)
        yield
    finally:
        stop(process)


def exercise_servers(directory):
    ports = [free_port(), free_port()]
    while ports[0] == ports[1]:
        ports[1] = free_port()
    for name, port in zip(('a', 'b'), ports):
        config = directory / f'demo/{name}.toml'
        config.write_text(re.sub(r'^listen = .*$', f'listen = "127.0.0.1:{port}"',
                                 config.read_text(), flags=re.MULTILINE))

    # A trusts only the external root; B trusts only the original demo root.
    contexts = []
    for name, ca in [('a', 'root.pem'), ('b', 'demo/ca.pem')]:
        context = ssl.create_default_context(cafile=str(directory / ca))
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(directory / f'demo/client-{name}.pem',
                                directory / f'demo/client-{name}.key.pem')
        contexts.append(context)

    with (directory / 'server.log').open('w+') as log:
        try:
            with running_server(directory, 'a', ports[0], log), running_server(directory, 'b', ports[1], log):
                for sender, receiver, master, slave in [(0, 1, 'A', 'B'), (1, 0, 'B', 'A')]:
                    status, issued = fetch(ports[sender], f'{slave}/enc_keys', contexts[sender])
                    assert status == 200 and len(issued['keys']) == 1, 'key issuance failed'
                    entry = issued['keys'][0]
                    uuid.UUID(entry['key_ID'])
                    assert entry['key'], 'empty key material'
                    status, received = fetch(ports[receiver],
                                             f"{master}/dec_keys?key_ID={entry['key_ID']}",
                                             contexts[receiver])
                    assert status == 200 and received == issued, 'key retrieval did not match'
        except Exception:
            log.flush()
            log.seek(0)
            print(log.read())
            raise


def main():
    check_environment()
    with tempfile.TemporaryDirectory(prefix='qkd-mldsa-') as tmp:
        for level in (44, 65, 87):
            directory = Path(tmp) / str(level)
            directory.mkdir()
            run(directory, BINARY, 'demo', 'init', '--dir', 'demo',
                '--cert-signature-algorithm', f'ml-dsa-{level}')
            check_demo_certificates(directory, level)
            install_external_chain(directory, level)
            exercise_servers(directory)
            print(f'PASS: ML-DSA-{level} strict demo and external-chain TLS 1.3 mTLS')


if __name__ == '__main__':
    main()
