"""Entrypoint for starting the LanVault Waitress WSGI server."""

from __future__ import annotations

import socket
from waitress import serve

from lanvault import create_app


def detect_lan_ips() -> list[str]:
    """Return likely LAN IPv4 addresses for this host."""
    ips: list[str] = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(('8.8.8.8', 80))
        primary = sock.getsockname()[0]
        sock.close()
        if primary and not primary.startswith('127.'):
            ips.append(primary)
    except OSError:
        pass

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            addr = info[4][0]
            if addr and not addr.startswith('127.') and addr not in ips:
                ips.append(addr)
    except OSError:
        pass

    return ips or ['127.0.0.1']


def main() -> None:
    """Create the Flask app, display access URLs, and serve via Waitress."""
    app = create_app()
    cfg = app.config['LANVAULT']
    lan_ips = detect_lan_ips()

    print('\n' + '=' * 64)
    print(f'  {cfg.app_name} - Private Local Network File Server')
    print('=' * 64)
    print(f'  Local URL:     http://localhost:{cfg.port}')
    for addr in lan_ips:
        print(f'  Network URL:   http://{addr}:{cfg.port}')
    print(f'  Storage path:  {cfg.files_dir}')
    print('  Keep this terminal open while devices access the server.')
    print('  Press Ctrl+C to stop.')
    print('=' * 64 + '\n', flush=True)

    serve(app, host=cfg.host, port=cfg.port, threads=cfg.threads)


if __name__ == '__main__':
    main()
