"""Comprehensive unit and integration tests for LanVault."""

from __future__ import annotations

import io
import os
import re
import tempfile
import unittest
import zipfile
from pathlib import Path

from lanvault import create_app


class LanVaultTestCase(unittest.TestCase):
    """End-to-end tests against isolated temporary storage."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.app = create_app(
            {
                'DATA_DIR': self._tmp.name,
                'SECRET_KEY': 'test-secret-key-at-least-thirty-two-chars',
                'LOGIN_MAX_ATTEMPTS': 4,
            }
        )
        self.app.testing = True
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _extract_csrf(self, html_text: str) -> str:
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html_text)
        self.assertIsNotNone(match, 'CSRF meta token should be present')
        return match.group(1)

    def _login(self, username: str, password: str) -> str:
        page = self.client.get('/login')
        csrf = self._extract_csrf(page.get_data(as_text=True))
        res = self.client.post(
            '/login',
            data={'_csrf': csrf, 'username': username, 'password': password},
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        return self._extract_csrf(res.get_data(as_text=True))

    def _upload_bytes(self, csrf: str, name: str, content: bytes, rel_dir: str = '') -> dict:
        start = self.client.post(
            '/upload/start',
            json={'name': name, 'size': len(content), 'dir': rel_dir},
            headers={'X-CSRF-Token': csrf},
        )
        self.assertEqual(start.status_code, 200)
        uid = start.get_json()['id']

        half = max(1, len(content) // 2)
        if content:
            c1 = self.client.post(
                f'/upload/chunk/{uid}?off=0',
                data={'chunk': (io.BytesIO(content[:half]), 'chunk')},
                headers={'X-CSRF-Token': csrf},
            )
            self.assertEqual(c1.status_code, 200)
            if half < len(content):
                c2 = self.client.post(
                    f'/upload/chunk/{uid}?off={half}',
                    data={'chunk': (io.BytesIO(content[half:]), 'chunk')},
                    headers={'X-CSRF-Token': csrf},
                )
                self.assertEqual(c2.status_code, 200)

        fin = self.client.post(f'/upload/finish/{uid}', headers={'X-CSRF-Token': csrf})
        self.assertEqual(fin.status_code, 200)
        return fin.get_json()

    def test_auth_csrf_and_rate_limit(self) -> None:
        # Unauthenticated redirects to login
        res = self.client.get('/')
        self.assertEqual(res.status_code, 302)

        # Wrong password triggers rate limit after 4 failures
        page = self.client.get('/login')
        csrf = self._extract_csrf(page.get_data(as_text=True))
        for _ in range(4):
            bad = self.client.post('/login', data={'_csrf': csrf, 'username': 'admin', 'password': 'wrong'})
            self.assertEqual(bad.status_code, 200)
        blocked = self.client.post('/login', data={'_csrf': csrf, 'username': 'admin', 'password': 'ChangeMe123!'})
        self.assertEqual(blocked.status_code, 429)

        # Clear limiter via new client IP header not used; reset directly for login test
        self.app.extensions['rate_limiter'].clear('login:127.0.0.1')
        csrf = self._login('admin', 'ChangeMe123!')

        # POST without CSRF must fail
        no_csrf = self.client.post('/folder', data={'p': '', 'name': 'unauth'})
        self.assertEqual(no_csrf.status_code, 403)

        # Change admin password
        pw_res = self.client.post(
            '/account',
            data={
                '_csrf': csrf,
                'action': 'password',
                'current_password': 'ChangeMe123!',
                'new_password': 'NewStrongPassword9!',
                'confirm_password': 'NewStrongPassword9!',
            },
            follow_redirects=True,
        )
        self.assertEqual(pw_res.status_code, 200)
        self.assertIn('Password updated successfully.', pw_res.get_data(as_text=True))

        # Logout and verify new password works
        self.client.post('/logout', data={'_csrf': csrf})
        self._login('admin', 'NewStrongPassword9!')

    def test_viewer_rbac_restrictions(self) -> None:
        csrf = self._login('guest', 'LanGuest123!')
        self.assertEqual(self.client.get('/admin').status_code, 403)
        self.assertEqual(
            self.client.post('/folder', data={'_csrf': csrf, 'p': '', 'name': 'nope'}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                '/upload/start',
                json={'name': 'a.txt', 'size': 3, 'dir': ''},
                headers={'X-CSRF-Token': csrf},
            ).status_code,
            403,
        )

    def test_path_traversal_blocked(self) -> None:
        self._login('admin', 'ChangeMe123!')
        self.assertEqual(self.client.get('/download?p=../drive.db').status_code, 400)
        self.assertEqual(self.client.get('/?p=../../etc').status_code, 400)
        self.assertEqual(self.client.get('/preview/text?p=../drive.db').status_code, 400)

    def test_upload_folder_rename_move_zip_and_delete(self) -> None:
        csrf = self._login('admin', 'ChangeMe123!')

        # Create folder & upload nested file
        res = self.client.post('/folder', data={'_csrf': csrf, 'p': '', 'name': 'docs'}, follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        up1 = self._upload_bytes(csrf, 'notes.txt', b'hello lanvault', rel_dir='docs/sub')
        self.assertEqual(up1['path'], 'docs/sub/notes.txt')

        # Collision appends timestamp suffix instead of overwriting
        up2 = self._upload_bytes(csrf, 'notes.txt', b'second version', rel_dir='docs/sub')
        self.assertNotEqual(up2['path'], 'docs/sub/notes.txt')

        # Text preview returns JSON content safely
        prev = self.client.get('/preview/text?p=docs/sub/notes.txt')
        self.assertEqual(prev.status_code, 200)
        self.assertEqual(prev.get_json()['content'], 'hello lanvault')

        # Rename file
        ren = self.client.post(
            '/rename',
            json={'path': 'docs/sub/notes.txt', 'new_name': 'readme.md'},
            headers={'X-CSRF-Token': csrf},
        )
        self.assertEqual(ren.status_code, 200)
        self.assertEqual(ren.get_json()['path'], 'docs/sub/readme.md')

        # Cannot move folder into itself
        bad_move = self.client.post(
            '/move',
            json={'paths': ['docs'], 'dest_dir': 'docs/sub'},
            headers={'X-CSRF-Token': csrf},
        )
        self.assertEqual(bad_move.status_code, 400)

        # Download folder as ZIP and inspect archive contents
        with self.client.get('/download?p=docs') as zip_res:
            self.assertEqual(zip_res.status_code, 200)
            with zipfile.ZipFile(io.BytesIO(zip_res.data)) as zf:
                names = zf.namelist()
                self.assertIn('docs/sub/readme.md', names)
                self.assertEqual(zf.read('docs/sub/readme.md'), b'hello lanvault')

        # Bulk delete
        del_res = self.client.post(
            '/delete',
            json={'paths': ['docs']},
            headers={'X-CSRF-Token': csrf},
        )
        self.assertEqual(del_res.status_code, 200)
        self.assertEqual(del_res.get_json()['deleted'], 1)

    def test_upload_cancel_removes_temp_file(self) -> None:
        csrf = self._login('admin', 'ChangeMe123!')
        start = self.client.post(
            '/upload/start',
            json={'name': 'big.bin', 'size': 1024, 'dir': ''},
            headers={'X-CSRF-Token': csrf},
        )
        uid = start.get_json()['id']
        tmp_dir = Path(self._tmp.name) / 'tmp'
        self.assertTrue((tmp_dir / f'up_{uid}.part').exists())

        cancel = self.client.post(f'/upload/cancel/{uid}', headers={'X-CSRF-Token': csrf})
        self.assertEqual(cancel.status_code, 200)
        self.assertFalse((tmp_dir / f'up_{uid}.part').exists())

    def test_share_link_with_pin_and_limit(self) -> None:
        csrf = self._login('admin', 'ChangeMe123!')
        self._upload_bytes(csrf, 'secret.txt', b'top secret payload')

        share_res = self.client.post(
            '/share/create',
            json={'path': 'secret.txt', 'expires_hours': 24, 'max_downloads': 1, 'pin': '4321'},
            headers={'X-CSRF-Token': csrf},
        )
        self.assertEqual(share_res.status_code, 200)
        token = share_res.get_json()['token']

        # Anonymous client accesses share
        anon = self.app.test_client()
        gate = anon.get(f'/s/{token}')
        self.assertEqual(gate.status_code, 200)
        self.assertIn('PIN required', gate.get_data(as_text=True))
        gate_csrf = self._extract_csrf(gate.get_data(as_text=True))

        # Direct download before PIN redirects back to gate
        self.assertEqual(anon.get(f'/s/{token}/download').status_code, 302)

        # Unlock with right PIN
        unlocked = anon.post(f'/s/{token}', data={'_csrf': gate_csrf, 'pin': '4321'})
        self.assertEqual(unlocked.status_code, 200)
        self.assertIn('secret.txt', unlocked.get_data(as_text=True))

        # First download succeeds
        with anon.get(f'/s/{token}/download') as dl1:
            self.assertEqual(dl1.status_code, 200)
            self.assertEqual(dl1.data, b'top secret payload')

        # Second download rejected because max_downloads=1
        dl2 = anon.get(f'/s/{token}/download')
        self.assertEqual(dl2.status_code, 404)

    def test_admin_user_lifecycle_and_audit_csv(self) -> None:
        csrf = self._login('admin', 'ChangeMe123!')

        # Create member user
        res = self.client.post(
            '/admin/users/create',
            data={
                '_csrf': csrf,
                'username': 'alex',
                'display': 'Alex Member',
                'password': 'MemberPass123!',
                'role': 'member',
            },
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn('@alex', res.get_data(as_text=True))

        # Export audit CSV
        csv_res = self.client.get('/admin/audit/export')
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn('admin_create_user', csv_res.get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
