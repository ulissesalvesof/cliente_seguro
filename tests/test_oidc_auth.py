import base64
import hashlib
import http.client
import json
import time
import threading
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from crypto_client import AuthenticationError
from oidc_auth import (
    TOKEN_ENDPOINT,
    authenticate_with_google,
    verify_google_id_token,
)


class GoogleTokenValidationTests(unittest.TestCase):
    def claims(self):
        return {
            'iss': 'https://accounts.google.com',
            'aud': 'app-id.apps.googleusercontent.com',
            'iat': time.time(),
            'exp': time.time() + 300,
            'nonce': 'server-challenge',
            'sub': 'google-subject',
            'email': 'person@example.com',
            'email_verified': True,
            'name': 'Test User',
        }

    @patch('oidc_auth.jwt.decode')
    @patch('oidc_auth.GOOGLE_JWKS.get_signing_key_from_jwt')
    def test_valid_claims_return_verified_profile(self, get_key, decode):
        signing_key = object()
        get_key.return_value = SimpleNamespace(key=signing_key)
        decode.return_value = self.claims()

        profile = verify_google_id_token(
            'signed.jwt', 'server-challenge', 'app-id.apps.googleusercontent.com')

        self.assertEqual(profile, {
            'sub': 'google-subject',
            'email': 'person@example.com',
            'name': 'Test User',
        })
        get_key.assert_called_once_with('signed.jwt')
        self.assertEqual(decode.call_args.args[0], 'signed.jwt')
        self.assertIs(decode.call_args.args[1], signing_key)
        self.assertEqual(decode.call_args.kwargs['algorithms'], ['RS256'])
        self.assertEqual(decode.call_args.kwargs['leeway'], 60)
        self.assertEqual(
            decode.call_args.kwargs['audience'],
            'app-id.apps.googleusercontent.com',
        )
        self.assertEqual(
            decode.call_args.kwargs['issuer'],
            ('accounts.google.com', 'https://accounts.google.com'),
        )

    def test_rejects_missing_configured_audience(self):
        with patch.dict('os.environ', {}, clear=True):
            with self.assertRaises(AuthenticationError):
                verify_google_id_token('signed.jwt', 'server-challenge')

    def test_rejects_invalid_required_claims(self):
        invalid_claims = (
            {'iss': 'attacker.example'},
            {'aud': 'other-app'},
            {'iat': time.time() - 601},
            {'exp': time.time() - 61},
            {'nonce': 'different-challenge'},
            {'email_verified': False},
            {'sub': ''},
            {'email': ''},
        )
        for update in invalid_claims:
            with self.subTest(update=update):
                claims = self.claims()
                claims.update(update)
                with patch('oidc_auth.jwt.decode', return_value=claims), \
                        patch('oidc_auth.GOOGLE_JWKS.get_signing_key_from_jwt',
                              return_value=SimpleNamespace(key=object())):
                    with self.assertRaises(AuthenticationError):
                        verify_google_id_token(
                            'signed.jwt', 'server-challenge',
                            'app-id.apps.googleusercontent.com')


class GoogleLoginFlowTests(unittest.TestCase):
    def test_authorization_code_pkce_nonce_and_state(self):
        with tempfile.TemporaryDirectory() as directory:
            credentials = Path(directory) / 'credentials.json'
            credentials.write_text(json.dumps({
                'installed': {
                    'client_id': 'app-id.apps.googleusercontent.com',
                    'client_secret': 'local-test-secret',
                    'auth_uri': 'https://accounts.google.com/o/oauth2/auth',
                    'token_uri': TOKEN_ENDPOINT,
                },
            }), encoding='utf-8')
            authorization = {}
            callback_threads = []
            callback_errors = []

            def open_browser(url, **_kwargs):
                authorization.update(urllib.parse.parse_qs(
                    urllib.parse.urlsplit(url).query))

                def send_callback():
                    try:
                        redirect = urllib.parse.urlsplit(
                            authorization['redirect_uri'][0])
                        connection = http.client.HTTPConnection(
                            redirect.hostname, redirect.port, timeout=5)
                        query = urllib.parse.urlencode({
                            'code': 'authorization-code',
                            'state': authorization['state'][0],
                        })
                        connection.request('GET', f'{redirect.path}?{query}')
                        response = connection.getresponse()
                        response.read()
                        if response.status != 200:
                            callback_errors.append(response.status)
                        connection.close()
                    except Exception as exc:
                        callback_errors.append(exc)

                thread = threading.Thread(target=send_callback)
                thread.start()
                callback_threads.append(thread)
                return True

            class TokenResponse:
                def __enter__(self):
                    return self

                def __exit__(self, *_args):
                    return False

                def read(self):
                    return b'{"id_token":"signed.test.id.token"}'

            def exchange_token(request, timeout):
                self.assertEqual(request.full_url, TOKEN_ENDPOINT)
                body = urllib.parse.parse_qs(request.data.decode('ascii'))
                verifier = body['code_verifier'][0]
                challenge = base64.urlsafe_b64encode(
                    hashlib.sha256(verifier.encode('ascii')).digest()
                ).rstrip(b'=').decode('ascii')
                self.assertEqual(authorization['code_challenge'][0], challenge)
                self.assertEqual(authorization['code_challenge_method'][0], 'S256')
                self.assertEqual(body['code'], ['authorization-code'])
                self.assertEqual(body['client_secret'], ['local-test-secret'])
                self.assertEqual(body['grant_type'], ['authorization_code'])
                return TokenResponse()

            with patch('oidc_auth.webbrowser.open', side_effect=open_browser), \
                    patch('oidc_auth.urllib.request.urlopen',
                          side_effect=exchange_token):
                token = authenticate_with_google(credentials, 'server-nonce')

            for thread in callback_threads:
                thread.join(timeout=5)
            self.assertEqual(callback_errors, [])
            self.assertEqual(token, 'signed.test.id.token')
            self.assertEqual(authorization['scope'], ['openid email profile'])
            self.assertEqual(authorization['nonce'], ['server-nonce'])
            self.assertIn('state', authorization)
            self.assertTrue(authorization['code_challenge'][0])


if __name__ == '__main__':
    unittest.main()
