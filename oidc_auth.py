"""Google OIDC Authorization Code + PKCE login for the terminal client."""
import base64
import hashlib
import json
import math
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from crypto_client import AuthenticationError
import jwt

AUTHORIZATION_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth'
LEGACY_AUTHORIZATION_ENDPOINT = 'https://accounts.google.com/o/oauth2/auth'
TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token'
JWKS_URI = 'https://www.googleapis.com/oauth2/v3/certs'
SCOPES = 'openid email profile'
GOOGLE_JWKS = jwt.PyJWKClient(JWKS_URI, timeout=10, lifespan=300)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def authenticate_with_google(client_file: Path, nonce: str) -> str:
    """Run a loopback Authorization Code + PKCE flow and return the ID token."""
    try:
        config = json.loads(client_file.read_text(encoding='utf-8'))
        credentials = config.get('installed') or config.get('web')
        client_id = credentials['client_id']
        client_secret = credentials.get('client_secret')
        auth_uri = credentials.get('auth_uri', AUTHORIZATION_ENDPOINT)
        token_uri = credentials.get('token_uri', TOKEN_ENDPOINT)
    except (OSError, json.JSONDecodeError, AttributeError, KeyError, TypeError) as exc:
        raise AuthenticationError('Arquivo de credenciais OAuth do Google inválido') from exc

    if (auth_uri not in (AUTHORIZATION_ENDPOINT, LEGACY_AUTHORIZATION_ENDPOINT)
            or token_uri != TOKEN_ENDPOINT):
        raise AuthenticationError('Endpoints OAuth inesperados no arquivo de credenciais')
    if not isinstance(client_id, str) or not client_id.endswith('.apps.googleusercontent.com'):
        raise AuthenticationError('client_id OAuth do Google inválido')

    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = _b64url(hashlib.sha256(verifier.encode('ascii')).digest())
    callback: dict[str, str] = {}

    class CallbackHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            received_state = query.get('state', [''])[0]
            if not secrets.compare_digest(received_state, state):
                status, message = 400, 'Login recusado. State inválido.'
            elif query.get('error'):
                callback['error'] = 'Login Google não foi concluído'
                status, message = 400, 'Login não concluído. Você pode fechar esta janela.'
            elif query.get('code'):
                callback['code'] = query['code'][0]
                status, message = 200, 'Login concluído. Você pode voltar ao terminal.'
            else:
                callback['error'] = 'Resposta OAuth sem código de autorização'
                status, message = 400, 'Resposta de login inválida.'
            body = (
                '<!doctype html><meta charset="utf-8"><title>Login</title>'
                f'<p>{message}</p>'
            ).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    try:
        callback_server = HTTPServer(('127.0.0.1', 0), CallbackHandler)
    except OSError as exc:
        raise AuthenticationError('Não foi possível iniciar o callback local do login') from exc

    callback_server.timeout = 300
    callback_deadline = time.monotonic() + callback_server.timeout
    redirect_uri = f'http://127.0.0.1:{callback_server.server_port}/'
    parameters = {
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'response_type': 'code',
        'scope': SCOPES,
        'state': state,
        'nonce': nonce,
        'code_challenge': challenge,
        'code_challenge_method': 'S256',
        'access_type': 'online',
    }
    authorization_url = f'{AUTHORIZATION_ENDPOINT}?{urllib.parse.urlencode(parameters)}'
    try:
        if not webbrowser.open(authorization_url, new=1, autoraise=True):
            raise AuthenticationError('Não foi possível abrir o navegador para o login Google')
        while not callback and time.monotonic() < callback_deadline:
            callback_server.timeout = max(
                0, callback_deadline - time.monotonic())
            callback_server.handle_request()
    finally:
        callback_server.server_close()

    if 'error' in callback:
        raise AuthenticationError(callback['error'])
    if 'code' not in callback:
        raise AuthenticationError('Tempo limite aguardando o retorno do login Google')

    token_parameters = {
        'client_id': client_id,
        'code': callback['code'],
        'code_verifier': verifier,
        'grant_type': 'authorization_code',
        'redirect_uri': redirect_uri,
    }
    if client_secret:
        token_parameters['client_secret'] = client_secret
    request = urllib.request.Request(
        token_uri,
        data=urllib.parse.urlencode(token_parameters).encode('ascii'),
        headers={'Content-Type': 'application/x-www-form-urlencoded'},
        method='POST',
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            token_response = json.loads(response.read())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise AuthenticationError('Falha ao trocar o código OAuth por tokens') from exc

    id_token = token_response.get('id_token')
    if not isinstance(id_token, str) or not id_token:
        raise AuthenticationError('Google não retornou um ID Token')
    return id_token


def verify_google_id_token(id_token: str, expected_nonce: str,
                           audience: str | None = None) -> dict[str, str]:
    """Verify Google signature and required OIDC claims using Google's JWKS."""
    audience = audience or os.environ.get('TP4_GOOGLE_CLIENT_ID')
    if not audience:
        raise AuthenticationError('TP4_GOOGLE_CLIENT_ID não está configurado no servidor')
    if not isinstance(id_token, str) or not id_token or len(id_token) > 16_384:
        raise AuthenticationError('ID Token ausente ou inválido')

    try:
        signing_key = GOOGLE_JWKS.get_signing_key_from_jwt(id_token)
        claims = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=['RS256'],
            audience=audience,
            issuer=('accounts.google.com', 'https://accounts.google.com'),
            leeway=60,
            options={'require': ['exp', 'iat', 'iss', 'aud', 'sub']},
        )
    except (jwt.PyJWTError, urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = type(exc).__name__
        raise AuthenticationError(
            f'ID Token Google inválido ({reason})') from exc

    issuer = claims.get('iss')
    if issuer not in ('accounts.google.com', 'https://accounts.google.com'):
        raise AuthenticationError('Emissor OIDC inválido')
    if claims.get('aud') != audience:
        raise AuthenticationError('Audiência OIDC inválida')
    now = time.time()
    issued_at = claims.get('iat')
    expires_at = claims.get('exp')
    if (isinstance(issued_at, bool) or not isinstance(issued_at, (int, float))
            or not math.isfinite(issued_at)
            or issued_at > now + 60 or now - issued_at > 600):
        raise AuthenticationError('ID Token Google antigo ou com iat inválido')
    if (isinstance(expires_at, bool) or not isinstance(expires_at, (int, float))
            or not math.isfinite(expires_at) or expires_at < now - 60):
        raise AuthenticationError('ID Token Google expirado ou com exp inválido')
    token_nonce = claims.get('nonce')
    if (not isinstance(token_nonce, str)
            or not secrets.compare_digest(token_nonce, expected_nonce)):
        raise AuthenticationError('Nonce OIDC inválido')
    if claims.get('email_verified') is not True:
        raise AuthenticationError('O e-mail da conta Google não foi verificado')
    subject = claims.get('sub')
    email = claims.get('email')
    if not isinstance(subject, str) or not subject:
        raise AuthenticationError('Claim sub ausente no ID Token')
    if not isinstance(email, str) or not email:
        raise AuthenticationError('Claim email ausente no ID Token')
    name = claims.get('name', '')
    return {
        'sub': subject,
        'email': email,
        'name': name if isinstance(name, str) else '',
    }
