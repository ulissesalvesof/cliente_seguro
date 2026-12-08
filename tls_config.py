"""TLS 1.3 context construction with certificate and hostname verification."""
import ssl
from pathlib import Path


def create_server_context(certificate: Path, private_key: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(certificate), str(private_key))
    return context


def create_client_context(cafile: Path | None = None) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    if cafile is not None:
        context.load_verify_locations(cafile=str(cafile))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context
