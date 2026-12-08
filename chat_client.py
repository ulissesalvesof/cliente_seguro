"""Small terminal interface for demonstrating the E2E TCP client."""
import argparse
import asyncio
import os
import uuid
from pathlib import Path

from crypto_client import MAX_PLAINTEXT, ProtocolError
from network_client import NetworkClient


async def receive_events(client: NetworkClient, stop: asyncio.Event):
    while not stop.is_set():
        try:
            event = await client.receive_event()
        except (ConnectionError, OSError, ProtocolError) as exc:
            if not stop.is_set():
                print(f'\n[CONEXAO] Encerrada: {exc}')
            stop.set()
            return

        if event[0] == 'peer_up':
            print(f'\n[PEER ONLINE] {event[1]}')
        elif event[0] == 'peer_down':
            print(f'\n[PEER OFFLINE] {event[1]}')
        else:
            _, sender, plaintext = event
            try:
                message = plaintext.decode('utf-8')
            except UnicodeDecodeError:
                print(f'\n[MENSAGEM de {sender}] Conteúdo não é UTF-8 ({len(plaintext)} bytes).')
            else:
                print(f'\n[{sender}] {message}')


async def run_chat(host: str, port: int, pin_path: Path,
                   oauth_client_path: Path, ca_path: Path | None):
    pin = pin_path.read_bytes()
    client = await NetworkClient.connect(
        host, port, pin, oauth_client_file=oauth_client_path,
        ca_file=ca_path)
    stop = asyncio.Event()
    receive_task = asyncio.create_task(receive_events(client, stop))
    print(f'Autenticado como {client.auth["email"]}')
    print(f'Conectado. Seu ID: {client.client.client_id}')
    print('Comandos: /peers | /send UUID mensagem | /quit')

    try:
        while not stop.is_set():
            try:
                line = await asyncio.to_thread(input, '> ')
            except EOFError:
                break
            parts = line.strip().split(maxsplit=2)
            if not parts:
                continue
            if parts[0] == '/quit':
                break
            if parts[0] == '/peers':
                peers = sorted(client.client.peers)
                print('\n'.join(str(peer) for peer in peers) or 'Nenhum peer conectado.')
                continue
            if parts[0] != '/send' or len(parts) != 3:
                print('Uso: /send UUID mensagem; /peers; /quit')
                continue
            try:
                recipient = uuid.UUID(parts[1])
                if recipient.version != 4:
                    raise ValueError('UUID deve ser v4')
                plaintext = parts[2].encode('utf-8')
                if len(plaintext) > MAX_PLAINTEXT:
                    print(f'Mensagem excede o limite de {MAX_PLAINTEXT} bytes UTF-8.')
                    continue
                await client.send(recipient, plaintext)
            except (ValueError, ProtocolError) as exc:
                print(f'Não foi possível enviar: {exc}')
    finally:
        stop.set()
        await client.close()
        receive_task.cancel()
        try:
            await receive_task
        except asyncio.CancelledError:
            pass


def main():
    parser = argparse.ArgumentParser(
        description='Cliente de chat E2E com TLS 1.3 e login Google OIDC.')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8888)
    parser.add_argument(
        '--pin',
        type=Path,
        default=Path(__file__).resolve().parent / 'server' / 'server.crt',
        help='Caminho do certificado público pinado (DER ou PEM).',
    )
    parser.add_argument(
        '--oauth-client',
        type=Path,
        default=Path(os.environ['TP4_GOOGLE_OAUTH_CLIENT_FILE'])
        if os.environ.get('TP4_GOOGLE_OAUTH_CLIENT_FILE') else None,
        help='JSON de credenciais OAuth do tipo Desktop app baixado do Google.',
    )
    parser.add_argument(
        '--ca-file', type=Path,
        help='CA adicional para ambiente de teste; nunca desativa verificação TLS.',
    )
    args = parser.parse_args()
    if args.oauth_client is None:
        parser.error('informe --oauth-client ou configure TP4_GOOGLE_OAUTH_CLIENT_FILE')
    try:
        asyncio.run(run_chat(
            args.host, args.port, args.pin, args.oauth_client, args.ca_file))
    except (ConnectionError, OSError, ProtocolError) as exc:
        parser.exit(1, f'Falha ao conectar ou executar o cliente: {exc}\n')


if __name__ == '__main__':
    main()
