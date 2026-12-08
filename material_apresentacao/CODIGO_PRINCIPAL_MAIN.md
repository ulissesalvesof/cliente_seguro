# Guia dos principais códigos — branch `main`

Este guia localiza as partes centrais da versão TP3, explica como se conectam
e associa o código aos requisitos de segurança. Os links apontam para a branch
`main` do repositório, para que as linhas correspondam à versão descrita.

## Em uma frase

Os clientes combinam chaves E2E com X25519 e HKDF-SHA256, cifram mensagens com
AES-128-GCM e usam um servidor que anuncia peers e retransmite os frames sem
decifrá-los.

## Mapa dos requisitos e do código

| Requisito/componente | Onde olhar | O que demonstrar |
|---|---|---|
| UUIDv4 e chave efêmera X25519 do cliente | [`crypto_client.py`, classe `Client`](https://github.com/ulissesalvesof/cliente_seguro/blob/main/crypto_client.py#L44) | Cada sessão cria identidade interna UUIDv4 e um par X25519 novo. |
| Derivação de chaves por peer | [`crypto_client.py`, `_derive_peer`](https://github.com/ulissesalvesof/cliente_seguro/blob/main/crypto_client.py#L71) | Segredo X25519 passa pelo HKDF-SHA256; rótulos `A2B` e `B2A` derivam chaves AES de 128 bits separadas por direção. |
| AES-128-GCM, nonce, AAD e tamanho máximo | [`crypto_client.py`, `encrypt`](https://github.com/ulissesalvesof/cliente_seguro/blob/main/crypto_client.py#L101) | Limite de 4096 bytes; nonce combina prefixo IV de 4 bytes com sequência de 8 bytes; IDs e sequência são autenticados como AAD. |
| Verificação de tag e anti-replay | [`crypto_client.py`, `decrypt`](https://github.com/ulissesalvesof/cliente_seguro/blob/main/crypto_client.py#L118) | Descarta sequência antiga e só atualiza o estado de recepção depois de validar a tag GCM. |
| Certificado pinado e assinatura do handshake | [`server_auth.py`, `verify_handshake`](https://github.com/ulissesalvesof/cliente_seguro/blob/main/server_auth.py#L40) | Valida o certificado interno esperado e a assinatura RSA-PSS do servidor. **Não é TLS**: o pin autentica o handshake do protocolo, mas não cifra o canal TCP. |
| Controles de peer assinados | [`server_auth.py`, `sign_peer_control` e `verify_peer_control`](https://github.com/ulissesalvesof/cliente_seguro/blob/main/server_auth.py#L80) | O cliente verifica anúncios/remoções de peers antes de alterar o estado de chaves. |
| Registro e distribuição de peers | [`server/servidor.py`, `notify_peers_and_share_keys` e `perform_handshake`](https://github.com/ulissesalvesof/cliente_seguro/blob/main/server/servidor.py#L167) | O servidor registra UUID/chave pública e distribui anúncios assinados. |
| Relay opaco e validação de remetente | [`server/servidor.py`, `handle_e2e_traffic`](https://github.com/ulissesalvesof/cliente_seguro/blob/main/server/servidor.py#L238) | Confere se o remetente corresponde à conexão e se o destinatário está ativo; encaminha o frame sem descriptografar. |
| Cliente TCP | [`network_client.py`, classe `NetworkClient`](https://github.com/ulissesalvesof/cliente_seguro/blob/main/network_client.py#L27) | Faz framing, handshake e troca de mensagens com o servidor. Nesta branch a conexão não usa TLS. |
| Evidência de comportamento | [`tests/test_client.py`](https://github.com/ulissesalvesof/cliente_seguro/blob/main/tests/test_client.py#L30) e [`server/test_server.py`](https://github.com/ulissesalvesof/cliente_seguro/blob/main/server/test_server.py#L67) | Testes de troca E2E, replay, adulteração, reconexão, spoofing e framing inválido. |

## Trechos para explicar na apresentação

### Derivação E2E por direção

Em `crypto_client.py`, linhas 71–83:

```python
secret = self._private.exchange(X25519PublicKey.from_public_bytes(public_key))
prk = hmac.digest(salt, secret, hashlib.sha256)
a2b = HKDFExpand(algorithm=hashes.SHA256(), length=16, info=b'A2B').derive(prk)
b2a = HKDFExpand(algorithm=hashes.SHA256(), length=16, info=b'B2A').derive(prk)
```

O X25519 produz o segredo compartilhado; HKDF-SHA256 deriva chaves distintas
para cada direção. As chaves E2E ficam nos clientes, não no relay.

### Cifragem e anti-replay

Em `crypto_client.py`, linhas 101–145:

```python
seq_bytes = seq.to_bytes(8, 'big')
nonce = peer.iv_send + seq_bytes
aad = self.client_id.bytes + recipient.bytes + seq_bytes
encrypted = AESGCM(peer.key_send).encrypt(nonce, plaintext, aad)
```

Na recepção, `decrypt` verifica o destinatário, o peer, a sequência e a tag
GCM. O contador recebido só avança depois que a autenticação criptográfica
passa; uma adulteração não consome o estado de uma mensagem legítima seguinte.

### Servidor como relay

Em `server/servidor.py`, linhas 238–273, o servidor lê os campos necessários
para validar a conexão e o destinatário e escreve os mesmos bytes no fluxo do
peer. Não chama `decrypt` e não possui as chaves AES derivadas pelos clientes.

## Comparação honesta com o TP4

Esta branch cobre a base E2E herdada do TP3, mas **não implementa**:

- TLS 1.3 no transporte TCP;
- certificado TLS público e validação de hostname/cadeia;
- autenticação Google OAuth 2.0/OIDC;
- Authorization Code + PKCE ou validação de ID Token.

O certificado RSA pinado do protocolo é uma identidade interna do handshake,
não substitui o certificado TLS. Para os requisitos TP4, consulte
[`CODIGO_PRINCIPAL_AP3.md`](./CODIGO_PRINCIPAL_AP3.md).

## Testes para executar

Na raiz do projeto:

```cmd
python -m unittest discover -v
python demo.py
```

A demo local ilustra propriedades E2E; ela não inicia TLS nem faz login Google.
