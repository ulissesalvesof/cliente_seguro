# Protocolo TLS/OIDC e cliente-servidor implementado

Este documento descreve o formato atualmente usado por `network_client.py` e
`server/servidor.py`. O prefixo TCP uint32 big-endian conta apenas os bytes do
corpo. Todos os comprimentos são validados antes de ler o campo/corpo.

## Registro e handshake

Antes do registro TP3, a conexão TCP negocia TLS 1.3. O cliente usa a cadeia
confiável do sistema operacional e valida o hostname indicado em `--host`.
TLS é obrigatório; não há modo plaintext.

O servidor envia um desafio nonce dentro de TLS. O cliente usa o nonce no fluxo
Google Authorization Code + PKCE S256 com scopes `openid email profile`, e
devolve somente o ID Token. O servidor valida assinatura via JWKS do Google,
`iss`, `aud`, `exp`, `iat` recente, nonce e `email_verified`. O registro TP3 só
é aceito após essa validação; o token deve ter sido emitido nos últimos
10 minutos. `google_sub` e e-mail verificado são associados
à sessão em memória, sem serem gravados em logs.

O ID do cliente OAuth (aplicação) não é o UUIDv4 interno do protocolo TP3.
Configure `TP4_GOOGLE_CLIENT_ID` no servidor e use no cliente o JSON de
credenciais OAuth **Desktop app** criado no Google Cloud.

Após a aprovação OIDC, os frames seguintes trafegam pelo túnel TLS.

1. Cliente envia um frame de 48 bytes: `client_id(16) || pk_client_X25519(32)`.
2. Servidor responde em um frame:
   `len(pk_server_DER)(4) || pk_server_DER || len(cert_DER)(4) || cert_DER ||
   len(signature)(2) || signature || salt_srv(16)`.
3. O cliente compara o certificado recebido com o pin exato configurado e
   verifica que a chave RSA informada corresponde à chave do certificado.
4. Material assinado: `pk_server_DER || pk_client_X25519 || client_id || salt_srv`.
   Assinatura: digest SHA-256 pré-calculado, RSA-PSS, MGF1-SHA256 e salt PSS de
   32 bytes. A chave RSA deve ter ao menos 2048 bits.

Cada handshake recebe um `salt_srv` aleatório e novo. Quando um cliente entra,
o servidor inclui o salt daquele registro em cada anúncio `PEER_UP` aos dois
participantes do par. Assim, ambos usam o mesmo salt para aquele par. Pares
anteriores mantêm seus salts enquanto as sessões permanecem ativas. Se um peer
reconectar, seu handshake gera nova chave efêmera e novo salt; os anúncios
atualizados substituem o estado do par e reiniciam os contadores sob chaves
novas, sem reutilizar o salt da sessão anterior.

## Controles assinados

Cada controle é um frame independente. O corpo não assinado de `PEER_UP`
(operação 1) é `TP3C || operation(1) || seq(8) || peer_id(16) ||
peer_public_key(32) || pair_salt(16)`. O corpo de `PEER_DOWN` (operação 2) é
`TP3C || operation(1) || seq(8) || peer_id(16)`. Ao final vem uma assinatura
RSA-PSS de tamanho correspondente à chave do servidor. O digest assinado é
SHA-256 de:

`"TP3-control-v1" || recipient_id(16) || recipient_handshake_salt(16) || unsigned_control`.

O cliente valida assinatura, contexto e sequência antes de instalar/remover um
peer. Repetição ou controle antigo é rejeitado. A chave do peer é instalada
somente depois dessa validação.

## Derivação e mensagens E2E

Para cada par, os clientes calculam `Z = X25519(sk_local, pk_peer)`.
`PRK = HMAC-SHA256(pair_salt, Z)`. HKDF-Expand-SHA256 deriva 16 bytes com info
`A2B` e `B2A`; menor UUID binário é A. Chaves, contadores e prefixos IV são
independentes por peer/direção. `pair_salt` é o `salt_srv` do cliente que está
entrando no par, transmitido dentro do anúncio assinado.

Frame E2E:

`nonce(12) || sender_id(16) || recipient_id(16) || seq_no(8) || ciphertext || tag(16)`

- `nonce = IV_base(4) || seq_no(8 big-endian)`
- `AAD = sender_id || recipient_id || seq_no`
- plaintext máximo: 4096 bytes; corpo E2E: 68–4164 bytes.
- sequência inicial: zero; o destinatário aceita somente sequência maior que a
  última autenticada. O estado local só avança após a tag GCM válida.
- o servidor verifica `sender_id` contra a conexão e o destinatário ativo, e
  encaminha os bytes originais sem decifrar.
- o destinatário é a autoridade anti-replay: como o servidor não pode validar
  a tag, ele não avança estado confiando em um contador E2E não autenticado.

## Fluxo e testes

Execute `python -m server.servidor` para iniciar o servidor e use
`NetworkClient.connect(host, port, pinned_certificate, oauth_client_file=...)`
para conectar um cliente com credenciais OAuth Desktop app.
`receive_event()` produz anúncios de peer, remoções ou mensagens autenticadas;
`send(peer_id, plaintext_bytes)` cifra e envia.

Para conversar em terminais separados, inicie o servidor e execute
`python chat_client.py --host chat.seudominio.com --oauth-client credentials.json`
em cada terminal. O certificado RSA interno do servidor é usado como pin por
padrão; comandos: `/peers`, `/send UUID mensagem` e `/quit`.

`python -m unittest discover -v` executa testes unitários e de integração,
incluindo pin/assinatura, troca E2E, bitflip, replay, spoofing, reconexão e
framing inválido. Os testes de integração usam certificados locais confiados
explicitamente e um validador OIDC simulado; os testes de claims não fazem
login real nem chamadas de rede às JWKS.

## Limites do modelo

O servidor é um diretório confiável: assinaturas impedem adulteração dos
controles por terceiros, mas um servidor malicioso ainda pode anunciar chaves
falsas. O certificado precisa ser distribuído e pinado por canal confiável.
OIDC autentica a conta Google, não prova nome civil nem identidade fora do
Google. TLS protege os metadados contra observadores da rede, mas o servidor
continua vendo os metadados necessários ao roteamento. O protocolo não
implementa ratchet ou persistência.
