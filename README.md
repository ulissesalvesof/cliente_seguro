# Mensageria segura E2E — Trabalhos Práticos 3 e 4

Implementação em Python 3.11+ de mensageria E2E com canal TLS 1.3 autenticado
por certificado e login Google OIDC com Authorization Code + PKCE. O servidor
valida usuários e encaminha os frames E2E sem decifrá-los.

## Instalação e execução

No PowerShell, na raiz do projeto:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Demo criptográfica local (sem rede):

```powershell
python demo.py
```

## Configuração de produção

O servidor exige um certificado válido para seu domínio, por exemplo, emitido
pelo Let's Encrypt. Configure `TP4_TLS_CERT_FILE` com `fullchain.pem`,
`TP4_TLS_KEY_FILE` com `privkey.pem`, e `TP4_GOOGLE_CLIENT_ID` com o ID da
aplicação OAuth criada no Google Cloud. Não há fallback para TCP sem TLS.
O servidor deve ser acessível pelo domínio coberto pelo certificado.

Exemplo em Linux depois de instalar o Certbot e apontar o DNS do domínio para
o servidor:

```sh
sudo certbot certonly --standalone -d chat.seudominio.com
export TP4_TLS_CERT_FILE=/etc/letsencrypt/live/chat.seudominio.com/fullchain.pem
export TP4_TLS_KEY_FILE=/etc/letsencrypt/live/chat.seudominio.com/privkey.pem
export TP4_GOOGLE_CLIENT_ID="seu-client-id.apps.googleusercontent.com"
export TP3_HOST=0.0.0.0
```

No Google Cloud, crie um cliente OAuth do tipo **Desktop app**, configure a
tela de consentimento e os usuários de teste, e baixe o JSON de credenciais.
Não envie esse arquivo junto com o código. O cliente abre o navegador e usa
Authorization Code + PKCE; o servidor valida o ID Token contra as chaves
oficiais do Google, `aud`, `iss`, `exp`, `iat`, nonce e `email_verified`.

O certificado TLS e o certificado RSA interno do protocolo TP3 têm funções
separadas. TLS autentica o domínio pela cadeia pública e pelo hostname; o
cliente também continua verificando o certificado RSA interno pinado em
`server/server.crt`, que deve ser obtido por canal confiável. Nunca distribua
`server/server.key`.

Iniciar o servidor:

```powershell
python -m server.servidor
```

Por padrão, o servidor escuta em `127.0.0.1:8888` e procura
`server/fullchain.pem` e `server/privkey.pem`. Configure `TP4_TLS_CERT_FILE` e
`TP4_TLS_KEY_FILE` para os caminhos reais do certificado Let's Encrypt. Configure
`TP3_HOST` e `TP3_PORT` para a interface e porta desejadas.

Iniciar um cliente de terminal (use um terminal por cliente):

```powershell
python chat_client.py --host chat.seudominio.com --oauth-client credentials.json
```

O chat aceita `/peers`, `/send UUID mensagem` e `/quit`. Para conectar a outro
host ou usar outro pin: `python chat_client.py --host HOST --port PORT --pin CAMINHO_DO_CERTIFICADO`.
Para testes com CA local, `--ca-file` adiciona uma autoridade confiável sem
desativar verificação de hostname/certificado.

Executar todos os testes unitários e de integração em memória:

```powershell
python -m unittest discover -v
```

## Organização

- `crypto_client.py`: X25519, ECDH, HKDF-SHA256, AES-128-GCM, frame E2E e anti-replay.
- `server_auth.py`: pin do certificado, handshake RSA-PSS e controles assinados.
- `framing.py`: framing TCP com prefixo uint32 big-endian.
- `network_client.py`: registro TCP, validação do servidor, controle de peers e envio/recepção E2E.
- `chat_client.py`: interface de terminal para demonstração com vários clientes.
- `server/servidor.py`: registro, rendezvous, validação e encaminhamento opaco.
- `server/test_server.py`: testes de integração reais entre `NetworkClient` e servidor local.
- `oidc_auth.py`: login Google OAuth Authorization Code + PKCE e validação do ID Token/JWKS.
- `tls_config.py`: configuração TLS 1.3 com validação da cadeia e do hostname.
- `tests/test_client.py`: testes unitários de criptografia, framing e handshake.
- `tests/test_oidc_auth.py`: testes do fluxo PKCE e das claims validadas pelo servidor.
- `INTEGRACAO.md`: especificação do protocolo compartilhado.

## Protocolo implementado

O cliente registra `client_id` (UUID v4, 16 bytes) e chave pública X25519 raw
(32 bytes). O handshake e as mensagens usam TCP com prefixo de comprimento de
4 bytes big-endian. O servidor responde com chave RSA DER, certificado X.509
DER, assinatura e salt; o cliente exige pin exato do certificado.

O material assinado é `pk_server_DER || pk_client || client_id || salt_srv`.
O digest SHA-256 é assinado com RSA-PSS, MGF1-SHA256 e salt PSS de 32 bytes.
Cada controle de peer é assinado pelo servidor e vinculado ao cliente que o
recebe, ao salt de handshake desse cliente e a uma sequência administrativa.

Cada handshake recebe um salt novo. O salt da sessão do cliente que acabou de
entrar é incluído nos anúncios `PEER_UP` assinados e usado pelos dois membros
daquele par. Assim, pares diferentes podem ter salts diferentes, e a
reconexão instala um salt e chaves novas. O segredo X25519 alimenta
HKDF-Extract/HKDF-Expand; os rótulos `A2B` e `B2A` derivam chaves AES distintas.
O menor UUID binário é A.

Um frame E2E contém `nonce(12) || sender(16) || recipient(16) || seq(8) ||
ciphertext || tag(16)`. O nonce é `IV_base(4) || seq(8)`, o AAD é
`sender || recipient || seq`, e o limite do texto claro é 4096 bytes.
O servidor verifica framing, associação do remetente à conexão e destinatário
ativo, e encaminha os bytes intactos. O destinatário rejeita replay e só avança
o contador após autenticação AES-GCM; o servidor não confia em contadores E2E
sem poder validar a tag e nunca possui as chaves AES.

## Limites de segurança

- Instale o certificado por canal confiável; aceitar qualquer certificado recebido
  eliminaria a autenticação do servidor.
- O servidor é o diretório confiável de chaves. A assinatura protege anúncios em
  trânsito, mas não protege contra o próprio servidor malicioso.
- O protocolo não fornece autenticação de usuários, anonimato de metadados,
  persistência, ratchet ou zeroização garantida de memória.
- `server/server.key` é uma chave privada sem senha para uso local do trabalho.
  Proteja o arquivo e não o envie, publique ou faça commit.
- O cliente e servidor devem ser usados em um único event loop; escritas TCP
  do cliente são serializadas pelo adaptador.
