# Guia dos principais códigos — branch `ap3`

Este guia mapeia o código da versão TP4 aos requisitos de TLS, Google OAuth /
OIDC e E2E. Os links apontam para a branch `ap3` do repositório.

## Em uma frase

O cliente primeiro estabelece TLS 1.3 e autentica o usuário via Google OIDC;
após a validação, executa o handshake TP3 e troca mensagens E2E que o servidor
encaminha sem descriptografar.

## 1. TLS 1.3 — proteger o transporte

| Requisito | Onde olhar | O que demonstrar |
|---|---|---|
| Contexto TLS do servidor | [`tls_config.py`, `create_server_context`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/tls_config.py#L6) | Define TLS 1.3 mínimo e carrega o certificado e a chave TLS configurados. |
| Cadeia confiável e hostname no cliente | [`tls_config.py`, `create_client_context`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/tls_config.py#L13) | Usa o contexto padrão de validação de servidor; uma CA local pode ser adicionada para teste, sem desligar a verificação. |
| Conexão pelo nome do host e checagem da versão negociada | [`network_client.py`, `NetworkClient.connect`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/network_client.py#L51) | Passa `server_hostname=host` e rejeita a conexão se não for TLS 1.3. |
| Certificado TLS configurável | [`server/servidor.py`, configuração e `main`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server/servidor.py#L40) | `TP4_TLS_CERT_FILE` e `TP4_TLS_KEY_FILE` apontam para os arquivos do certificado TLS. |
| Testes do canal | [`server/test_server.py`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server/test_server.py#L231) | Testa certificado não confiável e rejeição de TLS 1.2. |

**Estado a declarar:** TLS 1.3 e verificação do cliente estão implementados. A
demonstração local validou um certificado temporário confiado por `--ca-file`.
Isso não demonstra emissão Let's Encrypt nem hostname público. O requisito de
certificado público só fica comprovado após instalar um certificado confiável
para o domínio e conectar sem `--ca-file`.

O projeto exige TLS 1.3, mas não fixa uma cipher suite específica; a negociação
usa as configurações padrão do TLS do sistema. Não afirme uma suíte AES-GCM
específica sem observar a suíte negociada na conexão.

## 2. OAuth 2.0 / OIDC — autenticar a conta Google

| Requisito | Onde olhar | O que demonstrar |
|---|---|---|
| Authorization Code + PKCE e escopos | [`oidc_auth.py`, `authenticate_with_google`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/oidc_auth.py#L31) | Abre o navegador, protege a resposta com `state`, envia nonce e usa desafio PKCE S256 com escopos `openid email profile`. |
| Desafio emitido pelo servidor e envio do token | [`server/servidor.py`, `authenticate_connection`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server/servidor.py#L144) | O servidor cria nonce aleatório e só continua após validar o ID Token recebido dentro de TLS. |
| Assinatura JWT por JWKS e claims essenciais | [`oidc_auth.py`, `verify_google_id_token`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/oidc_auth.py#L144) | Usa JWKS Google; valida `iss`, `aud`, `exp`, `iat` e exige claims essenciais. |
| Nonce, `email_verified`, `sub` e e-mail | [`oidc_auth.py`, validações finais](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/oidc_auth.py#L184) | Compara o nonce em tempo constante e só aceita o e-mail quando `email_verified` é verdadeiro. |
| Sessão vinculada à identidade Google | [`server/servidor.py`, registro da sessão](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server/servidor.py#L277) | Registra `google_sub` e e-mail depois da autenticação. |
| Cobertura de fluxo e claims | [`tests/test_oidc_auth.py`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/tests/test_oidc_auth.py#L38) | Testa claims e fluxo PKCE/nonce; usa respostas simuladas nos testes. |

### Trecho de validação

Em `oidc_auth.py`, linhas 155–162:

```python
claims = jwt.decode(
    id_token,
    signing_key.key,
    algorithms=['RS256'],
    audience=audience,
    issuer=('accounts.google.com', 'https://accounts.google.com'),
    leeway=60,
    options={'require': ['exp', 'iat', 'iss', 'aud', 'sub']},
)
```

Depois da validação JWT, o código também limita a idade do token, compara o
nonce e exige `email_verified is True`.

## 3. E2E herdado do TP3 — proteger o conteúdo

| Requisito | Onde olhar | O que demonstrar |
|---|---|---|
| X25519 e UUIDv4 por sessão | [`crypto_client.py`, classe `Client`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/crypto_client.py#L44) | O cliente gera a identidade UUIDv4 e a chave efêmera X25519. |
| HKDF-SHA256 e chaves direcionais | [`crypto_client.py`, `_derive_peer`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/crypto_client.py#L71) | Deriva chaves AES independentes para envio e recepção. |
| AES-128-GCM, IV/seq e limite | [`crypto_client.py`, `encrypt`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/crypto_client.py#L101) | `nonce = IV_base(4) || seq_no(8)`; AAD vincula remetente, destinatário e sequência; plaintext até 4096 bytes. |
| Tag, destinatário e anti-replay | [`crypto_client.py`, `decrypt`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/crypto_client.py#L118) | Rejeita frame adulterado ou antigo e só atualiza o contador após autenticação GCM. |
| Handshake TP3 dentro de TLS | [`network_client.py`, continuação de `connect`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/network_client.py#L109) | Depois do sucesso OIDC, envia UUID/chave pública e valida a assinatura/pin interno do servidor. |
| Relay opaco | [`server/servidor.py`, `handle_e2e_traffic`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server/servidor.py#L301) | Valida remetente e destinatário, e retransmite o frame sem chamar a rotina de decifragem do cliente. |
| Testes integrados | [`server/test_server.py`](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server/test_server.py#L122) | Testa troca bidirecional, adulteração, replay, reconexão, spoofing, TLS e rejeição de OIDC inválido. |

## 4. Ordem completa do fluxo

1. `NetworkClient.connect` abre TCP sobre TLS 1.3 e confere a versão.
2. O servidor envia um desafio nonce.
3. `authenticate_with_google` inicia Authorization Code + PKCE no navegador.
4. O servidor valida assinatura e claims do ID Token. Falha de autenticação
   impede o registro da sessão.
5. O cliente envia UUIDv4 e chave X25519; o servidor responde com certificado,
   assinatura RSA-PSS e salt do protocolo TP3.
6. Os peers recebem controles assinados, derivam chaves E2E e trocam frames
   AES-GCM pelo relay.

## 5. Como demonstrar e como interpretar os testes

O login Google real e a conexão local já foram executados com sucesso. Para a
troca ao vivo, conecte dois clientes, use `/peers` e envie uma mensagem com
`/send UUID mensagem`. O destinatário recebe o texto; o servidor só encaminha
o frame cifrado.

Para repetir a suíte:

```cmd
python -m unittest discover -v
python demo.py
```

Os testes de integração usam certificados locais e um validador OIDC simulado;
eles não provam que o certificado público Let's Encrypt está instalado. A
demo `demo.py` exercita apenas a criptografia local.

## 6. Pendências e cautelas para a apresentação

- **Let's Encrypt:** instalar um certificado público emitido para o hostname
  que aponta ao servidor e repetir o cliente sem `--ca-file`.
- **Hostname:** conectar usando exatamente o nome presente no certificado,
  não `127.0.0.1`.
- **TLS vs. E2E:** TLS protege o trecho cliente-servidor e seus metadados
  contra observadores da rede; E2E protege o conteúdo contra o próprio relay.
- **Dois certificados com funções diferentes:** `fullchain.pem` / `privkey.pem`
  são a identidade TLS do domínio. `server/server.crt` e `server/server.key`
  são a identidade RSA interna do handshake TP3; não os confunda nem publique
  a chave privada.
- **Segredos:** nunca inclua JSON OAuth, `client_secret`, ID Tokens ou chaves
  privadas nos slides, nos logs ou em mensagens compartilhadas.

Mais detalhes de protocolo e comandos estão em [`INTEGRACAO.md`](../INTEGRACAO.md)
e [`TESTES_TP4.md`](../TESTES_TP4.md).
