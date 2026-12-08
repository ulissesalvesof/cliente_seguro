# Apresentação — versão da branch `ap3`

## Visão geral

Esta versão estende a mensageria E2E da branch `main` com as camadas exigidas
no TP4: TLS 1.3 no transporte e autenticação Google OAuth 2.0 / OpenID Connect.
O servidor só registra a sessão depois de validar o ID Token; depois disso, o
handshake E2E do TP3 ocorre dentro do canal TLS. O servidor continua sendo
relay e não decifra as mensagens E2E.

## Como a implementação funciona

1. Cliente e servidor negociam TLS 1.3. O cliente valida a cadeia de
   certificados e o hostname do servidor.
2. O servidor envia um desafio nonce OIDC.
3. O cliente abre o navegador e usa Authorization Code + PKCE, com escopos
   `openid email profile`.
4. O cliente entrega o ID Token ao servidor dentro do túnel TLS. O servidor
   valida a assinatura com as JWKS do Google e verifica emissor, audiência,
   expiração, `iat`, nonce e `email_verified`.
5. Somente após autenticação, o cliente envia UUIDv4 e chave pública X25519
   para o handshake do TP3. A resposta do servidor também é assinada e validada.
6. Os peers derivam chaves E2E com X25519 e HKDF-SHA256. Mensagens são cifradas
   com AES-128-GCM; o nonce é `IV_base || seq_no`.
7. O servidor valida o remetente e o destinatário e encaminha os frames
   cifrados sem descriptografá-los.

Os módulos principais são `tls_config.py` (TLS), `oidc_auth.py` (login e
validação OIDC), `network_client.py` (cliente TCP), `crypto_client.py` (E2E)
e `server/servidor.py` (autenticação, registro e relay).

## Relação com os requisitos do TP4

| Requisito | Situação nesta branch |
|---|---|
| TLS 1.3 obrigatório | **Implementado e coberto por testes.** |
| Certificado válido emitido pelo Let's Encrypt | **A configuração de produção aceita os arquivos do certificado; a demonstração local usa certificado de desenvolvimento.** Falta validar a implantação com certificado público real. |
| Validação de hostname e cadeia confiável | **Implementada.** O cliente não desativa validação. Para teste local, `--ca-file` adiciona a CA de teste; em produção, deve-se omitir essa opção e usar certificado confiável para o domínio. |
| Cipher suite recomendada AES-GCM | **TLS 1.3 é exigido; a suíte é negociada pelas configurações padrão do sistema.** O projeto não fixa uma cipher suite específica. |
| Authorization Code + PKCE e escopos solicitados | **Implementado.** |
| Validação JWKS, `iss`, `aud`, `exp`, `iat`, nonce e `email_verified` | **Implementada.** |
| E2E: X25519, HKDF-SHA256, AES-128-GCM, nonce com sequência | **Implementado e coberto por testes.** |
| Servidor incapaz de decifrar mensagens E2E | **Implementado pela arquitetura de relay opaco.** |
| Usuário sem autenticação rejeitado | **O servidor rejeita a sessão antes do registro; há testes com validador OIDC simulado.** |

### Estado da demonstração

O login Google real e a conexão local TLS 1.3 já foram executados com sucesso.
O teste local usou um certificado temporário confiado explicitamente pelo
cliente; isso comprova o fluxo TLS local, mas não comprova o requisito de um
certificado Let's Encrypt nem de hostname público. Para afirmar conformidade
completa do item TLS, ainda é necessário emitir/instalar o certificado para um
domínio acessível e repetir a conexão sem `--ca-file`.

Os testes de integração usam certificados locais e OIDC simulado. Eles não
substituem a apresentação do login real nem a validação do certificado público.

## Preparação e testes locais

Na raiz do projeto, no CMD:

```cmd
python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m unittest discover -v
python demo.py
```

Resultado registrado na suíte atual: **29 testes aprovados**. A demo local
verifica troca E2E, adulteração e replay; ela não inicia TLS nem faz login.

## Demonstração local já validada

Para repetir o teste local com o certificado de desenvolvimento criado
anteriormente, inicie o servidor em um CMD. Ajuste o `TP4_GOOGLE_CLIENT_ID`
com o Client ID da aplicação Google; não use nem compartilhe o `client_secret`.

```cmd
cd /d "C:\Users\uliss\OneDrive\Ambiente de Trabalho\cliente_seguro"
set "TP3_HOST=127.0.0.1"
set "TP3_PORT=8889"
set "TP4_GOOGLE_CLIENT_ID=SEU_CLIENT_ID.apps.googleusercontent.com"
set "TP4_TLS_CERT_FILE=%TEMP%\cliente_seguro_tp4_local_tls\local_tls_cert.pem"
set "TP4_TLS_KEY_FILE=%TEMP%\cliente_seguro_tp4_local_tls\local_tls_key.pem"
python -m server.servidor
```

Em outro CMD, rode um cliente com as credenciais OAuth Desktop app:

```cmd
cd /d "C:\Users\uliss\OneDrive\Ambiente de Trabalho\cliente_seguro"
python chat_client.py --host 127.0.0.1 --port 8889 --oauth-client "CAMINHO_DO_JSON_OAUTH" --ca-file "%TEMP%\cliente_seguro_tp4_local_tls\local_tls_cert.pem"
```

Deixe o servidor e o primeiro cliente abertos. Conecte outro cliente em um
terceiro CMD usando o mesmo comando. Em um dos chats, use `/peers`; depois
envie uma mensagem para o UUID do outro:

```text
/send UUID_DO_OUTRO Olá, teste E2E
```

Mostre que ambos os clientes completaram o login e que a mensagem aparece no
destinatário. Encerre os clientes com `/quit` e o servidor com `Ctrl+C`.
Mantenha o JSON OAuth e as chaves privadas em segredo.

## Demonstração com domínio e certificado público

Para cumprir o requisito de certificado público, o servidor deve ter um
hostname cujo DNS aponte para ele e um certificado TLS confiável válido para
esse hostname. O certificado de desenvolvimento e `--ca-file` são apenas para
teste local. Com os arquivos reais configurados no servidor, o cliente deve
conectar pelo hostname do certificado, sem `--ca-file`:

```cmd
python chat_client.py --host SEU_HOSTNAME --port 8889 --oauth-client "CAMINHO_DO_JSON_OAUTH"
```

Antes de apresentar como concluído, confirme que:

- o hostname resolve para o servidor e é acessível de fora da rede;
- o certificado foi emitido para esse hostname e pode ser renovado;
- a porta do serviço está acessível no firewall/rede;
- a conexão funciona sem `--ca-file`;
- o cliente negocia TLS 1.3;
- dois usuários autenticados conseguem trocar mensagens;
- uma conexão sem autenticação válida é rejeitada.

A configuração detalhada e os limites estão em [`INTEGRACAO.md`](../INTEGRACAO.md),
[`README.md`](../README.md) e [`TESTES_TP4.md`](../TESTES_TP4.md).
