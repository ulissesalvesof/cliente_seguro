# Servidor TLS/OIDC e relay E2E

`servidor.py` aceita apenas conexões TLS 1.3, autentica o usuário pelo Google
OIDC antes do registro TP3, e implementa rendezvous e relay. Mantém sessões,
claims verificados e chaves públicas X25519 em memória, mas não deriva chaves
AES nem decifra mensagens.

## Executar

Na raiz do projeto:

```powershell
python -m server.servidor
```

O padrão é `127.0.0.1:8888`. `TP3_HOST` e `TP3_PORT` configuram endereço e porta.
O servidor exige `TP4_TLS_CERT_FILE` e `TP4_TLS_KEY_FILE` apontando para um
certificado TLS válido para o hostname público (por exemplo, Let's Encrypt
`fullchain.pem` e `privkey.pem`). Sem certificado TLS, não inicia.
`TP4_GOOGLE_CLIENT_ID` deve ser configurado com o ID OAuth da aplicação.

Além do certificado TLS, o servidor carrega `server.crt` (DER) e `server.key`
(PEM) desta pasta ou gera o par RSA interno se ambos ainda não existem. Esse
par mantém a assinatura do handshake e dos controles TP3; não substitui TLS.
Se apenas um arquivo do par RSA existir, a inicialização falha para evitar
substituição acidental da identidade.

`server.key` é a chave privada RSA do servidor, sem senha nesta versão. Mantenha
o arquivo restrito ao servidor e nunca o compartilhe. Clientes recebem somente
o certificado público; instale uma cópia confiável de `server.crt` no cliente.

## Autenticação e fluxo

1. TLS 1.3 valida o certificado público e o hostname antes de qualquer frame.
2. O servidor envia um nonce de autenticação, e o cliente abre o navegador com
   scopes `openid email profile`, `state`, nonce e PKCE S256.
3. O cliente entrega o ID Token pelo túnel TLS. O servidor valida assinatura via
   JWKS do Google, emissor, audiência, expiração, idade de `iat`, nonce e
   `email_verified`; somente então aceita o registro TP3.
4. O cliente envia, em frame TLS, UUID v4 (16 bytes) e chave X25519 raw (32 bytes).
5. O servidor envia chave RSA pública DER, certificado interno DER, assinatura
   RSA-PSS e salt, dentro do túnel.
6. O cliente verifica o pin RSA interno e a assinatura sobre
   `SHA256(pk_server_DER || pk_client || client_id || salt)`.
7. Cada handshake recebe um salt aleatório novo. Anúncios e remoções de peers
   são assinados e vinculados ao cliente destinatário, ao salt da sessão do
   destinatário e a um contador monotônico. `PEER_UP` também leva o salt da
   sessão que iniciou aquele par, para que ambos derivem as mesmas chaves.
8. O servidor valida tamanho, remetente associado à conexão, destinatário ativo
   e consistência estrutural de nonce/contador antes de encaminhar o frame.
9. Desconexão remove a sessão e envia anúncio assinado de remoção aos peers.

Perfis autenticados são associados a `google_sub`, e-mail verificado e nome na
sessão em memória. O servidor não registra o ID Token, o e-mail ou o subject nos
logs. Configure o cliente com `--oauth-client credentials.json`; para produção,
use a cadeia de certificados confiável do sistema, sem `--ca-file`.

Frames E2E válidos têm de 68 a 4164 bytes. O destinatário verifica replay e a
tag AES-GCM antes de avançar o estado. O servidor não trata o contador recebido
como autenticado, pois não pode validar a tag sem quebrar a propriedade E2E;
isso evita que um frame forjado avance o estado do relay e bloqueie mensagens.

## Testes integrados

Da raiz:

```powershell
python -m unittest server.test_server -v
```

Os testes iniciam o servidor em uma porta local efêmera e cobrem TLS 1.3,
validação de CA/hostname, rejeição de OIDC inválido, handshake com pin RSA
interno, troca E2E, anúncio/remoção e reconexão, bitflip, replay, spoofing de
remetente e framing inválido. Os testes de claims Google são simulados e não
fazem login real nem acessam JWKS; não é necessário iniciar um servidor
separado nem configurar credenciais para rodar a suíte.
