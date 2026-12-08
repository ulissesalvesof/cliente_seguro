# Mapa dos arquivos e requisitos — `main` e `ap3`

Este guia explica a função dos arquivos versionados em cada branch e aponta
quais requisitos cada um implementa, documenta ou testa. A lista está dividida
por projeto para não confundir a versão TP3 (`main`) com a extensão TP4 (`ap3`).
Os links de código abrem a branch correspondente no GitHub.

## Como ler

- **Implementa**: contém lógica executável relacionada ao requisito.
- **Testa**: verifica comportamento da implementação, normalmente em ambiente
  local ou simulado.
- **Documenta**: explica o requisito ou como executar o sistema, mas não o
  implementa por si só.
- **Infraestrutura**: auxilia execução, empacotamento ou organização do projeto.

---

# Projeto 1 — branch `main` (TP3)

## O que esta versão entrega

A branch `main` contém o núcleo da mensageria E2E: X25519, derivação de chaves
com HKDF-SHA256, AES-128-GCM, proteção contra replay, handshake autenticado do
protocolo e servidor relay. **Não contém TLS 1.3 nem autenticação Google
OAuth/OIDC do TP4.**

## Arquivos versionados em `main`

| Arquivo | O que contém | Requisito/uso |
|---|---|---|
| [`.gitignore` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/.gitignore) | Regras para não versionar caches, ambientes locais e chaves privadas. | Infraestrutura e proteção de material privado; não implementa protocolo. |
| [`README.md` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/README.md) | Instalação, execução do servidor e clientes, arquitetura e limites do TP3. | Documenta instalação e demonstração; explicita ausência de autenticação de usuário. |
| [`EXPLICACAO_COMPLETA.md` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/EXPLICACAO_COMPLETA.md) | Explicação conceitual do projeto, componentes e fluxo. | Material de estudo/apresentação; não implementa requisitos por si só. |
| [`INTEGRACAO.md` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/INTEGRACAO.md) | Formato do protocolo, framing, handshake, controles, E2E e limites. | Especificação/documentação do protocolo TP3. |
| [`chat_client.py` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/chat_client.py) | Interface de terminal para conectar usuários, listar peers e enviar mensagens. | Demonstração funcional da conversa; não fornece TLS nem login Google. |
| [`crypto_client.py` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/crypto_client.py) | Identidade UUIDv4, chaves X25519, derivação HKDF-SHA256, AES-128-GCM, nonce, limite de plaintext e anti-replay. | **Implementa E2E** e os controles de integridade/autenticidade da mensagem. |
| [`demo.py` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/demo.py) | Demonstra troca E2E em memória entre clientes de teste, incluindo adulteração e replay. | Demonstra propriedades criptográficas; não inicia servidor, TLS ou OAuth. |
| [`framing.py` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/framing.py) | Codificação/leitura de frames TCP com prefixo de comprimento e validação de limites. | Implementa framing robusto; não é criptografia. |
| [`network_client.py` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/network_client.py) | Conecta ao servidor, troca frames e processa controles e mensagens dos peers. | Integra cliente E2E com TCP; nesta branch o canal não é TLS. |
| [`server_auth.py` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/server_auth.py) | Valida o certificado interno pinado e assinatura RSA-PSS; assina/verifica anúncios de peer. | Autentica o servidor e controles do protocolo TP3. O pin **não substitui TLS** e não cifra o transporte. |
| [`server/servidor.py` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/server/servidor.py) | Registra sessões, distribui chaves públicas, anuncia desconexões e retransmite frames E2E. | Implementa rendezvous e relay opaco; não autentica usuários Google e não oferece TLS TP4. |
| [`server/server.crt` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/server/server.crt) | Certificado público interno usado como identidade/pin RSA do protocolo. | Usado no handshake TP3; **não é certificado Let's Encrypt nem certificado TLS público do domínio**. |
| [`server/README.md` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/server/README.md) | Instruções e descrição do servidor TP3. | Documenta configuração e testes do servidor. |
| [`server/test_server.py` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/server/test_server.py) | Testes de integração entre servidor e cliente. | Testa troca E2E, reconexão, adulteração, replay, spoofing e framing. |
| [`server/__init__.py` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/server/__init__.py) | Marca `server` como pacote Python. | Infraestrutura de importação; sem requisito de segurança próprio. |
| [`tests/test_client.py` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/tests/test_client.py) | Testes unitários de cifra/decifra, limites, framing e handshake. | Evidência automatizada dos requisitos E2E e do protocolo. |
| [`tests/__init__.py` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/tests/__init__.py) | Marca `tests` como pacote Python. | Infraestrutura de testes. |
| [`requirements.txt` — main](https://github.com/ulissesalvesof/cliente_seguro/blob/main/requirements.txt) | Dependência criptográfica `cryptography`. | Declara dependências da implementação TP3. |

### Observação sobre a chave do servidor

`server/server.key` é uma chave privada local que pode ser gerada pelo
servidor; ela não faz parte dos arquivos versionados listados acima. Não a
publique nem a envie. `server/server.crt` é somente a parte pública da
identidade RSA interna do handshake.

---

# Projeto 2 — branch `ap3` (TP3 + TP4)

## O que esta versão acrescenta

A branch `ap3` preserva os componentes E2E da `main` e acrescenta TLS 1.3 no
canal cliente-servidor e autenticação Google OAuth 2.0 / OIDC. O login real e
uma conexão TLS local foram executados com sucesso. A execução local usou um
certificado de desenvolvimento confiado explicitamente pelo cliente; ainda não
comprova um certificado público Let's Encrypt para hostname público.

## Arquivos presentes também em `main`, com o papel na versão `ap3`

| Arquivo | O que contém nesta versão | Requisito/uso |
|---|---|---|
| [`.gitignore` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/.gitignore) | Ignora chaves privadas, caches e arquivos locais. | Higiene do repositório e proteção de segredos. |
| [`README.md` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/README.md) | Instruções de instalação, configuração TLS/OIDC, execução e protocolo. | Documenta como configurar certificados e Client ID; não realiza a configuração automaticamente. |
| [`EXPLICACAO_COMPLETA.md` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/EXPLICACAO_COMPLETA.md) | Guia de arquitetura, criptografia e fluxo do sistema. | Documenta os componentes TP3/TP4 e as limitações conhecidas. |
| [`INTEGRACAO.md` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/INTEGRACAO.md) | Especificação dos frames, handshake, OIDC, controles assinados e E2E. | Documenta a integração de TLS/OIDC com o protocolo TP3. |
| [`chat_client.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/chat_client.py) | Interface terminal, opções de host/porta, credenciais OAuth e CA adicional de teste. | Permite demonstrar login e troca de mensagens em mais de um cliente. |
| [`crypto_client.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/crypto_client.py) | O mesmo núcleo E2E: X25519, HKDF-SHA256, AES-128-GCM, nonce e anti-replay; inclui rederivação segura em atualização de peer. | Implementa E2E herdado do TP3. TLS/OIDC são camadas separadas. |
| [`demo.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/demo.py) | Demonstra E2E em memória, sem rede. | Demonstra cifra, autenticação de mensagem e replay; não comprova TLS nem login. |
| [`framing.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/framing.py) | Framing TCP e validação de tamanho/leituras parciais. | Transporte de frames de aplicação dentro do túnel TLS. |
| [`network_client.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/network_client.py) | Abre TLS 1.3, executa o fluxo OIDC, registra o cliente TP3, valida controles e envia/recebe frames E2E. | Integra transporte TLS, login e mensageria. |
| [`server_auth.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server_auth.py) | Mantém pin e assinatura RSA-PSS do handshake interno e controles administrativos. | Defesa adicional/autenticação interna do protocolo; não substitui certificado TLS. |
| [`server/servidor.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server/servidor.py) | Exige TLS, valida OIDC antes de registrar sessão e então opera como rendezvous/relay E2E. | Implementa a integração principal TP4 e o relay TP3. |
| [`server/server.crt` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server/server.crt) | Certificado público da identidade RSA interna do protocolo TP3. | Serve para pin/assinatura interna; **não é o certificado TLS Let's Encrypt**. |
| [`server/README.md` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server/README.md) | Passos de configuração do servidor, certificados, OAuth, fluxo e testes. | Guia de configuração operacional do TP4. |
| [`server/test_server.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server/test_server.py) | Integração cliente-servidor com TLS de teste e validador OIDC simulado. | Testa TLS 1.3, rejeição de TLS 1.2/certificado não confiável, OIDC inválido e controles E2E. |
| [`server/__init__.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/server/__init__.py) | Marca `server` como pacote Python. | Infraestrutura de importação. |
| [`tests/test_client.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/tests/test_client.py) | Testes unitários de E2E, framing e handshake. | Testa cifragem, integridade, anti-replay, limites e atualizações de peer. |
| [`tests/__init__.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/tests/__init__.py) | Marca `tests` como pacote Python. | Infraestrutura de testes. |
| [`requirements.txt` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/requirements.txt) | Dependências `cryptography` e `PyJWT[crypto]`. | Inclui suporte à validação JWT/JWKS além da criptografia TP3. |

## Arquivos adicionados em `ap3`

| Arquivo | O que contém | Requisito/uso |
|---|---|---|
| [`oidc_auth.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/oidc_auth.py) | Authorization Code + PKCE, escopos Google, callback local, troca do código e validação do ID Token via JWKS. | **Implementa OAuth/OIDC:** valida assinatura, `iss`, `aud`, `exp`, `iat`, nonce e `email_verified`. |
| [`tls_config.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/tls_config.py) | Constrói contextos TLS de servidor e cliente, exige TLS 1.3 e valida certificados no cliente. | **Implementa a configuração TLS.** A emissão/renovação do certificado público é operacional, fora deste módulo. |
| [`tests/test_oidc_auth.py` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/tests/test_oidc_auth.py) | Testes de claims, nonce, audiência e Authorization Code + PKCE com dependências simuladas. | Testa OIDC sem fazer login real ou depender das JWKS durante os testes. |
| [`TESTES_TP4.md` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/TESTES_TP4.md) | Comandos e resumo de testes, incluindo instruções para demo TP4. | Documenta como verificar a implementação; não executa nem substitui testes. |
| [`python` — ap3](https://github.com/ulissesalvesof/cliente_seguro/blob/ap3/python) | Arquivo vazio, sem conteúdo executável. | **Não implementa requisito**; não é usado pelo fluxo do projeto. |

### Certificados distintos em `ap3`

- `TP4_TLS_CERT_FILE` / `TP4_TLS_KEY_FILE`: certificado e chave que protegem
  TLS para o hostname. Para a apresentação pública, precisam corresponder a
  um certificado confiável válido para o domínio.
- `server/server.crt` / `server/server.key`: certificado e chave RSA internos
  do protocolo TP3, usados no handshake assinado e nos controles de peer.

Não confunda as duas identidades e nunca compartilhe chaves privadas, JSON
OAuth, `client_secret` ou ID Tokens.

## Resumo rápido — requisitos por projeto

| Requisito | `main` | `ap3` |
|---|---|---|
| X25519, HKDF-SHA256 e AES-128-GCM | Implementado | Implementado |
| Nonce com sequência e anti-replay no destinatário | Implementado | Implementado |
| Servidor relay sem decifrar E2E | Implementado | Implementado |
| TLS 1.3 cliente-servidor | Não implementado | Implementado; teste local usa certificado de teste |
| Certificado público Let's Encrypt e hostname público | Não implementado | Ainda precisa ser configurado e validado na implantação |
| Google OAuth/OIDC + PKCE e validação do ID Token | Não implementado | Implementado; testes unitários usam simulações |

## Execução de testes em `ap3`

Na raiz do projeto:

```cmd
python -m unittest discover -v
python demo.py
```

Os testes confirmam os comportamentos cobertos localmente. Para comprovar a
parte pública do requisito TLS, ainda é necessário usar o hostname e
certificado confiável reais, conectar sem `--ca-file` e validar a troca com
dois clientes.
