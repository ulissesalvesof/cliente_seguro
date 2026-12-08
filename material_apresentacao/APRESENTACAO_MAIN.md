# Apresentação — versão da branch `main`

## Visão geral

Esta versão implementa a base de mensageria segura E2E do TP3. Os clientes
estabelecem chaves entre si, cifram as mensagens ponta a ponta e usam um
servidor de rendezvous/relay para descobrir peers e encaminhar os frames. O
servidor não possui as chaves AES e encaminha os frames sem decifrá-los.

> **Escopo importante:** a branch `main` não contém a camada TP4 de TLS 1.3
> para o canal nem autenticação Google OAuth/OIDC. Portanto, esta versão não
> satisfaz sozinha os requisitos específicos de TLS e OIDC do TP4. O README
> desta branch a identifica como implementação TP3.

## Como a implementação funciona

1. Cada cliente recebe um UUIDv4 e gera uma chave efêmera X25519.
2. O cliente envia o UUID e a chave pública ao servidor.
3. O servidor devolve sua chave/certificado interno, uma assinatura RSA-PSS e
   um salt. O cliente verifica a assinatura e o certificado pinado.
4. Quando dois clientes estão conectados, o servidor distribui anúncios de
   peer assinados. Os clientes validam os controles e derivam chaves E2E.
5. Os clientes usam X25519, HKDF-SHA256 e AES-128-GCM para cifrar e autenticar
   mensagens. O nonce combina um prefixo IV com o contador de sequência.
6. O servidor verifica a estrutura, a identidade do remetente e o destinatário
   ativo, e encaminha os bytes cifrados. A validação final da tag e a proteção
   contra replay acontecem no destinatário.

O framing TCP usa um prefixo de comprimento de quatro bytes. O texto claro é
limitado a 4096 bytes. A documentação de protocolo e limites está em
[`README.md`](../README.md) e [`INTEGRACAO.md`](../INTEGRACAO.md).

## Relação com os requisitos do TP4

| Requisito | Situação nesta branch |
|---|---|
| TLS 1.3 obrigatório no canal | **Não implementado.** A conexão cliente-servidor não tem a camada TLS do TP4. |
| Certificado X.509 público do Let's Encrypt | **Não implementado.** O certificado interno usado para pin/assinatura do protocolo não é um certificado TLS público. |
| Validação de cadeia e hostname no cliente | **Não implementada como validação TLS.** O pin do certificado interno autentica o servidor no handshake do protocolo, mas não substitui TLS. |
| Login Google OAuth/OIDC e Authorization Code + PKCE | **Não implementado.** O cadastro usa apenas o UUIDv4 interno. |
| Validação de ID Token e claims Google | **Não implementada.** |
| E2E: X25519, HKDF-SHA256, AES-128-GCM, nonce com sequência | **Implementado.** |
| Relay sem descriptografia pelo servidor | **Implementado.** |
| Rejeição de replay, adulteração e spoofing | **Coberta pelos testes locais.** |

## Demonstração sugerida

Use dois terminais no mesmo ambiente controlado. Esta versão não oferece
proteção TLS no transporte; não a exponha à internet nem use-a para transmitir
credenciais ou dados sensíveis.

No primeiro terminal, na raiz do repositório:

```cmd
python -m server.servidor
```

No segundo terminal, execute um cliente:

```cmd
python chat_client.py
```

Abra um terceiro terminal e execute outro cliente:

```cmd
python chat_client.py
```

Em um cliente, use `/peers` para obter o UUID do outro e envie uma mensagem:

```text
/send UUID_DO_OUTRO mensagem de teste
```

Use `/quit` para encerrar cada cliente e `Ctrl+C` para encerrar o servidor.
Se o ambiente ainda não tiver as dependências instaladas, consulte a seção
Instalação do README desta branch.

## O que mostrar ao professor

- Que as mensagens são cifradas pelo cliente antes de chegar ao relay.
- Que o destinatário autentica a mensagem e rejeita alterações/replays.
- Que o servidor roteia frames e não implementa decifragem E2E.
- Que o certificado pinado do protocolo é uma identidade interna do TP3, não
  um certificado TLS confiável para domínio.

Não apresente esta branch como tendo TLS ou login Google. Para demonstrar os
requisitos TP4, use a versão descrita em [`APRESENTACAO_AP3.md`](./APRESENTACAO_AP3.md).

## Testes

Na raiz do repositório:

```cmd
python -m unittest discover -v
python demo.py
```

Os testes são evidência de comportamento em ambiente local; não representam
uma implantação TLS pública nem autenticação real Google.
