# Explicação completa do projeto

## 1. Objetivo

Este projeto implementa um sistema de mensageria com criptografia ponta a ponta
(E2E). O cliente cifra a mensagem antes de enviá-la; o servidor encaminha os
bytes ao destinatário sem conhecer as chaves AES e sem decifrar o conteúdo.

O canal cliente-servidor exige TLS 1.3 com certificado de domínio confiável e
validação de hostname. Antes do registro, o servidor autentica a conta Google
via OIDC. O servidor ainda apresenta uma identidade RSA interna pinada, assina
o handshake e distribui as chaves públicas efêmeras dos clientes.

O sistema contém o núcleo criptográfico, um cliente TCP, o servidor relay,
uma interface de chat de terminal, documentação e testes unitários e de
integração. Não há interface gráfica.

## 2. Componentes e arquivos

### `crypto_client.py`

Implementa o núcleo E2E:

- `Client` representa uma sessão de cliente. Cria um UUID v4 e um par de chaves
  X25519 efêmero. A chave privada permanece no cliente.
- `add_peer` instala um peer e deriva as chaves compartilhadas. Deve ser chamado
  somente depois de autenticar o anúncio recebido do servidor.
- `update_peer` substitui o estado criptográfico quando chega uma nova chave
  pública autenticada para uma sessão diferente. A substituição cria chaves,
  contador e nonce novos.
- `remove_peer` elimina o estado criptográfico daquele peer.
- `encrypt` gera um frame E2E; `decrypt` valida o frame e retorna o UUID do
  remetente e o conteúdo decifrado.
- `close` descarta as referências locais ao estado e à chave privada. Python
  não garante a limpeza física imediata dos bytes da memória.

Cada peer mantém suas próprias chaves AES de envio e recebimento, prefixos de
nonce e contadores. Os contadores começam em zero no envio e em -1 no
recebimento.

### `server_auth.py`

Contém as funções para:

- carregar certificados X.509 em DER ou PEM;
- validar o certificado recebido contra um certificado pinado;
- validar a assinatura RSA-PSS do handshake;
- construir, assinar e verificar anúncios e remoções de peers.

As mensagens de controle assinadas ficam vinculadas ao destinatário e ao salt
da sessão. Isso permite detectar alteração ou repetição de controles em trânsito.
Não protege contra o próprio servidor malicioso, que possui a chave privada RSA.

### `framing.py`

Implementa o framing TCP usado pelo cliente. Cada corpo é precedido por um
inteiro sem sinal de 4 bytes, em ordem big-endian, indicando o tamanho do corpo
(sem contar o próprio prefixo).

`read_frame` lê exatamente o prefixo e o corpo, aplica limite e timeout, e
transforma leitura incompleta em erro de protocolo. `pack_frame` e
`write_frame` constroem e enviam frames.

### `network_client.py`

Adapta o núcleo criptográfico à conexão TCP:

- `NetworkClient.connect` exige TLS 1.3 e valida a cadeia/hostname, executa o
  login OIDC, registra o UUID e a chave X25519 e valida o handshake RSA interno;
- `send` cifra a mensagem usando o peer e envia o frame;
- `receive_event` recebe um anúncio de peer, uma remoção ou uma mensagem E2E;
- anúncios e remoções só alteram o estado do cliente depois de validar a
  assinatura e a sequência administrativa;
- um lock serializa as escritas na conexão;
- `close` encerra a conexão e descarta o estado do cliente.

### `chat_client.py`

Fornece uma interface de terminal para apresentação:

- abre o login Google no navegador, conecta ao domínio TLS e verifica o
  certificado RSA interno configurado como pin;
- exibe o ID próprio e os peers que entram ou saem;
- recebe mensagens e as decodifica como UTF-8;
- envia mensagens com `/send UUID mensagem`;
- lista os peers com `/peers` e encerra com `/quit`.

Pode ser iniciado em mais de um terminal para conectar vários clientes.

### `server/servidor.py`

Implementa o servidor TLS:

- carrega a identidade RSA e o certificado ou os gera se ambos não existirem;
- exige um certificado de servidor TLS 1.3 fornecido por uma AC confiável;
- emite um nonce de autenticação e só registra clientes após validar o ID Token
  Google com as chaves JWKS, audiência, emissor, expiração, `iat`, nonce e
  `email_verified`;
- associa `google_sub`, e-mail verificado e nome à sessão em memória;
- limita o número de clientes ativos e verifica o tamanho dos frames;
- registra UUID e chave pública X25519;
- assina o handshake e os controles de atualização dos peers;
- envia anúncios de peers existentes e notifica os clientes conectados quando
  um peer entra ou sai;
- valida que o remetente do frame E2E corresponde ao cliente daquela conexão e
  que o destinatário está conectado;
- encaminha os frames E2E intactos, sem decifrá-los;
- remove a sessão e notifica os peers quando a conexão termina.

O servidor padrão escuta em `127.0.0.1:8888`. Variáveis de ambiente
`TP3_HOST` e `TP3_PORT` permitem configurar endereço e porta. `TP4_TLS_CERT_FILE`,
`TP4_TLS_KEY_FILE` e `TP4_GOOGLE_CLIENT_ID` são obrigatórios para o servidor.

### `oidc_auth.py` e `tls_config.py`

`oidc_auth.py` implementa Authorization Code + PKCE S256 com callback local,
escopos `openid email profile` e validação de ID Token Google via JWKS. O
servidor exige token emitido há no máximo 10 minutos.
`tls_config.py` constrói contextos TLS 1.3; o cliente usa as CAs confiáveis do
sistema e valida o hostname, e uma CA adicional só pode ser adicionada para
testes sem desligar a verificação.

### `server/server.crt` e `server/server.key`

`server.crt` é a identidade RSA interna DER usada pelo cliente como pin;
ela é separada do certificado TLS público configurado na implantação.
`server.key` é a chave privada RSA correspondente, em PEM. A chave privada não
deve ser enviada aos clientes nem compartilhada. O `.gitignore` exclui
`server/server.key` do controle de versão, mas ainda é necessário verificar
manualmente o conteúdo de qualquer ZIP ou entrega.

Se somente um dos dois arquivos existir ou se a chave não corresponder ao
certificado, a inicialização do servidor falha em vez de substituir a
identidade silenciosamente.

### Testes, demo e documentação

- `tests/test_client.py`: testes do núcleo criptográfico, framing e handshake.
- `server/test_server.py`: testes de integração entre `NetworkClient` e o
  servidor real, iniciando-o em uma porta local temporária.
- `tests/test_oidc_auth.py`: testes das regras de validação de claims OIDC.
- `demo.py`: simulação criptográfica em memória, sem conexão TCP nem servidor.
- `README.md`: comandos gerais de instalação, execução e testes.
- `server/README.md`: operação do servidor.
- `INTEGRACAO.md`: especificação técnica do protocolo usado pelos dois lados.
- `requirements.txt`: dependência `cryptography==50.0.0`.

## 3. Criptografia E2E

### Identidades e chaves

Cada cliente usa:

- UUID v4, transmitido como 16 bytes;
- chave pública X25519 raw de 32 bytes;
- chave privada X25519 efêmera, que nunca é enviada ao servidor.

Quando A recebe a chave pública de B, calcula:

`Z_AB = X25519(sk_A, pk_B)`

B calcula o mesmo segredo usando sua chave privada e a chave pública de A.
O segredo `Z_AB` não é enviado pela rede.

### Derivação das chaves simétricas

Cada handshake recebe um `salt_srv` aleatório e novo. Quando um cliente entra,
o servidor inclui o salt desse registro nos anúncios assinados aos dois membros
de cada novo par. Assim, os dois lados usam o mesmo salt para aquele par.
Pares anteriores mantêm seu salt enquanto as sessões permanecem ativas. Em uma
reconexão, o novo handshake e a nova chave X25519 resultam em novo estado E2E.

1. `PRK = HMAC-SHA256(pair_salt, Z_AB)` (HKDF-Extract), onde `pair_salt` é o
   salt do handshake do cliente que entrou no par e foi distribuído em `PEER_UP`.
2. HKDF-Expand com `info = "A2B"` deriva uma chave AES de 16 bytes.
3. HKDF-Expand com `info = "B2A"` deriva outra chave AES de 16 bytes.
4. O UUID binário menor define A e o maior define B, de modo que ambos atribuam
   as mesmas chaves às direções de envio e recebimento.

As chaves de envio e recebimento são diferentes. As chaves são específicas para
o par de clientes; não existe uma chave AES global.

### Cifragem e autenticação da mensagem

O algoritmo é AES-128-GCM. Além de cifrar o texto, GCM produz uma tag de
autenticação de 16 bytes. Se o ciphertext, a tag ou os dados autenticados forem
alterados, a decifragem falha.

O limite de 4096 bytes refere-se ao texto em bytes, não ao número de caracteres.
Uma mensagem UTF-8 pode ocupar mais bytes que caracteres.

## 4. Formatos transmitidos

### Framing TCP

Todo frame TCP usa:

`comprimento(4 bytes, uint32 big-endian) || corpo`

TCP é um fluxo de bytes; não preserva os limites de mensagens. Uma chamada de
leitura pode receber parte de um frame ou mais de um. Por isso, o leitor consome
exatamente o prefixo e depois exatamente o tamanho indicado, validando-o antes
de ler o corpo.

### Registro e handshake

O cliente envia um frame de registro com 48 bytes:

`client_id(16) || pk_client_X25519(32)`

O corpo da resposta do servidor é:

`len(pk_server_DER)(4) || pk_server_DER || len(cert_DER)(4) || cert_DER || len(signature)(2) || signature || salt_srv(16)`

O cliente:

1. confere se o certificado recebido corresponde ao pin local;
2. verifica que a chave RSA informada corresponde à chave do certificado;
3. verifica a assinatura sobre o material:

   `pk_server_DER || pk_client_X25519 || client_id || salt_srv`

A assinatura usa SHA-256, RSA-PSS, MGF1 com SHA-256 e salt PSS de 32 bytes.
O certificado autoassinado não é confiável apenas por ter sido recebido: o pin
deve ser instalado por um canal confiável.

### Controles de peer

Os anúncios e remoções são frames separados, prefixados com o comprimento TCP.
O corpo contém:

- marcador `TP3C`;
- operação (`PEER_UP` ou `PEER_DOWN`);
- contador administrativo de 64 bits;
- UUID do peer;
- chave pública X25519 de 32 bytes quando a operação é `PEER_UP`;
- salt de 16 bytes do handshake que iniciou o par, também em `PEER_UP`;
- assinatura RSA-PSS do servidor.

A assinatura cobre também o UUID destinatário do controle e o salt de handshake
desse destinatário. No `PEER_UP`, cobre o salt do par e a chave anunciada.
O cliente verifica a assinatura e rejeita contadores repetidos ou antigos antes
de instalar ou remover um peer.

### Frame E2E

O corpo de cada frame E2E é:

`nonce(12) || sender_id(16) || recipient_id(16) || seq_no(8) || ciphertext || tag(16)`

Campos:

- nonce: prefixo IV de 4 bytes seguido do contador de 8 bytes big-endian;
- AAD: `sender_id || recipient_id || seq_no`;
- texto cifrado e tag: resultado da operação AES-GCM.

O cabeçalho tem 52 bytes; com a tag, o overhead mínimo é 68 bytes. Assim, um
texto vazio produz corpo de 68 bytes e um texto de 4096 bytes produz corpo de
4164 bytes. O prefixo TCP de 4 bytes fica fora desse tamanho.

## 5. Contadores, nonce e replay

Cada direção de cada par tem um contador próprio. O primeiro envio usa
`seq_no = 0`. O contador é incorporado ao nonce para evitar repetir o nonce com
a mesma chave AES.

No envio, o contador é reservado antes da cifragem. Se houver erro ao enviar,
o valor não deve ser reutilizado. O contador não volta a zero durante a mesma
sessão/chave; ao esgotar o espaço uint64, é necessário criar uma nova sessão.

No recebimento, o cliente rejeita `seq_no` menor ou igual ao último valor
autenticado. Ele só atualiza o contador e fixa o prefixo IV depois de a tag GCM
ser validada. Assim, uma mensagem adulterada não avança o estado.

O servidor não tem a chave AES e não consegue validar a tag. Por isso, ele não
deve avançar o estado de replay confiando apenas no contador: um frame forjado
com sequência alta poderia bloquear mensagens legítimas. A rejeição definitiva
de replay fica com o destinatário, que pode autenticar a mensagem.

## 6. Fluxo completo

1. O servidor carrega sua chave RSA e certificado.
2. O cliente cria UUID e chave X25519 e abre a conexão TCP.
3. O cliente envia o registro; o servidor responde com certificado, chave RSA
   pública, assinatura e salt.
4. O cliente verifica o pin e a assinatura antes de confiar na sessão.
5. O servidor envia controles assinados com os peers conectados.
6. O cliente valida cada controle e deriva as chaves E2E para os peers.
7. O remetente cifra a mensagem e envia o frame ao servidor.
8. O servidor valida framing, remetente e destinatário, e encaminha os bytes.
9. O destinatário verifica tamanho, IDs, sequência, nonce e tag GCM; só então
   disponibiliza o texto decifrado à aplicação.
10. Na desconexão, o servidor remove a sessão e notifica os demais clientes.

## 7. O que o servidor consegue ver

TLS esconde o tráfego e seus metadados de observadores entre cliente e
servidor. O próprio servidor ainda vê metadados necessários para encaminhar e
validar frames:

- IDs do remetente e destinatário;
- tamanho do frame;
- contador e nonce;
- horários, endereços de rede e padrões de tráfego.

Portanto, E2E protege o conteúdo, mas não fornece anonimato nem esconde
metadados.

## 8. Segurança e limitações

- **Confiança no servidor:** controles assinados protegem anúncios contra
  adulteração por terceiros, mas o servidor é o diretório confiável. Um servidor
  malicioso pode anunciar uma chave falsa e assinar o anúncio.
- **Identidade de usuário:** OIDC autentica uma conta Google com e-mail
  verificado; não prova nome civil nem identidade fora do Google.
- **TLS:** proteção requer certificado válido para o hostname e renovação
  operacional do certificado da AC. TLS não oculta metadados do servidor.
- **OAuth:** o servidor depende do `TP4_GOOGLE_CLIENT_ID` correto e da
  disponibilidade das chaves JWKS do Google. O JSON de credenciais OAuth é de
  configuração local, não deve ser enviado no repositório.
- **Pin:** a segurança do handshake depende da distribuição inicial confiável
  de `server.crt`.
- **Salt compartilhado por par:** os membros usam o mesmo salt anunciado pelo
  servidor no controle assinado. O salt não é uma chave secreta; a proteção
  principal vem do segredo X25519.
- **Forward secrecy:** as chaves X25519 são efêmeras e novas em reconexões, mas
  não há ratchet. Capturar a chave privada efêmera de uma sessão ativa pode
  comprometer as mensagens daquela sessão.
- **Memória:** `close` descarta referências, mas Python não garante zeroização
  física dos bytes.
- **Persistência:** chaves e contadores não são persistidos; reconexões criam
  novas chaves e estado.
- **Concorrência:** o uso previsto é em um único event loop. Escritas do cliente
  são serializadas; não se deve acessar a mesma sessão simultaneamente de
  threads independentes.
- **Chave privada do servidor:** `server/server.key` não deve ser distribuída,
  publicada ou incluída em arquivos de entrega.

## 9. Instalação, execução e testes

Na raiz do projeto, no PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Executar a demo local em memória:

```powershell
python demo.py
```

Executar o servidor e abrir clientes interativos em terminais separados:

```powershell
# Configure no servidor as variáveis TP4_TLS_CERT_FILE,
# TP4_TLS_KEY_FILE e TP4_GOOGLE_CLIENT_ID.
python -m server.servidor
python chat_client.py --host chat.seudominio.com --oauth-client credentials.json
```

Use `/peers` para listar os IDs conectados, `/send UUID mensagem` para enviar e
`/quit` para sair. O arquivo `credentials.json` deve ser um cliente OAuth
**Desktop app** criado no Google Cloud; configure a conta como usuário de teste
na tela de consentimento, se o app ainda estiver em modo de teste. O servidor
precisa de um certificado Let's Encrypt válido para `chat.seudominio.com`.
Para outro servidor, use `--host`, `--port`, `--pin` e, em teste local, `--ca-file`.

Executar todos os testes:

```powershell
python -m unittest discover -v
```

Os testes integrados iniciam um servidor em uma porta local temporária; não é
necessário iniciar o servidor manualmente antes de rodá-los.

## 10. O que os testes demonstram

Os testes unitários verificam:

- troca bidirecional e separação das chaves por direção;
- mensagens vazias, UTF-8 e no limite de 4096 bytes;
- rejeição de replay, adulteração, salt diferente, peer desconhecido e excesso
  de tamanho;
- ausência de avanço do estado quando a autenticação falha;
- reconexão com novas chaves;
- framing fragmentado, concatenado, incompleto, inválido e timeout;
- certificado pinado e assinatura correta/incorreta.
- validação de `iss`, `aud`, `iat`, nonce, `email_verified` e perfil OIDC.
- Authorization Code + PKCE, incluindo `state`, nonce e troca do código.

Os testes integrados verificam:

- handshake pinado e troca E2E nos dois sentidos;
- anúncio de peer e reconexão com o mesmo UUID, mas novas chaves;
- detecção de bitflip pelo destinatário;
- rejeição de replay sem envenenar o estado;
- encerramento de conexão após tentativa de falsificar o remetente;
- fechamento seguro diante de framing inválido.
- TLS 1.3 com validação da CA e hostname;
- rejeição de conexões TLS 1.2;
- rejeição de token OIDC inválido antes do registro do UUID.

Um teste automatizado não substitui a demonstração oral nem prova segurança
formal; ele registra que cenários específicos foram executados com sucesso.

## 11. Matriz de conformidade com o texto do trabalho

| Requisito | Situação no projeto | Evidência / observação |
|---|---|---|
| Servidor como relay sem decifrar mensagens | Atendido | `server/servidor.py` encaminha o frame original e não possui chaves AES E2E. |
| UUID v4 binário de 16 bytes | Atendido | Validado no cliente e no registro do servidor. |
| Chave efêmera X25519 raw de 32 bytes | Atendido | Gerada localmente pelo cliente; somente a chave pública é enviada. |
| Certificado RSA autoassinado pinado | Atendido com configuração | O cliente compara fingerprints; o pin precisa ser distribuído por canal confiável. |
| RSA-PSS/SHA-256 no handshake | Atendido com convenção de serialização | A assinatura e a validação são RSA-PSS/SHA-256. O PDF chama `pk_server` de raw bytes, mas não define um formato raw para uma chave RSA; o projeto usa DER SubjectPublicKeyInfo e verifica que corresponde à chave do certificado. |
| HKDF-SHA256 com rótulos `A2B` e `B2A` | Atendido com convenção de salt por par | Como cada cliente recebe um `salt_srv` diferente, o projeto escolhe o salt do cliente que inicia o par e o distribui aos dois lados no controle assinado `PEER_UP`. |
| AES-128-GCM, AAD e tag de 16 bytes | Atendido | AAD é `sender_id || recipient_id || seq_no`; ciphertext e tag são transportados no frame. |
| Nonce de 12 bytes e contador por direção | Atendido | Prefixo IV aleatório de 4 bytes mais contador uint64 big-endian. O receptor aprende/fixa o prefixo após autenticar a primeira mensagem. |
| Limite de 4096 bytes e frame de 68–4164 bytes | Atendido | Verificado pelo cliente e pelo servidor. |
| Framing TCP com prefixo uint32 big-endian | Atendido | Leitura exata, limites e testes de frames fragmentados/inválidos. |
| Tratamento de limite de clientes | Atendido | O servidor limita a 50 sessões simultâneas e rejeita registros quando atinge a capacidade. |
| Distribuição de peers | Atendido com extensão autenticada | Anúncios e remoções são controles RSA-PSS assinados, com contador administrativo por conexão. |
| Anti-replay | Atendido pelo destinatário | O receptor rejeita sequência repetida/antiga e atualiza estado somente após validar GCM. O servidor não confia em contadores que não consegue autenticar. |
| Bitflip e framing inválido | Cobertos por testes | Testes de integração confirmam rejeição do bitflip e fechamento diante de framing inválido. |
| Reconexão com o mesmo UUID | Atendido | Sessão ativa duplicada é rejeitada; após desconexão, handshake novo gera chave X25519 e salt novos. O controle assinado atualiza os peers. |
| Política de logs | Atendida | Logs não exibem endereços de rede, chave privada, segredo ECDH, salts, nonces nem conteúdo das mensagens; registram eventos, IDs abreviados, tamanhos e razões de rejeição. |
| Apresentação com clientes interativos | Disponível | `chat_client.py` permite conectar clientes em terminais separados e trocar mensagens. |
| TLS 1.3 obrigatório e validação de hostname | Atendido | Cliente usa CAs do sistema, checa hostname e servidor recusa qualquer conexão que não seja TLS 1.3. |
| Certificado público de AC / Let's Encrypt | Configuração de implantação | Servidor exige os arquivos de certificado e chave configurados por `TP4_TLS_CERT_FILE` e `TP4_TLS_KEY_FILE`; é necessário emitir para o domínio público. |
| OAuth Authorization Code + PKCE | Atendido | O cliente abre o navegador, usa `state`, nonce e PKCE S256; requer credenciais Desktop app do Google Cloud. |
| Validação OIDC via JWKS, iss/aud/exp/iat/nonce | Atendido | Servidor usa PyJWT e o endpoint JWKS oficial do Google, verifica assinatura e claims, exige `email_verified` e rejeita tokens antigos. |
| Associação Google à sessão | Atendido | `google_sub`, e-mail verificado e nome ficam associados à sessão em memória; não são incluídos nos logs. |
| Integração sem alterar E2E | Atendido | OIDC e TLS acontecem antes do registro TP3; X25519, HKDF, AES-GCM e anti-replay permanecem no fluxo E2E. |

O PDF pede `pk_server` em raw bytes, mas não especifica uma codificação raw
para chaves RSA; também não esclarece qual salt de handshake deve ser usado
quando clientes distintos têm salts diferentes. O projeto fixa DER
SubjectPublicKeyInfo e usa o salt do cliente que inicia cada par, distribuído
sob assinatura nos controles. São convenções de interoperabilidade: devem ser
explicadas na apresentação e alinhadas com o professor caso ele exija outra
serialização ou política de salt.

## 12. Roteiro sugerido para apresentação

1. Explicar a arquitetura: clientes cifram e o servidor apenas encaminha.
2. Mostrar X25519/ECDH e explicar que o segredo compartilhado não trafega pela
   rede.
3. Explicar HKDF e a derivação de duas chaves AES direcionais.
4. Mostrar o frame, o nonce, o AAD e a tag do AES-GCM.
5. Iniciar o servidor e dois clientes em terminais; usar `/peers` e enviar uma
   mensagem E2E com `/send UUID mensagem`.
6. Mostrar o teste de bitflip e explicar por que a tag é rejeitada.
7. Mostrar o replay e o framing inválido e explicar quem os rejeita.
8. Explicar o pin do certificado, a assinatura dos controles e a necessidade
   de proteger a chave privada.
9. Declarar os limites: metadados ainda visíveis ao servidor, confiança no
    servidor como diretório e ausência de ratchet.

Os comandos principais para rodar a suíte integrada são:

```powershell
python -m unittest server.test_server -v
```
