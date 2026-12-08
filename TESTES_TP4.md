# Resumo de testes — TP3 + TP4

Este resumo registra os testes executados no projeto e os comandos para
reproduzi-los no **Prompt de Comando (cmd.exe)** do Windows.

## 1. Preparar o ambiente

Abra o Prompt de Comando e execute:

```bat
cd /d "C:\Users\uliss\OneDrive\Ambiente de Trabalho\cliente_seguro"
python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install -r requirements.txt
```

Se o ambiente virtual já estiver criado, basta entrar na pasta e ativá-lo:

```bat
cd /d "C:\Users\uliss\OneDrive\Ambiente de Trabalho\cliente_seguro"
call .venv\Scripts\activate.bat
```

## 2. Executar a suíte completa

```bat
python -m unittest discover -v
```

**Resultado registrado:** 29 testes aprovados.

Ao final, a saída deve incluir algo semelhante a:

```text
Ran 29 tests
OK
```

A suíte cobre, entre outros cenários:

- troca de mensagens E2E nos dois sentidos;
- rejeição de adulteração, replay, remetente falsificado e framing inválido;
- reconexão com novas chaves;
- negociação TLS 1.3, rejeição de TLS 1.2 e validação de certificado/hostname;
- rejeição de token OIDC inválido antes do registro da sessão;
- fluxo OAuth Authorization Code + PKCE e validações de claims OIDC.

Os testes de integração usam certificados locais de teste e um validador OIDC
simulado. Os testes não realizam login real no Google nem usam um certificado
Let's Encrypt.

## 3. Rodar a demo E2E local

```bat
python demo.py
```

O resultado esperado inclui mensagens `[OK]` para troca autenticada,
rejeição de replay e rejeição de adulteração. Essa demo é local e não inicia
servidor, TLS ou login Google.

## 4. Compilar os módulos e verificar o diff

```bat
python -m compileall -q .
git diff --check
```

`compileall` deve terminar sem mensagens de erro. `git diff --check` não deve
apontar erros de whitespace.

## 5. Executar a demonstração com Google e TLS real

Essa etapa requer um domínio público, certificado TLS válido (por exemplo,
Let's Encrypt), configuração de OAuth no Google Cloud e o JSON de credenciais
do tipo **Desktop app**. Não compartilhe o JSON nem chaves privadas.

No computador/servidor que possui os certificados, abra um novo `cmd.exe` e
configure os valores reais:

```bat
cd /d "C:\Users\uliss\OneDrive\Ambiente de Trabalho\cliente_seguro"
call .venv\Scripts\activate.bat
set TP4_TLS_CERT_FILE=C:\caminho\para\fullchain.pem
set TP4_TLS_KEY_FILE=C:\caminho\para\privkey.pem
set TP4_GOOGLE_CLIENT_ID=SEU_CLIENT_ID.apps.googleusercontent.com
set TP3_HOST=0.0.0.0
set TP3_PORT=8888
python -m server.servidor
```

Substitua os caminhos e o client ID pelos valores da sua implantação. Mantenha
o servidor aberto. O arquivo `server/server.crt` é a identidade RSA interna do
protocolo TP3; não é o certificado TLS Let's Encrypt.

Em outro `cmd.exe`, para cada cliente:

```bat
cd /d "C:\Users\uliss\OneDrive\Ambiente de Trabalho\cliente_seguro"
call .venv\Scripts\activate.bat
python chat_client.py --host chat.seudominio.com --port 8888 --oauth-client credentials.json
```

Use o hostname que corresponde ao certificado TLS e um arquivo de credenciais
OAuth válido. O cliente abre o navegador para o login Google. Depois de conectar
dois clientes, use `/peers` para ver o UUID do outro usuário e envie:

```text
/send UUID_DO_OUTRO_CLIENTE mensagem de teste
```

A mensagem deve aparecer no outro terminal. Para encerrar o cliente, use
`/quit`; para encerrar o servidor, pressione `Ctrl+C`.

## Observação sobre os resultados

Os 29 testes automatizados confirmam os fluxos cobertos por testes locais e
simulados. A demonstração de login real no Google e o certificado público
Let's Encrypt só ficam confirmados depois de executar a seção 5 com credenciais,
domínio e certificados reais.
