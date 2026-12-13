---
title: "Execução remota de comandos no MCP Inspector e no Apache Camel"
lang: pt-BR
papersize: a4
geometry: margin=2.5cm
fontsize: 11pt
colorlinks: true
urlcolor: verde
---

| Integrante | Nº USP |
|:-----------|-------:|
| Caio Morais Sales | 12557268 |
| Victor Pereira Feitosa | 8992944 |
| Thainara de Assis Goulart | 13874413 |

## Resumo

Configuramos uma rota do Apache Camel para devolver sempre a mesma frase.
Na versão 4.8.4, a resposta mudou em dois dos quatro testes. Em um deles, recebemos a
identificação do usuário do contêiner. No outro, as primeiras linhas de um
arquivo do sistema. Já no MCP Inspector 0.14.0, a resposta HTTP indicava apenas a
abertura de uma sessão. Encontramos o registro da execução do comando em um
arquivo no volume compartilhado.

Estudamos como uma requisição externa pôde determinar qual programa cada
serviço executou. No Inspector, que escolhemos para a demonstração em aula, o proxy aceitava pedidos sem autenticar o cliente.
No Camel, o filtro de entrada e o componente que lia a mensagem discordavam sobre
quais nomes de cabeçalho eram equivalentes.

## Versões comparadas

| Sistema | Vulnerabilidade | Antes | Após a correção |
|:--------|:----------------|:------|:----------------|
| MCP Inspector | CVE-2025-49596 | 0.14.0 | 0.14.1 |
| Apache Camel | CVE-2025-27636 | 4.8.4 | 4.8.5 |

## Ambiente e critérios de comparação

Montamos os dois experimentos em contêineres Docker e publicamos as portas
apenas em `127.0.0.1`. Executamos os ambientes separadamente, pois a página de
teste do Inspector e a rota HTTP do Camel ocupam a porta 8080.

Em cada versão do Inspector, registramos a resposta do proxy e verificamos se o
processo havia criado um arquivo novo. No Camel, comparamos as respostas com a
frase que a rota devolvia na ausência de cabeçalhos de controle.

Os identificadores de usuário e os arquivos mencionados ao longo do relatório
pertencem aos contêineres. A indicação `uid=0` identifica o usuário do processo
naquele ambiente. Ela não demonstra acesso de administrador à máquina que
executava o Docker.

\newpage

# 1. MCP Inspector

**CVE-2025-49596** \quad Falta de autenticação no proxy local

## Quem inicia o processo

O MCP Inspector permite testar servidores que implementam o *Model Context
Protocol* (MCP). Na interface web, o desenvolvedor escolhe o servidor e pode
consultar as ferramentas que ele oferece. Quando a comunicação se dá pela entrada e pela
saída padrão (`stdio`), o proxy do Inspector inicia o processo do servidor e
mantém esses dois canais abertos.

No nosso ambiente, a interface ocupava a porta 6274 e o proxy, a 6277.
Embora ambos rodassem na mesma máquina, o proxy recebia requisições HTTP
independentemente da interface. Foi essa separação que nos permitiu estudar
o comportamento do serviço sem depender do navegador.

## O que faltava na versão 0.14.0

Em [`server/src/index.ts`](https://github.com/modelcontextprotocol/inspector/blob/0.14.0/server/src/index.ts), as rotas que abriam uma conexão chamavam
`createTransport` sem verificar as credenciais do cliente. Abaixo resumimos
a parte da função que prepara o processo local. Omitimos a configuração do
ambiente e o tratamento de erros.

```ts
const command = query.command as string;
const origArgs = shellParseArgs(query.args as string);
const { cmd, args } = findActualExecutable(command, origArgs);
const transport = new StdioClientTransport({
  command: cmd, args, env, stderr: "pipe"
});
await transport.start();
```

Depois de separar os argumentos e localizar o executável, a função chama
`transport.start()`. O processo começa a rodar com as permissões do proxy
sem que o serviço tenha confirmado a identidade do cliente.

## O papel do navegador

O servidor também usava `app.use(cors())` com a configuração padrão. O CORS
(*Cross-Origin Resource Sharing*) regula o acesso de uma página a respostas de
outra origem. No nosso experimento, a página e o proxy tinham portas distintas
e, portanto, origens diferentes.

Essa distinção importa porque o efeito que queríamos observar ocorria no servidor.
A página de teste usava `fetch` no modo `no-cors`. Nesse modo, o JavaScript
não consegue consultar o corpo nem o código HTTP da resposta de outra origem.
Por isso, usamos o arquivo criado pelo processo como evidência independente.

O [aviso de segurança do Inspector](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-7f8r-222p-6f5g)
classifica a falha como crítica (9,4 na escala CVSS 4.0) e inclui as versões
anteriores à 0.14.1. Nossa demonstração usou duas origens locais e dispensou
qualquer alteração na resolução de nomes de domínio.

\newpage

# 1.1 Evidências e correção do Inspector

## O que observamos

Primeiro, fizemos a requisição diretamente com o `curl`. O script
`exploit.sh` remove o arquivo da tentativa anterior e, depois da requisição,
verifica se há conteúdo em `evidence/proof.txt`. O proxy respondeu com um
evento de abertura de sessão. O arquivo continha as seguintes linhas, aqui
reproduzidas do registro da versão 0.14.0.

```text
CVE-2025-49596 RCE proof via curl sem auth
uid=0(root) gid=0(root) groups=0(root)
f69945363089
```

Na página de teste, `exploit.js` associa a requisição ao evento `load`.
O texto da primeira linha do arquivo distingue a tentativa pelo navegador
da tentativa com `curl`. Para examinar a
resposta HTTP separadamente, repetimos a requisição com o cabeçalho `Origin`
da página de teste. A tabela reúne os resultados das requisições diretas ao
proxy, sem token.

| Requisição | 0.14.0 | 0.14.1 |
|:-----------|:-------|:-------|
| Sem `Origin` | Arquivo criado | 401, sem arquivo |
| Com a origem da página de teste | Arquivo criado | 403, sem arquivo |

## Por que as respostas diferem

Na versão 0.14.1, o proxy verifica a origem antes de autenticar o cliente.
O trecho abreviado de [`server/src/index.ts`](https://github.com/modelcontextprotocol/inspector/blob/0.14.1/server/src/index.ts)
mostra a ordem das funções na rota usada no experimento.

```ts
app.get(
  "/sse",
  originValidationMiddleware,
  authMiddleware,
  /* função que trata a conexão */
);
```

Se a origem informada está fora da lista permitida, a primeira função devolve
**403**. Se o campo está ausente ou a origem é aceita, a segunda função
compara o token recebido em `Authorization` com o que o proxy gerou ao iniciar.
O proxy usa `timingSafeEqual` para comparar os valores de mesmo tamanho. Sem um token válido, devolve **401**. Essas respostas confirmam que o serviço continuava acessível. A ausência
do arquivo, sozinha, também poderia indicar um erro de conexão.

## Medidas temporárias e atualização

Até a atualização, recomendamos encerrar o Inspector após o uso, limitar as
permissões do processo e restringir o acesso à máquina local. Essa última medida ainda permite conexões do navegador da própria máquina.

A [correção do commit `50df0e1`](https://github.com/modelcontextprotocol/inspector/commit/50df0e1ec488f3983740b4d28d2a968f12eb8979)
também adotou `127.0.0.1` por padrão. No teste com Docker, mantivemos o proxy
acessível pela rede interna do contêiner e restringimos a publicação da porta
no sistema hospedeiro. Assim pudemos observar as duas verificações em ação.

\newpage

# 2. Apache Camel

**CVE-2025-27636** \quad Filtragem de cabeçalhos HTTP

## A resposta esperada da rota

No Apache Camel, uma rota liga uma entrada a uma sequência de operações.
A nossa recebe uma requisição HTTP pelo componente `platform-http`, chama
o componente `exec` e converte o resultado em texto. Usamos `echo` com uma
frase fixa para que fosse fácil reconhecer a resposta esperada.

```text
rota-configurou-echo-benigno
```

O Camel representa a requisição como uma mensagem com corpo e cabeçalhos.
Alguns cabeçalhos têm uso interno e podem alterar decisões da rota. O filtro
de entrada precisa removê-los antes que a mensagem chegue aos demais componentes.

## Duas interpretações do mesmo nome

Em [`DefaultHeaderFilterStrategy.java`](https://github.com/apache/camel/blob/camel-4.8.4/core/camel-support/src/main/java/org/apache/camel/support/DefaultHeaderFilterStrategy.java), o padrão `CAMEL_FILTER_PATTERN`
usa a opção `(?i)`, que ignora a diferença entre maiúsculas e minúsculas.
Ao ler apenas a declaração do padrão, esperaríamos que todas as grafias de um
mesmo prefixo recebessem o mesmo tratamento.

Ao consultar `tryPattern`, vimos que o Camel reserva um trecho específico
para esse padrão. Reproduzimos abaixo a comparação da versão 4.8.4 em forma
abreviada.

```java
if (pattern == CAMEL_FILTER_PATTERN) {
    boolean match = headerName.startsWith("Camel")
            || headerName.startsWith("camel")
            || headerName.startsWith("org.apache.camel.");
    if (match) return true;
} else if (pattern.matcher(headerName).matches()) {
    return true;
}
```

Como a expressão regular fica no `else if`, ela só é avaliada para outros
padrões. No primeiro bloco, `startsWith` distingue as letras maiúsculas das
minúsculas. Assim, duas grafias equivalentes para o protocolo HTTP podiam
receber decisões diferentes do filtro.

A diferença voltava a desaparecer na leitura da mensagem. O mapa de cabeçalhos
do Camel (`CaseInsensitiveMap`) ignora essa distinção. Na nossa rota, o
componente `exec` reconheceu como instrução interna um campo que o filtro
havia deixado passar. Isso explica por que a resposta mudou mesmo com a
configuração da rota intacta.

## Alcance do resultado

O [aviso da Apache sobre a CVE-2025-27636](https://camel.apache.org/security/CVE-2025-27636.html)
descreve a filtragem incorreta e destaca o caso de chamadas a métodos de um
*bean*. A execução de comandos que observamos depende da presença de `exec`
na rota que construímos. Outras rotas podem dar usos diferentes ao mesmo
conjunto de cabeçalhos.

As versões afetadas vão de 3.10.0 a 3.22.3, de 4.8.0 a 4.8.4 e de 4.10.0
a 4.10.1. Nossos testes se limitam à série 4.8.

\newpage

# 2.1 Resultados e correção do Camel

## Comparação entre as versões

O script `poc.sh` registra o corpo de quatro respostas HTTP. As duas primeiras
servem de controle. Nas outras duas, o script varia a grafia dos cabeçalhos e
também inclui argumentos. Na tabela, *frase da rota* indica a saída original
do `echo`.

| Caso | Camel 4.8.4 | Camel 4.8.5 |
|:----------------------------------|:--------------------------|:-----------------|
| 1. Sem cabeçalho de controle | Frase da rota | Frase da rota |
| 2. Grafia convencional | Frase da rota | Frase da rota |
| 3. Grafia mista e argumentos | `uid=0(root)` e grupos | Frase da rota |
| 4. Leitura de arquivo | Trecho de `/etc/passwd` | Frase da rota |

A versão 4.8.5 devolveu a frase esperada nas quatro tentativas. Os dois
primeiros casos ajudam a interpretar o resultado. A rota continuou recebendo
requisições e executando a operação configurada depois da atualização.

## O que mudou no filtro

A [alteração de Claus Ibsen, no commit `781491b`](https://github.com/apache/camel/commit/781491b446921341f87a13824be4f7b5063776fc)
preserva a comparação inicial. Quando ela falha e a opção `lowerCase` está
ativa, como ocorre em `platform-http`, o filtro repete a comparação com o nome em minúsculas.
O trecho a seguir resume a mudança em `tryPattern`.

```java
if (lowerCase) {
    if (lower == null) lower = headerName.toLowerCase();
    match = lower.startsWith("camel")
            || lower.startsWith("org.apache.camel.");
    if (match) return true;
}
```

O método `doFiltering` também considera a grafia normalizada ao comparar
listas de prefixos. O teste de regressão `testInStartsWithLowerCase` verifica
tanto a remoção de nomes reservados quanto a preservação de campos comuns.
Essa segunda verificação impede que um filtro que descarte tudo passe no teste.

## Mitigação e versões corrigidas

Antes da atualização, uma opção é conservar na entrada apenas os campos de que a
rota precisa e remover os demais com `removeHeaders`. Também convém separar a
entrada HTTP de operações que iniciam processos. A [CVE-2025-29891](https://camel.apache.org/security/CVE-2025-29891.html)
trata dos parâmetros HTTP convertidos em cabeçalhos. É um caso relacionado que
ficou fora dos quatro testes. A Apache publicou as correções nas versões
3.22.4, 4.8.5 e 4.10.2.

## Fontes e autoria

O grupo preparou os scripts, a página e a rota de teste. Os trechos de código
foram abreviados a partir dos projetos originais. Além das correções e dos
avisos citados no texto, consultamos a [análise de Avi Lumelsky, da Oligo Security](https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596)
e o [aviso do projeto MCP](https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-7f8r-222p-6f5g),
que credita a descoberta a Rémy Marot. A Apache credita a Mark Thorson a
descoberta da falha nos cabeçalhos.
