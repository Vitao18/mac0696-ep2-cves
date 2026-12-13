# EP2 de Cibersegurança e Privacidade

MAC0696 · IME-USP · 2026

Estudamos duas falhas que permitiram executar comandos nos ambientes de teste.
No MCP Inspector, o proxy aceitava pedidos sem autenticar o cliente. No Apache
Camel, o filtro de entrada e o componente que lia a mensagem tratavam de forma
diferente as maiúsculas e minúsculas dos nomes de cabeçalho.

| Integrante | Nº USP |
|:-----------|-------:|
| Caio Morais Sales | 12557268 |
| Victor Pereira Feitosa | 8992944 |
| Thainara de Assis Goulart | 13874413 |

## Material do trabalho

O [relatório em PDF](pdf/relatorio.pdf) reúne a análise do código, os resultados
dos testes e as medidas de mitigação. Para a apresentação de 25 de novembro,
escolhemos o MCP Inspector.

| Experimento | Versões comparadas | Documentação |
|-------------|--------------------|--------------|
| MCP Inspector | 0.14.0 e 0.14.1 | [CVE-2025-49596](mcp-inspector-cve-2025-49596/README.md) |
| Apache Camel | 4.8.4 e 4.8.5 | [CVE-2025-27636](apache-camel-cve-2025-27636/README.md) |

## Ambiente de teste

Usamos Docker com Compose v2 e um navegador para a demonstração do Inspector.
As portas são publicadas apenas em `127.0.0.1`. Os ambientes usam a mesma
porta 8080 e devem ser executados separadamente, em uma máquina de teste local.

O Inspector grava a identificação do processo em um volume compartilhado.
No Camel, o resultado aparece no corpo da resposta HTTP. As fontes estão
nos [créditos do Inspector](mcp-inspector-cve-2025-49596/CREDITS.md)
e na [análise do Camel](apache-camel-cve-2025-27636/docs/root-cause-analysis.md).
