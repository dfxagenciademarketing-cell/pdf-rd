# PDF.RD

Sistema para transformar planilhas do RD Station CRM ou outras bases comerciais em relatórios organizados em PDF.

## Como rodar localmente

```bash
npm start
```

Depois acesse:

```text
http://localhost:8000/pdf-rd.html
```

No ambiente local antigo, o login salvo pode continuar sendo:

```text
admin@pdfrd.com
123456
```

Antes de hospedar, configure credenciais por variáveis de ambiente.

## O que já existe

- Login e sessão com cookie HttpOnly.
- Criação de conta.
- Logout.
- Alteração de senha logado.
- Redefinição de senha por link quando `RESEND_API_KEY` estiver configurada.
- Mensagens claras de login inválido e senha incorreta.
- Isolamento por cliente para histórico, leitura, exclusão, compartilhamento, impressão e download de relatórios.
- Upload de CSV, XLS e XLSX.
- Mapeamento manual de colunas.
- Organização da base em relatório PDF.
- Modelos: executivo, financeiro, leads e auditoria.
- Dashboard de revisão antes do PDF.
- PDF direto pelo navegador.
- Geração de PDF no servidor usando Edge ou Chrome em modo headless.
- Histórico opcional de relatórios.
- Link público compartilhável quando o histórico estiver habilitado.
- Páginas de privacidade/LGPD e termos.

## Variáveis de ambiente para hospedagem

Use `.env.example` como referência:

```bash
PORT=8000
HOST=0.0.0.0
PUBLIC_BASE_URL=https://www.pdfrd.com
PDFRD_ADMIN_EMAIL=admin@pdfrd.com
PDFRD_ADMIN_PASSWORD=troque-por-uma-senha-forte
SESSION_HOURS=8
MAX_UPLOAD_MB=15
RESEND_API_KEY=
PASSWORD_RESET_FROM=PDF.RD <noreply@pdfrd.com>
```

## Para publicar em www.pdfrd.com

Esta versão usa servidor Node e pode gerar PDF com navegador headless. Para produção, use hospedagem que aceite processo Node persistente e Chrome/Edge/Chromium instalado, como VPS, Render, Railway, Fly.io ou servidor próprio.

Passos recomendados:

1. Comprar o domínio `pdfrd.com`.
2. Hospedar o app Node com HTTPS.
3. Apontar `www.pdfrd.com` no DNS para a hospedagem.
4. Configurar `PUBLIC_BASE_URL=https://www.pdfrd.com`.
5. Configurar `PDFRD_ADMIN_EMAIL` e `PDFRD_ADMIN_PASSWORD`.
6. Configurar `RESEND_API_KEY` para envio real de links de redefinição de senha.
7. Revisar `/privacidade` e `/termos` com apoio jurídico.
8. Definir retenção curta para pilotos.
9. Ler `SEGURANCA-LGPD.md` antes de enviar para clientes.

## Observações de segurança

As planilhas podem conter CPF, RG, telefone, e-mail e dados sensíveis. Para pilotos, use a configuração mais segura: não salvar bases completas no histórico e manter contatos ocultos em relatórios compartilhados.
