# Segurança e LGPD - PDF.RD

Este checklist prepara o PDF.RD para pilotos e hospedagem. Ele não substitui revisão jurídica.

## Antes de hospedar

- Configurar HTTPS no domínio público.
- Definir `PDFRD_ADMIN_EMAIL` e `PDFRD_ADMIN_PASSWORD` em variáveis de ambiente.
- Configurar `RESEND_API_KEY` e `PASSWORD_RESET_FROM` para que clientes recebam links de redefinição de senha por e-mail.
- Definir `PUBLIC_BASE_URL` com o domínio final.
- Usar `HOST=0.0.0.0` apenas no ambiente hospedado.
- Manter `saveUploads=false` por padrão, salvo quando o cliente aceitar histórico com dados completos.
- Usar `privacyMode=true` por padrão para ocultar contatos em relatórios compartilhados.
- Definir prazo de retenção curto para pilotos, por exemplo 7 a 30 dias.
- Não compartilhar login administrativo entre clientes.
- Cada cliente deve criar e usar a própria conta.
- Validar as páginas `/privacidade` e `/termos` com assessoria jurídica antes de uso comercial amplo.

## Cuidados com dados pessoais

- Solicitar ao cliente apenas a planilha necessária para gerar o relatório.
- Evitar campos sensíveis que não sejam usados no PDF.
- Usar links compartilháveis apenas quando houver autorização.
- Excluir relatórios de teste após validação.
- Proteger backups, se forem ativados na hospedagem.

## Medidas já aplicadas no app

- Criação de conta, logout, troca de senha e redefinição por link.
- Isolamento por cliente: histórico, leitura, exclusão, compartilhamento, impressão e download validam o dono do relatório.
- Mensagens claras para login inválido e senha incorreta.
- Cookies de sessão `HttpOnly` e `SameSite=Lax`.
- Cookie `Secure` automático quando `PUBLIC_BASE_URL` usar HTTPS.
- Limite básico de tentativas de login.
- Hash de senha com PBKDF2 para novas credenciais.
- Migração automática do hash antigo após login válido.
- Bloqueio de acesso direto à pasta `data/`.
- Headers básicos de segurança: `nosniff`, `DENY` para frame, política de referência e bloqueio de permissões sensíveis.
- Limite de tamanho de payload por `MAX_UPLOAD_MB`.
- Limpeza automática de relatórios antigos conforme retenção.

## Fontes oficiais consultadas

- LGPD, Lei 13.709/2018: https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm
- Guia ANPD de segurança da informação para agentes de pequeno porte: https://www.gov.br/anpd/pt-br/centrais-de-conteudo/materiais-educativos-e-publicacoes/guia-orientativo-sobre-seguranca-da-informacao-para-agentes-de-tratamento-de-pequeno-porte
