# Sentinela — detector de acesso remoto

> **English summary:** Sentinela is a free, open-source (MIT) Windows desktop application that detects and responds to
> remote-access intrusions on the user's own PC: RDP sessions and logon events, inbound connections to remote-access
> ports, remote-access tools, persistence and Windows integrity changes, webcam/microphone use, and ransomware activity
> (canary files). Optional alerts go to the user's own Telegram bot. Download the installer from
> [Releases](https://github.com/fesouza88/sentinela/releases). See [Code signing policy](#code-signing-policy) and
> [Privacy policy](#privacy-policy).

Ferramenta para Windows (C# / .NET 8 WinForms) que verifica se alguém está acessando
ou tentando acessar o computador remotamente, e avisa na hora.

## O que ele verifica

| Verificação | Como | Exemplo de alerta |
|---|---|---|
| **Sessões remotas** | API `WTSEnumerateSessions` | "Alguém está conectado agora por RDP como FELIPE" |
| **Conexões de entrada** | `GetExtendedTcpTable` (TCP v4/v6 + PID) | "RDP: conexão ativa vinda de 45.x.x.x (internet)" |
| **Portas abertas** | portas 3389, 22, 5900, 5985, 7070, 21115+... | "Porta 3389 aceitando conexões" |
| **Ferramentas remotas** | processos e serviços (AnyDesk, TeamViewer, RustDesk, Chrome Remote Desktop, VNC, ScreenConnect, Splashtop, Assistência Rápida...) | "Assistência Rápida em uso: há uma sessão aberta agora" |
| **Tentativas de login** | Log de Segurança, evento 4625 agrupado por IP | "Possível força bruta: 312 senhas erradas vindas de ..." |
| **Logins realizados** | eventos 4624 (tipo 10 = RDP, tipo 3 = rede) e 1149 | "Login por Área de Trabalho Remota vindo de ..." |
| **Configuração** | RDP habilitado, Assistência Remota, sshd, WinRM, Registro Remoto, Telnet | "A Área de Trabalho Remota está habilitada" |
| **Programa suspeito** | sem assinatura digital, em pasta temporária/AppData/Downloads, conectado à internet | padrão típico de trojan de acesso remoto (RAT) |
| **Persistência** | serviços, chaves Run, pasta Inicializar e tarefas agendadas comparados com uma linha de base | "Novo serviço instalado: ... (ferramenta de acesso remoto)" |

Gravidade: **ALERTA** (vermelho, sinal forte), **Atenção** (amarelo, revisar), **Info**.

## Bloqueio automático

Ligado por padrão (botão **Bloqueio automático** / tela **Bloqueios...**):

- **5 senhas erradas em 10 min** vindas da internet → IP bloqueado no Firewall do Windows.
- **Login ou conexão ativa vinda da internet** (RDP, SSH, VNC, WinRM, SMB) → bloqueio na hora,
  as conexões abertas são derrubadas e a sessão RDP é desconectada (sem logoff).
- Em seguida abre uma janela: **Manter bloqueado**, **Bloquear para sempre** ou **Permitir este IP**.
- Bloqueio dura 24 h por padrão (1 h, 7 dias, 30 dias ou permanente). Vencido, sai sozinho do firewall.
- IPs da **rede local nunca** são bloqueados automaticamente; há também uma lista de IPs sempre permitidos.
- Regras no firewall ficam com o nome `Sentinela - bloqueio <IP>`.

**AnyDesk e TeamViewer** passam pelo servidor deles, então o firewall não vê o IP de quem entra.
O Sentinela lê `connection_trace.txt` / `ad_svc.trace` (AnyDesk) e `Connections_incoming.txt`
(TeamViewer): conexão aceita nos últimos minutos abre a janela **Encerrar agora** ou
**Fui eu / confio neste ID**; tentativas recusadas aparecem como atenção.

## Alertas no celular (Telegram)

Botão **📱 Celular...**: crie um bot no @BotFather, cole o token, mande /start para o bot e clique em **Conectar**.
- Alertas chegam no celular; bloqueios e acessos por AnyDesk/TeamViewer vêm com **botões**
  (Manter bloqueado, Bloquear para sempre, Permitir, Encerrar AnyDesk, Liberar dispositivo...).
  Decidir no celular fecha a janela no PC, e vice-versa.
- Comandos: `/status`, `/verificar`, `/bloqueios`.
- Avisa se o Sentinela for encerrado.
- Funciona por *long polling*: sem servidor e sem porta aberta. O token fica criptografado (DPAPI).

## Câmera e microfone

Lê o registro de uso de câmera/microfone do Windows (`CapabilityAccessManager\ConsentStore`) de todos os
usuários logados. **Alerta** se estiver em uso agora por programa suspeito (sem assinatura digital, em pasta
temporária/AppData/Downloads, ferramenta de acesso remoto ou já apagado); atenção para qualquer uso atual.

## Ataque "homem no meio" (ARP spoofing)

Memoriza o MAC do roteador. Se mudar, **alerta**; se o novo MAC pertencer a outro aparelho da rede, aponta qual é o
impostor. Ações: **Fixar o MAC original do roteador neste PC** (entrada ARP estática até reiniciar) ou
**Marcar como confiável** para aceitar um roteador novo.

## Autoproteção

- **Iniciar com o Windows** cria uma tarefa agendada (XML) que inicia no logon e **reabre o Sentinela em até 1 minuto**
  se alguém fechá-lo. Sem limite de 72 h e funciona na bateria.
- Se o processo for morto, ao reabrir aparece **"O Sentinela foi encerrado à força"** (e vai para o celular).
  Se foi desligamento/queda de energia, aparece só como informação.
- Se a tarefa for apagada ou alterada, o Sentinela recria e alerta.
- **Senha de proteção** (Mais > Senha de proteção): exigida para sair, pausar, desligar bloqueio/inicialização,
  liberar acessos, marcar confiável e mudar configurações. Senha errada avisa no celular.

## Sinais de invasão no Windows (Integridade)

Compara com uma linha de base e alerta quando aparece:
- **Nenhum antivírus ativo** (considera o Defender e outros antivírus registrados) e **exclusões novas no Defender**;
- **conta de usuário nova**, alguém **adicionado aos Administradores**, conta interna Administrador ativada;
- **log de eventos apagado** (1102/104) e Defender desligado (5001);
- **hosts** alterado (desvio de banco/e-mail/antivírus = alerta), **DNS novo** (público conhecido/local = info,
  servidor desconhecido = alerta), **proxy/PAC** configurado;
- **certificado raiz novo** instalado por programa (os que o Windows baixa sozinho, na loja AuthRoot, são ignorados).

## Modo "Estou fora" e foto do intruso

Botão **🚪 Estou fora** (ou `/fora` no Telegram; `/voltei` desliga). Enquanto ativo, vira alerta imediato — no app e no
celular, **sem balão na tela** para não alertar quem está mexendo:
- tela desbloqueada, login, conexão remota à sessão;
- **senha errada** (tela de bloqueio, teclado, RDP);
- **teclado/mouse em uso** (PC deixado desbloqueado);
- **USB conectado** — e aviso especial se um pendrive também se apresentar como teclado (BadUSB).

Com **foto do intruso** ligada (Mais), a webcam tira uma foto (salva em `%AppData%\Sentinela\fotos` e enviada ao Telegram).
Desligar o modo no PC exige a senha de proteção. O modo continua ativo se o PC reiniciar.
Ao detectar uso, o PC é **bloqueado sozinho** (depois da foto) — opção em Mais. Os alertas no celular vêm com
botões **🔒 Bloquear o PC agora** e **🏠 Fui eu**.

Comandos de controle pelo Telegram: `/bloquear` (bloqueia a tela, como Win+L), `/desligar` e `/reiniciar`
(com botão de confirmação e 30 s para `/cancelar`).

## Arquivos-isca contra ransomware

Cria arquivos **ocultos** com nomes atraentes ("!!! Contas e senhas.docx", "zzz RG e CPF digitalizados.jpg"...) em
Documentos, Área de Trabalho e Imagens. Ninguém mexe neles; se um for alterado, apagado ou renomeado:
- descobre o responsável: quem está com o arquivo aberto (Restart Manager) e quem está gravando mais no disco;
- **encerra sozinho** se a evidência for forte e o programa não tiver assinatura válida (opção em Mais);
- janela de emergência no PC + alerta no celular com botões **🛑 Encerrar**, **🔒 Bloquear** e **⏻ Desligar**.
Mudanças só de atributo (OneDrive, antivírus) não disparam. "Foi alarme falso" recria as iscas.

## Extensões de navegador

Chrome, Edge, Brave, Vivaldi, Opera (todos os perfis) e Firefox. Avisa sobre **extensão nova**, extensão que **ganhou
permissões** numa atualização (truque de extensões compradas por golpistas) e extensão **instalada fora da loja oficial**.
Mostra o que ela pode fazer ("ler cookies", "ler e alterar todos os sites"...). Botão direito copia o endereço da página de
extensões do navegador (o Sentinela não abre o navegador para não herdar o modo administrador).

## Portas-isca na rede (honeypot)

Abre portas falsas (FTP, Telnet, RDP, VNC, SQL Server, Winbox, DVR) **só para a rede local** e só se estiverem livres
(não ocupa portas de serviços seus instalados). Quem se conectar está varrendo a rede: o aparelho é identificado pelo MAC,
**bloqueado** e você decide depois (Manter bloqueado / Liberar). Registra até o que a pessoa digitou (ex.: "admin").

## Resumo semanal

Domingo às 19 h (ou na próxima vez que o PC ligar) chega no Telegram: alertas por categoria, IPs bloqueados, aparelhos
novos, atualizações pendentes, pontos da Blindagem e alertas em aberto. `/resumo` gera na hora.

## Atualizações

Aba que consulta o **Windows Update** (atualizações de segurança pendentes, dias sem atualizar) e o **winget**
(programas desatualizados; navegadores, Java, leitores de PDF, compactadores, ferramentas remotas etc. marcados como
risco alto). **Atualizar os marcados** roda `winget upgrade` em silêncio. Verificação automática a cada 12 h.

## Blindagem

- **Portas abertas no roteador (UPnP)**: lista o que programas abriram para a internet (SSDP + SOAP),
  com risco por porta, e permite **fechar no roteador**. Porta de acesso remoto deste PC exposta = alerta.
- **Blindar o Windows**: RDP, NLA, Assistência Remota, Registro Remoto, WinRM, SSH, Telnet, SMBv1,
  bloqueio de conta após 5 senhas erradas, Firewall, conta Convidado. Marque e clique em **Corrigir** (cada item diz como desfazer).

## Atualização

Verifica a Release mais recente ao abrir e a cada 6 h. Mostra **⬆ Atualizar para x.y.z** na barra de status, avisa no
celular (`/atualizar` instala). Opção **Instalar atualizações automaticamente**. O instalador roda em modo silencioso
e reabre o Sentinela. (Requer que as Releases fiquem num repositório público — ver `Atualizador.Repositorio`.)

## Dispositivos na rede

Aba que lista os aparelhos da rede local (tabela ARP + varredura por ping da sub-rede + nome por DNS reverso),
com fabricante pelo MAC (base IEEE OUI embutida, via pacote npm `oui-data`).

- **Bloquear acesso a este PC**: regra de entrada no Firewall do Windows (`Sentinela - dispositivo <MAC>`).
  O bloqueio segue o **MAC**: se o roteador der outro IP ao aparelho, a regra é atualizada; se o IP antigo
  passar para outro aparelho, a regra é suspensa para não bloquear o inocente.
- **Não** tira o aparelho da rede nem corta a internet dele (isso só o roteador faz).
- Na primeira varredura, tudo que já está na rede vira "conhecido". Depois disso, aparelhos novos
  geram aviso e, se **Bloquear dispositivos novos automaticamente** estiver ligado, são bloqueados
  e abre a janela **Manter bloqueado / Liberar**.
- **🔎 Investigar** (botão direito no aparelho): pergunta ARP direta (diz com certeza se está na rede agora), ping/TTL,
  nomes por DNS, NetBIOS e mDNS/Bonjour (inclusive serviços como AirPlay e Chromecast), modelo via UPnP, 28 portas
  reveladoras e título da página web. Junta tudo num **palpite com nível de confiança** e aponta riscos
  (Telnet, ADB, câmera com página de login...). "Usar como nome" já marca o aparelho como conhecido.
- O roteador nunca é bloqueado. Celulares com "MAC privado" aparecem como tal (o fabricante não é identificável).

## Como usar

- **Verificar agora** — varredura completa sob demanda.
- **Monitorar em segundo plano** — repete a cada 30 s; fechar a janela manda para a bandeja
  (perto do relógio). Balão do Windows avisa cada item novo; tudo vai para `historico.log`.
- **Iniciar com o Windows** — cria uma tarefa agendada no logon, com privilégio de administrador
  (abre direto na bandeja, sem pedir confirmação do UAC).
- Botão direito num item: **Encerrar o processo**, **Bloquear IP no Firewall**,
  **Marcar como confiável** (ex.: o seu próprio Remoto ou o AnyDesk que você usa).
- **Mais > Aceitar serviços/inicialização atuais como normais** — refaz a linha de base.

O programa pede **administrador** (necessário para ler o Log de Segurança).
Dados ficam em `%AppData%\Sentinela` (config, histórico, linha de base).

## Instalar

Baixe `Sentinela-Instalador-<versão>.exe` em **Releases** e execute. O instalador:
- instala em `Arquivos de Programas\Sentinela` com atalho no Menu Iniciar (e, se quiser, na Área de Trabalho);
- opção **Iniciar com o Windows e monitorar em segundo plano** (tarefa agendada com privilégio de administrador);
- atualiza por cima de uma versão anterior (fecha o Sentinela aberto);
- na desinstalação, pergunta se remove as regras de firewall criadas pelo Sentinela.

## Compilar

Pelo GitHub: cada push na `main` gera o instalador (Inno Setup, script em `instalador/Sentinela.iss`)
e publica uma Release `v1.0.<n>`.

Local (Windows, .NET 8 SDK):

```
dotnet publish src/Sentinela/Sentinela.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish
```

## Limitações

- Detecta, não impede: não substitui antivírus nem firewall.
- Malware sofisticado (rootkit) pode se esconder das APIs do Windows.
- Ferramentas como AnyDesk/TeamViewer ficam sempre conectadas ao servidor delas; o Sentinela
  avisa que estão rodando, mas não consegue distinguir "aguardando" de "alguém controlando"
  (exceto Assistência Rápida/Remota, que só rodam durante uma sessão).
- Para ver tentativas de login, a auditoria de logon precisa estar ligada (padrão no Windows 10/11).
  Para conferir: `auditpol /get /subcategory:"Logon"` (deve mostrar Êxito e Falha).

## Licença e créditos

Código sob a licença **MIT** (arquivo `LICENSE`).

- Base de fabricantes por MAC: registro público IEEE OUI, obtido do pacote npm
  [`oui-data`](https://github.com/silverwind/oui-data) (© silverwind, licença BSD-2-Clause).
- Ícone do cão de guarda: desenho original do projeto (`arte/`).

## Code signing policy

Windows release artifacts (the `Sentinela-Instalador-x.y.z.exe` installer and the `Sentinela.exe` inside it) are built by
GitHub Actions from this public repository. Signing is requested from the
[SignPath Foundation](https://signpath.org/) open-source program; once approved:

> Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

Team roles:

| Role | Members |
|---|---|
| Authors (committers) | [Felipe Souza (@fesouza88)](https://github.com/fesouza88) |
| Reviewers | [Felipe Souza (@fesouza88)](https://github.com/fesouza88) |
| Approvers (each release is approved manually) | [Felipe Souza (@fesouza88)](https://github.com/fesouza88) |

All team members use multi-factor authentication on GitHub and SignPath.

## Privacy policy

This program will not transfer any information to other networked systems unless specifically requested by the user or
the person installing or operating it, with these disclosed exceptions:

- **Update check (GitHub):** periodically requests the latest release information from `api.github.com`. No personal data
  is sent. It can be turned off during installation or in the app (*Mais > Verificar atualizações automaticamente*).
- **Telegram:** only if the user configures their own Telegram bot, alerts (and optional intruder photos) are sent to that
  bot. See [Telegram's privacy policy](https://telegram.org/privacy).
- **Local network:** UPnP queries to the user's own router and identification queries to devices on the local network.

The same information is shown during installation (`instalador/PRIVACIDADE.txt`).
