; Instalador do Sentinela — Inno Setup 6
; Compilado pelo GitHub Actions:  iscc /DVersao=1.0.N /DPasta=..\publish instalador\Sentinela.iss

#ifndef Versao
  #define Versao "1.0.0"
#endif
#ifndef Pasta
  #define Pasta "..\publish"
#endif

#define Nome "Sentinela"
#define Exe "Sentinela.exe"
#define Tarefa "Sentinela - monitor de acesso remoto"

[Setup]
AppId={{7B1E6C2A-4F0D-4C8E-9A51-3D2E8B6F1A90}
AppName={#Nome}
AppVersion={#Versao}
AppVerName={#Nome} {#Versao}
AppPublisher=Felipe Souza
AppPublisherURL=https://github.com/fesouza88/sentinela
AppComments=Detecta e bloqueia acessos remotos ao computador
VersionInfoVersion={#Versao}
DefaultDirName={autopf}\{#Nome}
DefaultGroupName={#Nome}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\saida
OutputBaseFilename=Sentinela-Instalador-{#Versao}
SetupIconFile=..\src\Sentinela\Recursos\sentinela-vermelho.ico
UninstallDisplayIcon={app}\{#Exe}
UninstallDisplayName={#Nome} — detector de acesso remoto
WizardStyle=modern
WizardImageFile=lateral.bmp
WizardSmallImageFile=pequena.bmp
InfoBeforeFile=PRIVACIDADE.txt
LicenseFile=..\LICENSE
Compression=lzma2/ultra64
SolidCompression=yes
CloseApplications=no

[Languages]
Name: "ptbr"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "inicializar"; Description: "Iniciar com o Windows e reabrir sozinho se alguém fechar (recomendado)"; GroupDescription: "Proteção:"
Name: "atualizacoes"; Description: "Verificar atualizações no GitHub automaticamente (pode desligar depois em Mais)"; GroupDescription: "Privacidade:"
Name: "atalho"; Description: "Criar atalho na Área de Trabalho"; GroupDescription: "Atalhos:"

[Files]
Source: "{#Pasta}\{#Exe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; DestName: "LEIA-ME.md"; Flags: ignoreversion

[Icons]
Name: "{group}\{#Nome}"; Filename: "{app}\{#Exe}"; Comment: "Detector de acesso remoto"
Name: "{group}\Desinstalar o {#Nome}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#Nome}"; Filename: "{app}\{#Exe}"; Tasks: atalho

[Run]
; O próprio Sentinela cria a tarefa (XML): logon + reabrir a cada minuto, sem limite de 72 h, funciona na bateria
Filename: "{app}\{#Exe}"; Parameters: "--instalar-tarefa"; Flags: runhidden waituntilterminated runascurrentuser; Tasks: inicializar; StatusMsg: "Configurando a proteção..."
Filename: "{app}\{#Exe}"; Parameters: "--remover-tarefa"; Flags: runhidden waituntilterminated runascurrentuser; Tasks: not inicializar
Filename: "{app}\{#Exe}"; Parameters: "--atualizacoes=sim"; Flags: runhidden waituntilterminated runascurrentuser; Tasks: atualizacoes
Filename: "{app}\{#Exe}"; Parameters: "--atualizacoes=nao"; Flags: runhidden waituntilterminated runascurrentuser; Tasks: not atualizacoes
Filename: "{app}\{#Exe}"; Description: "Abrir o Sentinela agora"; Flags: nowait postinstall skipifsilent runascurrentuser
; Atualização automática (modo silencioso): reabre na bandeja
Filename: "{app}\{#Exe}"; Parameters: "--bandeja"; Flags: nowait runascurrentuser; Check: WizardSilent

[UninstallRun]
; Primeiro remove a tarefa (senão ela reabre o Sentinela), depois fecha o programa
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN ""{#Tarefa}"""; Flags: runhidden; RunOnceId: "RemoverTarefa"
Filename: "taskkill.exe"; Parameters: "/F /IM {#Exe}"; Flags: runhidden; RunOnceId: "FecharSentinela"

[Code]
// Fecha o Sentinela aberto antes de instalar/atualizar (ele fica na bandeja)
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Codigo: Integer;
begin
  // Pausa a tarefa de proteção (ela reabriria o Sentinela no meio da cópia dos arquivos)
  Exec('schtasks.exe', '/Change /TN "{#Tarefa}" /DISABLE', '', SW_HIDE, ewWaitUntilTerminated, Codigo);
  Exec('taskkill.exe', '/F /IM {#Exe}', '', SW_HIDE, ewWaitUntilTerminated, Codigo);
  Sleep(500);
  Result := '';
end;

// Na desinstalação, pergunta se remove as regras de firewall criadas pelo Sentinela
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Codigo: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    if SuppressibleMsgBox('Remover também os bloqueios que o Sentinela criou no Firewall do Windows?' + #13#10#13#10 +
                          'Sim: todos os IPs e dispositivos bloqueados voltam a ter acesso.' + #13#10 +
                          'Não: os bloqueios continuam valendo (dá para removê-los depois no Firewall do Windows, ' +
                          'regras que começam com "Sentinela -").',
                          mbConfirmation, MB_YESNO, IDYES) = IDYES then
    begin
      Exec('powershell.exe',
           '-NoProfile -ExecutionPolicy Bypass -Command "Get-NetFirewallRule -DisplayName ''Sentinela - *'' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"',
           '', SW_HIDE, ewWaitUntilTerminated, Codigo);
    end;
  end;
end;
