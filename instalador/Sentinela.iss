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
Compression=lzma2/ultra64
SolidCompression=yes
CloseApplications=no

[Languages]
Name: "ptbr"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "inicializar"; Description: "Iniciar com o Windows e monitorar em segundo plano (recomendado)"; GroupDescription: "Proteção:"
Name: "atalho"; Description: "Criar atalho na Área de Trabalho"; GroupDescription: "Atalhos:"

[Files]
Source: "{#Pasta}\{#Exe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; DestName: "LEIA-ME.md"; Flags: ignoreversion

[Icons]
Name: "{group}\{#Nome}"; Filename: "{app}\{#Exe}"; Comment: "Detector de acesso remoto"
Name: "{group}\Desinstalar o {#Nome}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#Nome}"; Filename: "{app}\{#Exe}"; Tasks: atalho

[Run]
; Tarefa agendada no logon com privilégio máximo: abre na bandeja como administrador, sem pedir confirmação
Filename: "schtasks.exe"; Parameters: "/Create /F /TN ""{#Tarefa}"" /SC ONLOGON /RL HIGHEST /TR ""\""{app}\{#Exe}\"" --bandeja"""; Flags: runhidden; Tasks: inicializar; StatusMsg: "Configurando a inicialização com o Windows..."
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN ""{#Tarefa}"""; Flags: runhidden; Tasks: not inicializar
Filename: "{app}\{#Exe}"; Description: "Abrir o Sentinela agora"; Flags: nowait postinstall skipifsilent runascurrentuser

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM {#Exe}"; Flags: runhidden; RunOnceId: "FecharSentinela"
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN ""{#Tarefa}"""; Flags: runhidden; RunOnceId: "RemoverTarefa"

[Code]
// Fecha o Sentinela aberto antes de instalar/atualizar (ele fica na bandeja)
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Codigo: Integer;
begin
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
