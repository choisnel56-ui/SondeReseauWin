; Installateur de Sonde Réseau (Inno Setup 6)
; Compiler :  "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" SondeReseau.iss
; Prérequis :  dotnet publish ..\SondeReseau.csproj -c Release -r win-x64 --self-contained true -o app

#define AppName "Sonde Réseau"
#define AppVersion "1.0.1"
#define AppExe "SondeReseau.exe"

[Setup]
AppId={{4C7A9E21-3B5D-4F8A-B2C6-9D1E0F7A5B33}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppName}
DefaultDirName={autopf}\Sonde Reseau
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputDir=Output
OutputBaseFilename=SondeReseau-Setup-{#AppVersion}
SetupIconFile=..\app.ico
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
CloseApplications=yes

[Languages]
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "Créer un raccourci sur le Bureau"; GroupDescription: "Raccourcis :"

[Files]
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"
Source: "..\THIRD-PARTY-NOTICES.md"; DestDir: "{app}"; DestName: "THIRD-PARTY-NOTICES.txt"
Source: "app\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{group}\Désinstaller {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "https://npcap.com/#download"; Description: "Ouvrir la page de téléchargement de Npcap (obligatoire)"; Flags: postinstall shellexec skipifsilent; Check: not NpcapInstalled
Filename: "{app}\{#AppExe}"; Description: "Lancer {#AppName} maintenant"; Flags: nowait postinstall skipifsilent; Check: NpcapInstalled

[UninstallDelete]
Type: filesandordirs; Name: "{userappdata}\SondeReseau"

[Code]
function NpcapInstalled: Boolean;
begin
  Result := RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\npcap');
end;

function InitializeSetup: Boolean;
begin
  Result := True;
  if not NpcapInstalled then
    Result := MsgBox('Sonde Réseau a besoin de Npcap (gratuit) pour lire le trafic réseau, et Npcap n''est pas installé sur ce PC.' + #13#10#13#10 +
                     'Tu peux continuer : à la fin, l''installateur te proposera d''ouvrir la page de téléchargement de Npcap (npcap.com).' + #13#10#13#10 +
                     'Continuer l''installation ?', mbConfirmation, MB_YESNO) = IDYES;
end;
