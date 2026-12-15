#define AppName "Belete Antivirus"
#define AppVersion "3.8"
#define AppExe "BeleteAntivirus.exe"
#ifndef SrcDir
  #define SrcDir "dist\BeleteAntivirus"
#endif

[Setup]
AppId={{8F3C2A51-6B7D-4E2A-9C1F-BE1E7E0A0001}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=Belete
AppPublisherURL=https://t.me/beleshone
AppSupportURL=https://t.me/beleshone
DefaultDirName={autopf}\Belete Antivirus
DefaultGroupName=Belete Antivirus
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
SetupIconFile=belete.ico
OutputDir=Output
OutputBaseFilename=BeleteAntivirus-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
CloseApplications=force
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Desktop ላይ ምልክት (icon) ፍጠር"; GroupDescription: "ተጨማሪ:"
Name: "startup"; Description: "ኮምፒውተሩ ሲከፈት አብሮ ይነሳ (ይመከራል)"; GroupDescription: "ተጨማሪ:"

[Files]
Source: "{#SrcDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Belete Antivirus"; Filename: "{app}\{#AppExe}"
Name: "{group}\Belete Antivirus አስወግድ (Uninstall)"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Belete Antivirus"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "BeleteAntivirus"; ValueData: """{app}\{#AppExe}"" --minimized"; Flags: uninsdeletevalue; Tasks: startup

[Run]
Filename: "{app}\{#AppExe}"; Description: "Belete Antivirus ን አሁን ክፈት"; Flags: nowait postinstall skipifsilent
Filename: "{app}\{#AppExe}"; Flags: nowait; Check: WizardSilent

[UninstallRun]
Filename: "{cmd}"; Parameters: "/C taskkill /IM {#AppExe} /F"; Flags: runhidden; RunOnceId: "KillBelete"
