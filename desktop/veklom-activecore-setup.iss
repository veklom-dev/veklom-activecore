; Veklom ActiveCore — Inno Setup 6 Native Windows .exe Installer Script
; Produces: VeklomActiveCore-InnoSetup-1.0.0-x64.exe
; Default Home Jurisdiction: Canada (CA) + Global (US, EU, ASIA, AU ASD ISM Dec 2026, RU)

#define MyAppName "Veklom ActiveCore"
#define MyAppVersion "3.0.0"
#define MyAppPublisher "Veklom ActiveCore"
#define MyAppURL "https://activecore.veklom.ca"
#define MyAppExeName "Veklom ActiveCore.exe"

[Setup]
AppId={{86CDA768-3372-4138-8688-ACF9E1C4479B}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\release-desktop
OutputBaseFilename=VeklomActiveCore-InnoSetup-{#MyAppVersion}-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayName={#MyAppName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "Launch Veklom ActiveCore autonomous compliance worker on Windows sign-in"; GroupDescription: "Background Compliance Watchdog:"; Flags: unchecked

[Files]
Source: "..\release-desktop\win-unpacked\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\release-desktop\SHA256SUMS.txt"; DestDir: "{app}\compliance"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "VeklomActiveCore"; ValueData: """{app}\{#MyAppExeName}"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
