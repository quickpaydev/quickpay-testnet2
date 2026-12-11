[Setup]
AppId={{8F6E2A1B-4C7D-4E91-9A3B-1D2F5E8C0A11}
AppName=QuickPay Core Wallet
AppVersion=1.1.0
AppVerName=QuickPay Core Wallet v1.1.0
AppPublisher=QuickPay Chain
AppPublisherURL=https://github.com/quickpaydev/quickpay
AppSupportURL=https://github.com/quickpaydev/quickpay/releases
DefaultDirName={autopf}\QuickPay Core Wallet
DefaultGroupName=QuickPay Core Wallet
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir=..\release
OutputBaseFilename=QuickPay-Core-Wallet-v1.1.0-Setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
UninstallDisplayIcon={app}\quickpay_qt.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\release\QuickPay-Core-Wallet-v1.1.0-win64\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\QuickPay Core Wallet"; Filename: "{app}\quickpay_qt.exe"
Name: "{group}\Whitepaper (PDF)"; Filename: "{app}\QuickPay_Chain_Whitepaper.pdf"
Name: "{group}\{cm:UninstallProgram,QuickPay Core Wallet}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\QuickPay Core Wallet"; Filename: "{app}\quickpay_qt.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\quickpay_qt.exe"; Description: "{cm:LaunchProgram,QuickPay Core Wallet}"; Flags: nowait postinstall skipifsilent
