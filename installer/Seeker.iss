; Compile with ISCC.exe. Payload and launcher are relative to this script.
#define Payload "..\artifacts\payload"

[Setup]
#ifdef TestBuild
AppId={{A5C51359-E964-469D-8140-936874BFBF24}
AppName=Seeker Test
#else
AppId={{ECA09836-C7C1-4B91-9580-6A0E5F8C7A10}
AppName=Seeker
#endif
AppVersion=1.0.1
AppPublisher=Seeker
DefaultDirName={autopf}\Seeker
AppendDefaultDirName=no
UsePreviousAppDir=no
DisableProgramGroupPage=yes
DefaultGroupName=Seeker
#ifdef TestBuild
PrivilegesRequired=lowest
#else
PrivilegesRequired=admin
#endif
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\artifacts\installer
OutputBaseFilename=Seeker-1.0.1-Setup
UninstallDisplayIcon={app}\Seeker.exe
SetupIconFile=..\docs\branding\seeker.ico
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktop"; Description: "Создать ярлык на рабочем столе"; Flags: unchecked
Name: "startmenu"; Description: "Создать ярлыки в меню Пуск"; Flags: unchecked
Name: "admin"; Description: "Запускать Seeker с правами администратора"

[Dirs]
Name: "{app}\data"
Name: "{app}\temp"

[InstallDelete]
Type: files; Name: "{app}\admin.flag"; Check: RemoveAdminFlag

[UninstallDelete]
; Remove generated Seeker files while preserving unrelated files in the chosen folder.
Type: files; Name: "{app}\data\preferences.json*"
Type: files; Name: "{app}\data\catalog*.seeker*"
Type: files; Name: "{app}\data\speed-checks.jsonl"
Type: files; Name: "{app}\data\last-direct-test.json*"
Type: files; Name: "{app}\temp\Seeker-tun-*.bin*"
Type: dirifempty; Name: "{app}\data"
Type: dirifempty; Name: "{app}\temp"
Type: files; Name: "{app}\vendor\xray\cache.db"
Type: files; Name: "{app}\vendor\xray\cache.db-shm"
Type: files; Name: "{app}\vendor\xray\cache.db-wal"

[Files]
Source: "{#Payload}\app\*"; DestDir: "{app}\app"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "{#Payload}\vendor\*"; DestDir: "{app}\vendor"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "{#Payload}\licenses\*"; DestDir: "{app}\app\licenses"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "{#Payload}\Seeker.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\admin.flag"; DestDir: "{app}"; Tasks: admin; Flags: ignoreversion

#ifndef TestBuild
[Icons]
Name: "{autodesktop}\Seeker"; Filename: "{app}\Seeker.exe"; WorkingDir: "{app}"; Tasks: desktop
Name: "{group}\Seeker"; Filename: "{app}\Seeker.exe"; WorkingDir: "{app}"; Tasks: startmenu
Name: "{group}\Удалить Seeker"; Filename: "{uninstallexe}"; Tasks: startmenu
#endif

[Code]
var
  AddFolder: TNewCheckBox;

function RemoveAdminFlag: Boolean;
begin
  Result := not WizardIsTaskSelected('admin');
end;

function IsOurStartupCommand(Value, Exe: String): Boolean;
var
  Prefix: String;
begin
  Prefix := '"' + Exe + '"';
  Result := (CompareText(Trim(Value), Exe) = 0) or
    (CompareText(Copy(Trim(Value), 1, Length(Prefix)), Prefix) = 0);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Value: String;
begin
  if CurUninstallStep = usUninstall then begin
    if RegQueryStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Seeker', Value) then
      if IsOurStartupCommand(Value, ExpandConstant('{app}\app\Seeker.Desktop.exe')) or
         IsOurStartupCommand(Value, ExpandConstant('{app}\Seeker.exe')) then
        RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Seeker');
  end;
end;

procedure InitializeWizard;
begin
  AddFolder := TNewCheckBox.Create(WizardForm);
  AddFolder.Parent := WizardForm.DirEdit.Parent;
  AddFolder.Left := WizardForm.DirEdit.Left;
  AddFolder.Top := WizardForm.DirEdit.Top + WizardForm.DirEdit.Height + ScaleY(10);
  AddFolder.Width := WizardForm.DirEdit.Width;
  AddFolder.Caption := 'Создать вложенную папку Seeker';
  AddFolder.Checked := False;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Dir: String;
begin
  Result := True;
  if (CurPageID = wpSelectDir) and AddFolder.Checked then begin
    Dir := RemoveBackslashUnlessRoot(WizardDirValue);
    if CompareText(ExtractFileName(Dir), 'Seeker') <> 0 then
      WizardForm.DirEdit.Text := AddBackslash(Dir) + 'Seeker';
  end;
end;
