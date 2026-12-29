#ifndef MyAppVersion
  #define MyAppVersion "0.2.0"
#endif
#ifndef MyAppArch
  #define MyAppArch "x64compatible"
#endif
#ifndef MyOutputName
  #define MyOutputName "nxtract-windows-x86_64-setup"
#endif

[Setup]
AppId={{7E8C3A42-9E15-4D87-A9F2-1F53D9E0B7A1}
AppName=NXtract
AppVersion={#MyAppVersion}
AppPublisher=amrkmn
AppPublisherURL=https://github.com/amrkmn/nxtract
AppSupportURL=https://github.com/amrkmn/nxtract/issues
DefaultDirName={autopf}\NXtract
DefaultGroupName=NXtract
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesEnvironment=yes
SetupIconFile=..\..\assets\windows\nxtract.ico
UninstallDisplayIcon={app}\nxtract.exe
OutputDir=..\..\dist
OutputBaseFilename={#MyOutputName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed={#MyAppArch}
ArchitecturesInstallIn64BitMode={#MyAppArch}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "Add nxtract-cli to PATH"; GroupDescription: "CLI:"

[Files]
Source: "..\..\dist\nxtract\nxtract.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\nxtract\nxtract-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\nxtract\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\nxtract\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\NXtract"; Filename: "{app}\nxtract.exe"
Name: "{autodesktop}\NXtract"; Filename: "{app}\nxtract.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\nxtract.exe"; Description: "{cm:LaunchProgram,NXtract}"; Flags: nowait postinstall skipifsilent

[Code]
function EnvRootKey: Integer;
begin
  if IsAdminInstallMode then
    Result := HKEY_LOCAL_MACHINE
  else
    Result := HKEY_CURRENT_USER;
end;

function EnvSubKey: string;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function NormalizePathEntry(const S: string): string;
begin
  Result := LowerCase(Trim(S));
  while (Length(Result) > 0) and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

function PathContains(const Paths, Target: string): Boolean;
var
  Remaining, Entry, NormTarget: string;
  P: Integer;
begin
  Result := False;
  NormTarget := NormalizePathEntry(Target);
  Remaining := Paths;
  while Length(Remaining) > 0 do
  begin
    P := Pos(';', Remaining);
    if P > 0 then
    begin
      Entry := Copy(Remaining, 1, P - 1);
      Delete(Remaining, 1, P);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;
    if NormalizePathEntry(Entry) = NormTarget then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

procedure AddDirToPath(const Dir: string);
var
  Paths: string;
begin
  if not RegQueryStringValue(EnvRootKey, EnvSubKey, 'Path', Paths) then
    Paths := '';

  if PathContains(Paths, Dir) then
    Exit;

  while (Length(Paths) > 0) and (Paths[Length(Paths)] = ';') do
    Delete(Paths, Length(Paths), 1);

  if Length(Paths) > 0 then
    Paths := Paths + ';' + Dir
  else
    Paths := Dir;

  RegWriteExpandStringValue(EnvRootKey, EnvSubKey, 'Path', Paths);
end;

procedure RemoveDirFromPath(const Dir: string);
var
  Paths, Remaining, Entry, Updated, NormTarget: string;
  P: Integer;
begin
  if not RegQueryStringValue(EnvRootKey, EnvSubKey, 'Path', Paths) then
    Exit;

  NormTarget := NormalizePathEntry(Dir);
  Remaining := Paths;
  Updated := '';

  while Length(Remaining) > 0 do
  begin
    P := Pos(';', Remaining);
    if P > 0 then
    begin
      Entry := Copy(Remaining, 1, P - 1);
      Delete(Remaining, 1, P);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;

    if (Length(Trim(Entry)) > 0) and (NormalizePathEntry(Entry) <> NormTarget) then
    begin
      if Length(Updated) > 0 then
        Updated := Updated + ';' + Entry
      else
        Updated := Entry;
    end;
  end;

  if Updated <> Paths then
    RegWriteExpandStringValue(EnvRootKey, EnvSubKey, 'Path', Updated);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddDirToPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveDirFromPath(ExpandConstant('{app}'));
end;
