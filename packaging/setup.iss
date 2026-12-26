#ifndef AgentSource
  #define AgentSource "..\dist\infiltrator-agent"
#endif

[Setup]
AppId=InfiltratorAgent
AppName=Infiltrator Agent
AppVersion=0.4.0
DefaultDirName={tmp}\InfiltratorSetup
CreateAppDir=no
PrivilegesRequired=admin
Uninstallable=no
OutputBaseFilename=InfiltratorSetup
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
DisableDirPage=yes

[Files]
Source: "{#AgentSource}\*"; DestDir: "{tmp}\InfiltratorSetup"; Flags: recursesubdirs createallsubdirs deleteafterinstall

[Code]
var
  ConnectionPage: TInputQueryWizardPage;

procedure InitializeWizard;
begin
  ConnectionPage := CreateInputQueryPage(wpWelcome, 'Подключение агента', 'Сервер и одноразовый код', 'Введите HTTPS-адрес сервера и код, полученный у администратора.');
  ConnectionPage.Add('HTTPS-сервер:', False);
  ConnectionPage.Add('Код привязки:', False);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = ConnectionPage.ID then
  begin
    Result := (Pos('https://', ConnectionPage.Values[0]) = 1) and (Length(ConnectionPage.Values[1]) >= 16) and (Pos('"', ConnectionPage.Values[0]) = 0) and (Pos('"', ConnectionPage.Values[1]) = 0);
    if not Result then MsgBox('Проверьте HTTPS-адрес и код привязки.', mbError, MB_OK);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ExitCode: Integer;
  Arguments: String;
begin
  if CurStep = ssPostInstall then
  begin
    Arguments := 'install --server "' + ConnectionPage.Values[0] + '" --code "' + ConnectionPage.Values[1] + '"';
    if not Exec(ExpandConstant('{tmp}\InfiltratorSetup\infiltrator-agent.exe'), Arguments, '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or (ExitCode <> 0) then
      RaiseException('Установка службы не завершена. Проверьте адрес сервера и срок действия кода.');
  end;
end;
