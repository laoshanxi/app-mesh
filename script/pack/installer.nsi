!define APP_NAME "appmesh"
!ifndef APP_VERSION
    !define APP_VERSION "3.0.1"
!endif
!ifndef PACKAGE_HOME
    !define PACKAGE_HOME "..\..\build\package_root"
!endif
!define COMPANY_NAME "laoshanxi"
!define INSTALL_DIR "C:\local\${APP_NAME}"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "..\..\build\${APP_NAME}_${APP_VERSION}_windows_x64.exe"
InstallDir "${INSTALL_DIR}"
RequestExecutionLevel admin
SetCompressor lzma
ShowInstDetails show

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"

Var START_APPMESH
Var NSSM_PATH
Var SILENT_MODE
Var SERVICE_EXISTS

!macro ExecNssmChecked Command Description
    nsExec::ExecToLog '${Command}'
    Pop $0
    ${If} $0 != 0
        DetailPrint "ERROR: ${Description} failed (exit code $0)"
        MessageBox MB_ICONSTOP "${Description} failed (exit code $0)" /SD IDOK
        Abort
    ${EndIf}
!macroend

; One source for the next-step guidance: NEXT_STEPS.txt, the file the Linux/macOS
; packages write. The finish page shows the short form instead of the log.
!macro NextStep Line
    FileWrite $R0 "${Line}$\r$\n"
!macroend

!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchAppIfChecked
!define MUI_FINISHPAGE_RUN_TEXT "Start AppMeshService now"

!define MUI_FINISHPAGE_SHOWREADME ""
!define MUI_FINISHPAGE_SHOWREADME_TEXT "Add $INSTDIR\bin to system PATH"
!define MUI_FINISHPAGE_SHOWREADME_FUNCTION AddToPath
!define MUI_FINISHPAGE_SHOWREADME_STATE 1 ; Checked by default

; The finish page carries the short form of the next steps: keep the lines short
; and unindented, least important last, so a long install path can only clip the
; file pointer. MUI_FINISHPAGE_TEXT_LARGE enlarges the text area so the lines fit
; above the checkboxes. The complete text, ready to copy, is NEXT_STEPS.txt.
!define MUI_FINISHPAGE_TEXT "First sign-in: see $INSTDIR\NEXT_STEPS.txt (set a password), then appm logon --device$\r$\nFull steps: $INSTDIR\NEXT_STEPS.txt"
!define MUI_FINISHPAGE_TEXT_LARGE
!define MUI_FINISHPAGE_LINK "Documentation: https://app-mesh.readthedocs.io"
!define MUI_FINISHPAGE_LINK_LOCATION "https://app-mesh.readthedocs.io"

!define MUI_ICON "${NSISDIR}\Contrib\Graphics\Icons\modern-install.ico"

; Pages
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "English"

Function .onInit
    ; A filtered token (network-share launch, RunAsInvoker shim) can start this
    ; installer unelevated despite the manifest; fail here, not midway.
    UserInfo::GetAccountType
    Pop $0
    ${If} $0 != "Admin"
        MessageBox MB_ICONSTOP "Administrator privileges are required. Right-click the installer and select Run as administrator." /SD IDOK
        Abort
    ${EndIf}

    ; Detect if silent install (/S) is present in the command line
    StrCpy $SILENT_MODE 0
    
    ; Use built-in silent mode detection
    ${If} ${Silent}
        StrCpy $SILENT_MODE 1
    ${EndIf}
FunctionEnd

Section "Install"
    ; Detect an existing service so upgrades update in place and preserve AppEnvironmentExtra.
    StrCpy $SERVICE_EXISTS 0
    nsExec::ExecToLog '"$SYSDIR\sc.exe" query AppMeshService'
    Pop $0
    ${If} $0 == 0
        StrCpy $SERVICE_EXISTS 1
        DetailPrint "Existing AppMeshService found; stopping before replacing binaries"
        StrCpy $NSSM_PATH "$INSTDIR\bin\nssm.exe"
        ${If} ${FileExists} "$NSSM_PATH"
            nsExec::ExecToLog '"$NSSM_PATH" stop AppMeshService'
            Pop $1
            ${If} $1 != 0
                nsExec::ExecToLog '"$SYSDIR\sc.exe" stop AppMeshService'
                Pop $1
            ${EndIf}
        ${Else}
            nsExec::ExecToLog '"$SYSDIR\sc.exe" stop AppMeshService'
            Pop $1
        ${EndIf}
        ; The daemon must reap its child Apps before files can be replaced;
        ; overwrite then aborts mid-upgrade, so wait until the binary is free.
        ; tasklist exits 0 while appmesh.exe is still running.
        StrCpy $1 0
        wait_service_stop:
            Sleep 1000
            nsExec::Exec 'tasklist /FI "IMAGENAME eq appmesh.exe" /NH'
            Pop $2
            IntOp $1 $1 + 1
        ${If} $2 = 0
        ${AndIf} $1 < 15
            Goto wait_service_stop
        ${EndIf}
    ${EndIf}

    SetOutPath "$INSTDIR"
    File /r "${PACKAGE_HOME}\*"
    ; Remove obsolete packaged definitions before the service starts.
    Delete "$INSTDIR\apps\auth-dex.yaml"
    Delete "$INSTDIR\apps\auth-service.yaml"
    Delete "$INSTDIR\apps\pytask.yaml"
    Delete "$INSTDIR\apps\pyrun.yaml"
    Delete "$INSTDIR\work\apps\auth-service.yaml"
    Delete "$INSTDIR\work\apps\pytask.yaml"
    Delete "$INSTDIR\work\apps\pyexec.yaml"

    ; Written before service setup so a later failure cannot drop the steps.
    FileOpen $R0 "$INSTDIR\NEXT_STEPS.txt" w
    !insertmacro NextStep "App Mesh installed to: $INSTDIR"
    !insertmacro NextStep "The bundled authentication service starts with AppMeshService."
    !insertmacro NextStep ""
    !insertmacro NextStep "Next steps:"
    !insertmacro NextStep "1. Start the service"
    !insertmacro NextStep "  $INSTDIR\bin\nssm.exe start AppMeshService"
    !insertmacro NextStep "2. Set the administrator password (no plaintext is stored on disk)"
    !insertmacro NextStep "  echo your-password | powershell -ExecutionPolicy Bypass -File $INSTDIR\script\appmesh-auth.ps1 set-initial-password"
    !insertmacro NextStep "   Restart-Service AppMeshService"
    !insertmacro NextStep "3. Sign in (browser/device flow; enable password_flow for --username)"
    !insertmacro NextStep "  appm logon --device"
    !insertmacro NextStep ""
    !insertmacro NextStep "Optional external issuer configuration:"
    !insertmacro NextStep "  powershell -ExecutionPolicy Bypass -File $INSTDIR\script\setup.ps1 -Issuer https://auth.example.com/oidc"
    !insertmacro NextStep ""
    !insertmacro NextStep "Logs: $INSTDIR\work\server.log"
    !insertmacro NextStep "Docs: https://app-mesh.readthedocs.io"
    !insertmacro NextStep "Uninstall: $INSTDIR\Uninstall.exe"
    FileClose $R0

    StrCpy $START_APPMESH "$INSTDIR\bin\appmesh.exe"
    StrCpy $NSSM_PATH "$INSTDIR\bin\nssm.exe"

    ; Generate SSL certs into work\ssl only when absent so reinstalls preserve existing TLS trust.
    ${IfNot} ${FileExists} "$INSTDIR\work\ssl\server.pem"
    ${AndIfNot} ${FileExists} "$INSTDIR\ssl\server.pem"
        DetailPrint "Starting SSL certificate generation"
        nsExec::ExecToLog '"$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\ssl\generate_ssl_cert.ps1" -WorkingDir "$INSTDIR\work\ssl"'
        Pop $0
        DetailPrint "PowerShell exit code: $0"
        ${If} $0 != 0
            DetailPrint "ERROR: SSL certificate generation failed"
            MessageBox MB_ICONSTOP "SSL certificate generation failed" /SD IDOK
            Abort
        ${Else}
            DetailPrint "SUCCESS: SSL certificate generation completed"
        ${EndIf}
    ${Else}
        DetailPrint "Preserving existing SSL certificates"
    ${EndIf}

    ; Install service only when absent; upgrades update properties in place.
    ${If} $SERVICE_EXISTS == 0
        !insertmacro ExecNssmChecked '"$NSSM_PATH" install AppMeshService "$START_APPMESH"' "AppMeshService installation"
    ${Else}
        !insertmacro ExecNssmChecked '"$NSSM_PATH" set AppMeshService Application "$START_APPMESH"' "AppMeshService application update"
    ${EndIf}
    !insertmacro ExecNssmChecked '"$NSSM_PATH" set AppMeshService AppDirectory "$INSTDIR"' "AppMeshService application-directory configuration"
    !insertmacro ExecNssmChecked '"$NSSM_PATH" set AppMeshService Start SERVICE_AUTO_START' "AppMeshService start-mode configuration"
    !insertmacro ExecNssmChecked '"$NSSM_PATH" set AppMeshService Type SERVICE_WIN32_OWN_PROCESS' "AppMeshService type configuration"
    !insertmacro ExecNssmChecked '"$NSSM_PATH" set AppMeshService Description "App Mesh background service"' "AppMeshService description configuration"
    !insertmacro ExecNssmChecked '"$NSSM_PATH" set AppMeshService DependOnService Dhcp Tcpip Netman' "AppMeshService dependency configuration"
    !insertmacro ExecNssmChecked '"$NSSM_PATH" set AppMeshService AppStdout "$INSTDIR\install_stdout.log"' "AppMeshService stdout configuration"
    !insertmacro ExecNssmChecked '"$NSSM_PATH" set AppMeshService AppStderr "$INSTDIR\install_stderr.log"' "AppMeshService stderr configuration"
    !insertmacro ExecNssmChecked '"$NSSM_PATH" set AppMeshService AppExit Default Restart' "AppMeshService restart-policy configuration"
    !insertmacro ExecNssmChecked '"$NSSM_PATH" set AppMeshService AppRestartDelay 5000' "AppMeshService restart-delay configuration"

    ; If external auth mode is persisted in AppEnvironmentExtra, keep bundled auth apps disabled in work\apps.
    nsExec::ExecToLog `"$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$p = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\AppMeshService\Parameters' -Name AppEnvironmentExtra -ErrorAction SilentlyContinue).AppEnvironmentExtra; if ($$p -and (@($$p) -contains 'APPMESH_AUTH_MODE=external')) { $$w = Join-Path '$INSTDIR' 'work\apps'; New-Item -ItemType Directory -Force -Path $$w | Out-Null; foreach ($$f in 'identity.yaml','dexuser.yaml') { $$src = Join-Path '$INSTDIR' ('apps\' + $$f); $$dst = Join-Path $$w $$f; if (-not (Test-Path -LiteralPath $$dst) -and (Test-Path -LiteralPath $$src)) { Copy-Item -LiteralPath $$src -Destination $$dst }; if (Test-Path -LiteralPath $$dst) { $$lines = [System.IO.File]::ReadAllLines($$dst) | ForEach-Object { if ($$_ -match '^enabled\s*:') { 'enabled: 0' } else { $$_ } }; [System.IO.File]::WriteAllLines($$dst, [string[]]$$lines, [System.Text.UTF8Encoding]::new($$false)) } } }"`
    Pop $0
    ${If} $0 != 0
        DetailPrint "WARNING: Failed to reconcile external auth app definitions (exit code $0)"
    ${EndIf}

    WriteUninstaller "$INSTDIR\Uninstall.exe"

    ; Check if the user opted to add to PATH (handled by MUI_FINISHPAGE_SHOWREADME_FUNCTION)
    ; The AddToPath function will be called after the section if checked.
    ; Apply silent-mode behavior
    ${If} $SILENT_MODE == 1
        Call AddToPath
        Call LaunchAppIfChecked
    ${EndIf}
SectionEnd

Function LaunchAppIfChecked
    ; start the service if the user checked the box
    !insertmacro ExecNssmChecked '"$INSTDIR\bin\nssm.exe" start AppMeshService' "AppMeshService start"
FunctionEnd

Function AddToPath
    ; This function is called if the user checks the "Add to PATH" checkbox on the finish page.
    ; It uses the EnVar plugin to add the path, avoiding duplicates automatically.
    ; Ensure EnVar.dll is in $PLUGINSDIR or NSIS Plugins directory.
    ; Set target to HKLM as we are installing system-wide
    EnVar::SetHKLM
    ; Add the path value. EnVar::AddValue avoids duplicates.
    ; Using 'PATH' ensures it targets the system PATH variable.
    EnVar::AddValue "PATH" "$INSTDIR\bin"
    ; Pop the result (optional, for debugging/error checking)
    Pop $0
    ; DetailPrint "EnVar::AddValue PATH returned=|$0|" ; Uncomment for debugging
FunctionEnd

Function un.onInit
    ; The service removal and the HKLM PATH change need an elevated uninstaller.
    UserInfo::GetAccountType
    Pop $0
    ${If} $0 != "Admin"
        MessageBox MB_ICONSTOP "Administrator privileges are required to uninstall App Mesh." /SD IDOK
        Abort
    ${EndIf}
FunctionEnd

Section "Uninstall"
    ; stop and remove the service
    nsExec::ExecToLog '"$INSTDIR\bin\nssm.exe" stop AppMeshService'
    Sleep 1000
    nsExec::ExecToLog '"$INSTDIR\bin\nssm.exe" remove AppMeshService confirm'

    ; Remove $INSTDIR\bin from the system PATH
    ; Set target to HKLM for uninstallation as well
    EnVar::SetHKLM
    ; Delete the path value from the PATH variable.
    EnVar::DeleteValue "PATH" "$INSTDIR\bin"
    ; Pop the result (optional)
    Pop $0
    ; DetailPrint "EnVar::DeleteValue PATH returned=|$0|" ; Uncomment for debugging

    ; delete files and directories
    Delete "$INSTDIR\Uninstall.exe"
    RMDir /r "$INSTDIR"

    ; --- check if /PURGE flag is passed then delete confir dir ---
    StrCpy $CMDLINE "$CMDLINE" ; system var has full cmdline
    ${GetOptions} $CMDLINE "/PURGE" $0
    ${IfNot} $0 == ""
        RMDir /r "$APPDATA\AppMesh"
        RMDir /r "$LOCALAPPDATA\AppMesh"
    ${EndIf}
SectionEnd
