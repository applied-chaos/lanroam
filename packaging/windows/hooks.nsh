; Our steps in Tauri's NSIS installer. lanroamd does the real work; see cmd/lanroamd/install_windows.go.
!include WinVer.nsh

!define LANROAMD "$INSTDIR\install\lanroamd.exe"
!define MUI_UNCONFIRMPAGE_TEXT_TOP "This removes the LANRoam app, its background service and its network adapter.$\r$\n$\r$\nUnless you tick the box below, this PC's sign-ins stay on its disk, and anyone who can administer this PC can use them. Deleting them does not remove this device from your account: to do that, sign out in the app first."

!define MUI_CUSTOMFUNCTION_GUIINIT LanroamGuiInit

Var LanroamExit
Var LanroamOutput
Var LanroamUser
Var LanroamFile
Var LanroamTries
Var LanroamStopped ; 1 while an upgrade has the old service stopped

!macro LanroamError TEXT
  ${If} ${Silent}
    !insertmacro WriteErrorToConsole "${TEXT}$\n"
  ${Else}
    MessageBox MB_ICONSTOP "${TEXT}"
  ${EndIf}
!macroend

!macro LanroamRun ARGS
  nsExec::ExecToStack '"${LANROAMD}" ${ARGS}'
  Pop $LanroamExit
  Pop $LanroamOutput
  DetailPrint "$LanroamOutput"
!macroend

; A silent installer skips a file it cannot replace and still reports success, which would leave two versions mixed.
!macro LanroamNeedFree FILE
  ${If} ${FileExists} "${FILE}"
    StrCpy $LanroamTries 0
    ${Do}
      ClearErrors
      FileOpen $LanroamFile "${FILE}" a
      ${IfNot} ${Errors}
        FileClose $LanroamFile
        ${ExitDo}
      ${EndIf}
      IntOp $LanroamTries $LanroamTries + 1
      ${If} $LanroamTries > 20
        !insertmacro LanroamError "${FILE} is in use, so LANRoam was not upgraded. Close the program that uses it and try again."
        SetErrorLevel 1
        Abort
      ${EndIf}
      Sleep 250 ; the service's process may still be ending
    ${Loop}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  ${If} ${IsNativeARM64}
    !insertmacro LanroamError "LANRoam's network driver does not run on Windows for ARM."
    SetErrorLevel 1
    Abort
  ${EndIf}
  ${IfNot} ${AtLeastWin10}
    !insertmacro LanroamError "LANRoam needs a newer version of Windows."
    SetErrorLevel 1
    Abort
  ${EndIf}
  ; Before stopping the service, so that cancelling here leaves it running.
  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
  ${If} ${FileExists} "${LANROAMD}"
    DetailPrint "Stopping the LANRoam service..."
    StrCpy $LanroamStopped 1
    !insertmacro LanroamRun "stop"
    ${If} $LanroamExit != "0"
      !insertmacro LanroamError "The LANRoam service could not be stopped, so nothing was changed.$\n$\n$LanroamOutput"
      SetErrorLevel 1
      Abort
    ${EndIf}
  ${EndIf}
  !insertmacro LanroamNeedFree "$INSTDIR\${MAINBINARYNAME}.exe"
  !insertmacro LanroamNeedFree "${LANROAMD}"
  !insertmacro LanroamNeedFree "$INSTDIR\cli\lanroam.exe"
  !insertmacro LanroamNeedFree "$INSTDIR\install\driver\OemVista.inf"
  !insertmacro LanroamNeedFree "$INSTDIR\install\driver\tap0901.sys"
  !insertmacro LanroamNeedFree "$INSTDIR\install\driver\tap0901.cat"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Installing the LANRoam service and network adapter..."
  StrCpy $LanroamStopped 0
  ClearErrors
  ${GetOptions} $InstallerArgs "/LANROAMUSER=" $LanroamUser
  ${If} ${Errors}
  ${OrIf} $LanroamUser == ""
    !insertmacro LanroamRun "install --session-user"
  ${Else}
    !insertmacro LanroamRun 'install --user "$LanroamUser"'
  ${EndIf}
  ${If} $LanroamExit == "3010"
    SetRebootFlag true
    SetErrorLevel 3010
    ${If} $PassiveMode = 1
      MessageBox MB_ICONINFORMATION "Restart Windows to finish installing LANRoam's network adapter." /SD IDOK
    ${EndIf}
  ${ElseIf} $LanroamExit != "0"
    !insertmacro LanroamError "The LANRoam service could not be installed. Run this installer again once this is fixed:$\n$\n$LanroamOutput"
    SetErrorLevel 1
    Abort
  ${EndIf}
!macroend

; A top-level place after Tauri's own macros, which the function needs.
!macro NSIS_HOOK_PREFINISHPAGE
  ; Tauri suggests removing the old version before an upgrade. That would remove our adapter, and Windows would make the
  ; home network a new, public one, so suggest the second choice instead: upgrading in place.
  Function LanroamGuiInit
    Push $0
    ReadRegStr $0 SHCTX "${UNINSTKEY}" "DisplayVersion"
    ${If} $0 != ""
      nsis_tauri_utils::SemverCompare "${VERSION}" $0
      Pop $0
      ${If} $0 = 1
        StrCpy $ReinstallPageCheck 2
      ${EndIf}
    ${EndIf}
    Pop $0
  FunctionEnd

  Function .onInstFailed
    ${If} $LanroamStopped = 1
      nsExec::ExecToStack '"$SYSDIR\sc.exe" start lanroamd'
      Pop $LanroamExit
      Pop $LanroamOutput
      ; 1056: it is running already. 1060: it was never installed.
      ${If} $LanroamExit != "0"
      ${AndIf} $LanroamExit != "1056"
      ${AndIf} $LanroamExit != "1060"
        !insertmacro LanroamError "The upgrade failed, and the LANRoam service could not be started again. LANRoam will not work until you run this installer again.$\n$\n$LanroamOutput"
      ${EndIf}
    ${EndIf}
  FunctionEnd
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
  ${If} ${FileExists} "${LANROAMD}"
    ${If} $UpdateMode = 1
      !insertmacro LanroamRun "stop"
    ${ElseIf} $DeleteAppDataCheckboxState = 1
      !insertmacro LanroamRun "uninstall --purge"
    ${Else}
      !insertmacro LanroamRun "uninstall"
    ${EndIf}
    ${If} $LanroamExit != "0"
      !insertmacro LanroamError "The LANRoam service could not be removed, so LANRoam is still installed. You can try again.$\n$\n$LanroamOutput"
      SetErrorLevel 1
      Abort
    ${EndIf}
  ${EndIf}
!macroend
