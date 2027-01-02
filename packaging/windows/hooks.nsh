; Our steps in Tauri's NSIS installer. lanroamd does the real work; see cmd/lanroamd/install_windows.go.
!include WinVer.nsh

!define LANROAMD "$INSTDIR\install\lanroamd.exe"
!define LANROAMD_BUILT "${__FILEDIR__}\..\..\dist\desktop-bin\lanroamd.exe"
!define MUI_UNCONFIRMPAGE_TEXT_TOP "This removes the LANRoam app, its background service and its network adapter.$\r$\n$\r$\nUnless you tick the box below, this PC's sign-ins stay on its disk, and anyone who can administer this PC can use them. Deleting them does not remove this device from your account: to do that, sign out in the app first."

!define MUI_CUSTOMFUNCTION_GUIINIT LanroamGuiInit

Var LanroamExit
Var LanroamOutput
Var LanroamUser
Var LanroamFile
Var LanroamTries
Var LanroamDir32
Var LanroamKeepShortcuts ; 1 during an upgrade, which leaves shortcuts as the user has them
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

; Run before anything already in $INSTDIR, using our own copy of lanroamd, as the one there may be another user's.
!macro LanroamTryFolder
  InitPluginsDir
  File "/oname=$PLUGINSDIR\lanroamd.exe" "${LANROAMD_BUILT}"
  nsExec::ExecToStack '"$PLUGINSDIR\lanroamd.exe" check-folder "$INSTDIR"'
  Pop $LanroamExit
  Pop $LanroamOutput
!macroend

!macro LanroamCheckFolder FAILED
  !insertmacro LanroamTryFolder
  ${If} $LanroamExit != "0"
    !insertmacro LanroamError "${FAILED} because it is not safe to run what is in $INSTDIR. Only administrators may be able to change that folder, as in Program Files.$\n$\n$LanroamOutput"
    SetErrorLevel 1
    Abort
  ${EndIf}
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

; Tauri tries once and ignores a failure, which happens when Explorer or a virus scanner has the shortcut open.
; Only shortcuts that open our app are touched.
!macro LanroamRemoveShortcut FILE
  StrCpy $LanroamTries 0
  ${DoWhile} ${FileExists} "${FILE}"
    !insertmacro IsShortcutTarget "${FILE}" "$INSTDIR\${MAINBINARYNAME}.exe"
    Pop $ShortcutTargetMatches
    ${If} $ShortcutTargetMatches <> 1
      !insertmacro IsShortcutTarget "${FILE}" "$LanroamDir32\${MAINBINARYNAME}.exe"
      Pop $ShortcutTargetMatches
    ${EndIf}
    ${If} $ShortcutTargetMatches = 1
      Delete "${FILE}"
    ${EndIf}
    IntOp $LanroamTries $LanroamTries + 1
    ${If} $ShortcutTargetMatches <> 1
    ${AndIf} $LanroamTries > 3
      ${ExitDo} ; another program's, or unreadable
    ${EndIf}
    ${If} $LanroamTries > 25
      ${If} $ShortcutTargetMatches = 1
        !insertmacro LanroamError "${FILE} is in use and could not be deleted. You can delete it yourself."
      ${EndIf}
      ${ExitDo}
    ${EndIf}
    ${If} ${FileExists} "${FILE}"
      Sleep 200
    ${EndIf}
  ${Loop}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
    ; This uninstaller is a 32-bit program. When a 64-bit one, such as Explorer, made the shortcut, Windows tells us its
    ; target is under Program Files (x86).
    StrLen $LanroamTries "$PROGRAMFILES64\"
    StrCpy $LanroamDir32 $INSTDIR $LanroamTries
    ${If} $LanroamDir32 == "$PROGRAMFILES64\"
      StrCpy $LanroamDir32 $INSTDIR "" $LanroamTries
      StrCpy $LanroamDir32 "$PROGRAMFILES32\$LanroamDir32"
    ${Else}
      StrCpy $LanroamDir32 $INSTDIR
    ${EndIf}
    SetShellVarContext current
    !insertmacro LanroamRemoveShortcut "$DESKTOP\${PRODUCTNAME}.lnk"
    !insertmacro LanroamRemoveShortcut "$SMPROGRAMS\${PRODUCTNAME}.lnk"
    SetShellVarContext all
    !insertmacro LanroamRemoveShortcut "$DESKTOP\${PRODUCTNAME}.lnk"
    !insertmacro LanroamRemoveShortcut "$SMPROGRAMS\${PRODUCTNAME}.lnk"
  ${EndIf}
!macroend

; The built-in Administrator account owns what it creates, and lanroamd trusts only the Administrators group.
!macro LanroamOwn FILE ARGS
  nsExec::ExecToStack '"$SYSDIR\icacls.exe" "${FILE}" /setowner *S-1-5-32-544 /Q ${ARGS}'
  Pop $LanroamExit
  Pop $LanroamOutput
  ${If} $LanroamExit != "0"
    !insertmacro LanroamError "LANRoam was not installed because ${FILE} could not be given to the Administrators group. Run this installer again once this is fixed:$\n$\n$LanroamOutput"
    SetErrorLevel 1
    Abort
  ${EndIf}
!macroend

; Tauri has made the folder by now, and the built-in Administrator account would own it. An empty folder is made again for
; the Administrators group; one with files in it is never taken over, as RMDir leaves it alone.
!macro LanroamRemakeEmptyFolder
  !insertmacro LanroamTryFolder
  ${If} $LanroamExit != "0"
    SetOutPath "$PLUGINSDIR" ; the current folder cannot be removed
    RMDir "$INSTDIR"
    ${IfNot} ${FileExists} "$INSTDIR\*.*"
      CreateDirectory "$INSTDIR"
      !insertmacro LanroamOwn "$INSTDIR" ""
      nsExec::ExecToStack '"$SYSDIR\icacls.exe" "$INSTDIR" /reset /Q' ; drops the account's own access too
      Pop $LanroamExit
      Pop $LanroamOutput
    ${EndIf}
    SetOutPath "$INSTDIR"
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
  !insertmacro LanroamRemakeEmptyFolder
  !insertmacro LanroamCheckFolder "LANRoam was not installed"
  ReadRegStr $LanroamOutput SHCTX "${UNINSTKEY}" "UninstallString"
  ${If} $LanroamOutput != ""
  ${AndIf} $NoShortcutMode <> 1
    StrCpy $LanroamKeepShortcuts 1
    StrCpy $NoShortcutMode 1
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
  ${If} $LanroamKeepShortcuts = 1
    StrCpy $NoShortcutMode 0 ; the finish page may still add one when asked
  ${EndIf}
  !insertmacro LanroamOwn "$INSTDIR" ""
  !insertmacro LanroamOwn "$INSTDIR\${MAINBINARYNAME}.exe" ""
  !insertmacro LanroamOwn "$INSTDIR\uninstall.exe" ""
  !insertmacro LanroamOwn "$INSTDIR\install" "/T"
  !insertmacro LanroamOwn "$INSTDIR\cli" "/T"
  !insertmacro LanroamOwn "$INSTDIR\licences" "/T"
  StrCpy $LanroamStopped 0 ; from here lanroamd starts it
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
  ; Otherwise each upgrade would offer to bring back a desktop shortcut the user deleted.
  !define MUI_FINISHPAGE_SHOWREADME_NOTCHECKED

  ; Tauri suggests removing the old version before an upgrade. That would remove our adapter, and Windows would make the
  ; home network a new, public one, so suggest the second choice instead: upgrading in place.
  Function LanroamGuiInit
    Push $0
    ReadRegStr $0 SHCTX "${UNINSTKEY}" "DisplayVersion"
    ${If} $0 != ""
      ; The next page can run the installed uninstaller.
      ${If} ${FileExists} "$INSTDIR\uninstall.exe"
        !insertmacro LanroamCheckFolder "LANRoam was not installed"
      ${EndIf}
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
    !insertmacro LanroamCheckFolder "LANRoam was not removed"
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
