; Registers the protection service after files are copied and removes it before uninstall.

!macro NSIS_HOOK_PREINSTALL
  ; Upgrade: stop the running service so its binary can be replaced.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop SentryCore'
  Sleep 1500
!macroend

!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog '"$INSTDIR\sentry-core.exe" service install'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "The SentryCore protection service could not be registered (code $0). Real-time protection will be unavailable until the installer is re-run as administrator."
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog '"$INSTDIR\sentry-core.exe" service uninstall'
!macroend
