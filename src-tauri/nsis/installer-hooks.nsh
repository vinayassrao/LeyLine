!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog '"$INSTDIR\leyline-desktop.exe" --cleanup'
!macroend
