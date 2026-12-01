; Hooks do instalador NSIS do TKV: serviço da VPN (tkv-vpnsvc) e WireGuardNT.
;
; Os arquivos não passam pelos "resources" do Tauri para não exigir o build de
; release do serviço durante o desenvolvimento. `npm run build` gera tudo antes.

!macro NSIS_HOOK_PREINSTALL
  ; Atualização: para e remove o serviço antigo antes de substituir os arquivos.
  ${If} ${FileExists} "$INSTDIR\tkv-vpnsvc.exe"
    nsExec::ExecToLog '"$INSTDIR\tkv-vpnsvc.exe" uninstall'
    Pop $0
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  SetOutPath "$INSTDIR"
  File "${__FILEDIR__}\..\..\..\target\release\tkv-vpnsvc.exe"
  File "${__FILEDIR__}\..\bin\wireguard.dll"
  File "${__FILEDIR__}\..\bin\wireguard-nt-LICENSE.txt"
  nsExec::ExecToLog '"$INSTDIR\tkv-vpnsvc.exe" install'
  Pop $0
  ${If} $0 != "0"
    MessageBox MB_ICONEXCLAMATION|MB_OK "O serviço da VPN não pôde ser instalado (código $0). O antivírus funciona normalmente; a VPN ficará indisponível."
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Remove o serviço (desconecta o túnel e o Kill Switch) antes de apagar os arquivos.
  ${If} ${FileExists} "$INSTDIR\tkv-vpnsvc.exe"
    nsExec::ExecToLog '"$INSTDIR\tkv-vpnsvc.exe" uninstall'
    Pop $0
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  Delete "$INSTDIR\tkv-vpnsvc.exe"
  Delete "$INSTDIR\wireguard.dll"
  Delete "$INSTDIR\wireguard-nt-LICENSE.txt"
  RMDir "$INSTDIR"
!macroend
