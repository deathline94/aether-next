!macro NSIS_HOOK_POSTINSTALL
    ; Exempt Microsoft Store & sibling UWP AppContainers from Windows localhost
    ; isolation so System Proxy mode (127.0.0.1:<port>) works without a blank screen.
    nsExec::ExecToLog '"$SYSDIR\CheckNetIsolation.exe" LoopbackExempt -a -n=Microsoft.WindowsStore_8wekyb3d8bbwe'
    nsExec::ExecToLog '"$SYSDIR\CheckNetIsolation.exe" LoopbackExempt -a -n=Microsoft.StorePurchaseApp_8wekyb3d8bbwe'
    nsExec::ExecToLog '"$SYSDIR\CheckNetIsolation.exe" LoopbackExempt -a -n=Microsoft.DesktopAppInstaller_8wekyb3d8bbwe'
    nsExec::ExecToLog '"$SYSDIR\CheckNetIsolation.exe" LoopbackExempt -a -n=Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy'
    nsExec::ExecToLog '"$SYSDIR\CheckNetIsolation.exe" LoopbackExempt -a -n=Microsoft.Windows.CloudExperienceHost_cw5n1h2txyewy'
    nsExec::ExecToLog '"$SYSDIR\CheckNetIsolation.exe" LoopbackExempt -a -n=Microsoft.XboxApp_8wekyb3d8bbwe'
    nsExec::ExecToLog '"$SYSDIR\CheckNetIsolation.exe" LoopbackExempt -a -n=Microsoft.GamingApp_8wekyb3d8bbwe'
!macroend
