@echo off
:: /var/ossec/active-response/bin/windows-kill-process.cmd
:: Active Response: Windows process termination + firewall block
::
:: MITRE: T1003.001 countermeasure (triggered by LSASS access alert)
:: Triggers: Rule 100001 (LSASS memory access)
:: Owner: SOC Detection Engineering
::
:: DEPLOYMENT:
::   Copy to: C:\Program Files (x86)\ossec-agent\active-response\bin\
::   Permissions: SYSTEM + Administrators (read + execute only)

setlocal EnableDelayedExpansion

:: ============================================================
:: ARGUMENTS — Wazuh passes these positionally
:: ============================================================
set ACTION=%1
set USER=%2
set IP=%3
set ALERT_ID=%4
set RULE_ID=%5

:: ============================================================
:: CONFIGURATION
:: ============================================================
set LOG_FILE=C:\Program Files (x86)\ossec-agent\active-response\active-responses.log

:: ============================================================
:: LOGGING
:: ============================================================
echo %DATE% %TIME% [AR:windows-kill-process] ACTION=%ACTION% IP=%IP% RULE=%RULE_ID% ALERT=%ALERT_ID% >> "%LOG_FILE%"

:: ============================================================
:: MAIN LOGIC
:: ============================================================
if /i "%ACTION%"=="add" (
    goto :BLOCK
)
if /i "%ACTION%"=="delete" (
    goto :UNBLOCK
)
echo ERROR: Unknown action %ACTION% >> "%LOG_FILE%"
exit /b 1

:BLOCK
    :: --------------------------------------------------------
    :: STEP 1: Terminate suspicious LSASS-accessing processes
    :: WHY rundll32: comsvcs.dll MiniDump technique (T1003.001)
    ::      uses rundll32.exe as the host process.
    ::      Killing it terminates the dump operation mid-flight.
    :: --------------------------------------------------------
    echo [STEP 1] Terminating suspicious rundll32 instances... >> "%LOG_FILE%"

    for /f "tokens=2" %%i in (
        'tasklist /FI "IMAGENAME eq rundll32.exe" /NH 2^>nul ^| findstr /r "[0-9]"'
    ) do (
        echo Terminating rundll32.exe PID %%i >> "%LOG_FILE%"
        taskkill /PID %%i /F /T 2>>"%LOG_FILE%"
        :: WHY /F: Force kill. Some processes ignore normal termination.
        :: WHY /T: Kill entire process TREE rooted at this PID.
        ::         Prevents child processes surviving the parent kill.
    )

    :: --------------------------------------------------------
    :: STEP 2: Block attacker IP via Windows Firewall
    :: WHY Firewall over netsh winsock: Firewall blocks at the
    ::      network stack level, not application level.
    ::      Attacker cannot bypass via raw sockets.
    :: --------------------------------------------------------
    echo [STEP 2] Adding Windows Firewall block for %IP%... >> "%LOG_FILE%"

    :: Block inbound from attacker
    netsh advfirewall firewall add rule ^
        name="SOC-AR-BLOCK-IN-%ALERT_ID%" ^
        dir=in ^
        action=block ^
        remoteip=%IP% ^
        profile=any ^
        description="Wazuh AR block: Rule %RULE_ID% Alert %ALERT_ID%" ^
        >> "%LOG_FILE%" 2>&1

    :: Block outbound to attacker (cut potential C2 callback)
    netsh advfirewall firewall add rule ^
        name="SOC-AR-BLOCK-OUT-%ALERT_ID%" ^
        dir=out ^
        action=block ^
        remoteip=%IP% ^
        profile=any ^
        description="Wazuh AR block: Rule %RULE_ID% Alert %ALERT_ID%" ^
        >> "%LOG_FILE%" 2>&1

    echo [COMPLETE] Containment actions applied for alert %ALERT_ID% >> "%LOG_FILE%"
    goto :EOF

:UNBLOCK
    :: --------------------------------------------------------
    :: Remove firewall rules by alert ID (precise removal)
    :: WHY by name not by IP: Named rules can be removed without
    ::      accidentally removing other legitimate firewall rules
    ::      that happen to reference the same IP.
    :: --------------------------------------------------------
    echo [STEP 1] Removing Windows Firewall blocks for alert %ALERT_ID%... >> "%LOG_FILE%"

    netsh advfirewall firewall delete rule ^
        name="SOC-AR-BLOCK-IN-%ALERT_ID%" ^
        >> "%LOG_FILE%" 2>&1

    netsh advfirewall firewall delete rule ^
        name="SOC-AR-BLOCK-OUT-%ALERT_ID%" ^
        >> "%LOG_FILE%" 2>&1

    echo [COMPLETE] Firewall rules removed for alert %ALERT_ID% >> "%LOG_FILE%"
    goto :EOF
