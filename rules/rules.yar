rule SuspiciousPasswordString
{
    meta:
        description = "Detects password-related strings"
        severity = "high"

    strings:
        $password = "password" nocase
        $passwd = "passwd" nocase
        $pwd = "pwd" nocase

    condition:
        any of them
}


rule SuspiciousPowerShell
{
    meta:
        description = "Detects PowerShell execution"
        severity = "high"

    strings:
        $powershell = "powershell.exe" nocase
        $powershell_short = "powershell" nocase
        $bypass = "-ExecutionPolicy Bypass" nocase

    condition:
        any of them
}


rule SuspiciousCmd
{
    meta:
        description = "Detects Windows command shell execution"
        severity = "medium"

    strings:
        $cmd = "cmd.exe" nocase
        $cmd_short = "cmd /c" nocase

    condition:
        any of them
}


rule SuspiciousIP
{
    meta:
        description = "Detects private IPv4 address indicators"
        severity = "medium"

    strings:
        $ip1 = "192.168." nocase
        $ip2 = "10." nocase
        $ip3 = "172.16." nocase

    condition:
        any of them
}


rule SuspiciousURL
{
    meta:
        description = "Detects HTTP/HTTPS URLs"
        severity = "medium"

    strings:
        $http = "http://" nocase
        $https = "https://" nocase

    condition:
        any of them
}


rule SuspiciousWindowsPath
{
    meta:
        description = "Detects Windows executable paths"
        severity = "medium"

    strings:
        $users = "C:\\Users\\" nocase
        $windows = "C:\\Windows\\" nocase
        $programdata = "C:\\ProgramData\\" nocase

    condition:
        any of them
}


rule SuspiciousRegistryRun
{
    meta:
        description = "Detects Windows persistence Run registry keys"
        severity = "high"

    strings:
        $run = "CurrentVersion\\Run" nocase
        $runonce = "CurrentVersion\\RunOnce" nocase

    condition:
        any of them
}


rule SuspiciousUNCPath
{
    meta:
        description = "Detects UNC network paths"
        severity = "medium"

    strings:
        $unc = "\\\\SERVER\\" nocase
        $admin_share = "\\\\ADMIN$\\" nocase

    condition:
        any of them
}