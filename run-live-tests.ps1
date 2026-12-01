# Live FortiProxy regression run.
# Double-click run-live-tests.cmd to start this script.

$ErrorActionPreference = 'Stop'

Set-Location D:\fortiproxy-regression-test

if (-not (Test-Path -Path .\.venv\Scripts\python.exe)) {
    throw "Python virtual environment not found: .\.venv\Scripts\python.exe"
}

$env:FORTIPROXY_AUTH_MODE = "negotiate"
$env:FORTIPROXY_PROXY_DOMAIN = "<domain>"
$env:FORTIPROXY_PROXY_USERNAME = "<user>"
$env:FORTIPROXY_PROXY_PASSWORD = "<password>"
$env:FRT_SPLUNK_ENABLED = "1"
$env:FRT_SPLUNK_ADAPTER = "splunk_binding:query_policyid"
$env:FRT_RUN_ID = "os-upgrade-20261130"
$env:FRT_CONCURRENCY = "1"

if (-not $env:FORTIPROXY_PROXY_DOMAIN -or $env:FORTIPROXY_PROXY_DOMAIN -eq "<domain>") {
    $env:FORTIPROXY_PROXY_DOMAIN = Read-Host -Prompt "Proxy domain"
}
if (-not $env:FORTIPROXY_PROXY_USERNAME -or $env:FORTIPROXY_PROXY_USERNAME -eq "<user>") {
    $env:FORTIPROXY_PROXY_USERNAME = Read-Host -Prompt "Proxy user"
}
if (-not $env:FORTIPROXY_PROXY_PASSWORD -or $env:FORTIPROXY_PROXY_PASSWORD -eq "<password>") {
    $securePassword = Read-Host -Prompt "Proxy password" -AsSecureString
    $passwordBstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
    try {
        $env:FORTIPROXY_PROXY_PASSWORD = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($passwordBstr)
    }
    finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordBstr)
    }
}

& .\.venv\Scripts\python.exe -m pytest -o addopts="" -m live --html=report-live.html --self-contained-html --css=report-theme.css
