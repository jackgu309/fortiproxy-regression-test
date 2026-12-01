# Live FortiProxy regression run.
# Double-click run-live-tests.cmd to start this script.

$ErrorActionPreference = 'Stop'

Set-Location -Path $PSScriptRoot

$pythonExe = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -Path $pythonExe)) {
    throw "Python virtual environment not found: $pythonExe"
}

$env:FORTIPROXY_AUTH_MODE = 'negotiate'

if (-not $env:FORTIPROXY_PROXY_DOMAIN) {
    $env:FORTIPROXY_PROXY_DOMAIN = Read-Host -Prompt 'Proxy domain'
}
if (-not $env:FORTIPROXY_PROXY_USERNAME) {
    $env:FORTIPROXY_PROXY_USERNAME = Read-Host -Prompt 'Proxy user'
}
if (-not $env:FORTIPROXY_PROXY_PASSWORD) {
    $securePassword = Read-Host -Prompt 'Proxy password' -AsSecureString
    $passwordBstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
    try {
        $env:FORTIPROXY_PROXY_PASSWORD = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($passwordBstr)
    }
    finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordBstr)
    }
}

$env:FRT_SPLUNK_ENABLED = '1'
$env:FRT_SPLUNK_ADAPTER = 'splunk_binding:query_policyid'
$env:FRT_RUN_ID = 'os-upgrade-20261130'
$env:FRT_CONCURRENCY = '1'

& $pythonExe -m pytest -o addopts="" -m live --html=report-live.html --self-contained-html
