$out = @()
try { Import-Module WebAdministration -ErrorAction Stop } catch {}
$out += "W3SVC-before: " + (Get-Service W3SVC -ErrorAction SilentlyContinue).Status
try { $out += "pool-before: " + (Get-WebAppPoolState DefaultAppPool).Value } catch { $out += "pool-before-err: $($_.Exception.Message)" }
# Clear rapid-fail auto-disable and restart
try { Start-WebAppPool -Name DefaultAppPool -ErrorAction SilentlyContinue } catch {}
iisreset /restart | Out-Null
Start-Sleep -Seconds 5
$out += "W3SVC-after: " + (Get-Service W3SVC -ErrorAction SilentlyContinue).Status
try { $out += "pool-after: " + (Get-WebAppPoolState DefaultAppPool).Value } catch {}
$out += "listen80: " + ((Get-NetTCPConnection -LocalPort 80 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1).LocalAddress)
try { $out += "localcurl: " + (Invoke-WebRequest -UseBasicParsing -Uri http://localhost/ -TimeoutSec 10).StatusCode } catch { $out += "localcurl-ERR: $($_.Exception.Message)" }
$out -join "`n"