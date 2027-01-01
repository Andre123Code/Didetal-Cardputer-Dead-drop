$log = "$env:TEMP\wikiimp3.log"
Set-Content -Path $log -Value "start"
function Log($m) { Add-Content -Path $log -Value $m; Write-Output $m }

netsh wlan connect name="DIGITAL DEAD DROP" | Out-Null
Start-Sleep -Seconds 7

# wait for HTTPS status
$ok = $false
for ($i = 0; $i -lt 12 -and -not $ok; $i++) {
  $out = (& curl.exe -k -s --max-time 8 "https://192.168.4.1/status" 2>&1) -join "`n"
  if ($out -match '"status"') { Log "HTTPS_STATUS_OK $out"; $ok = $true }
  else { Log "wait https $i"; Start-Sleep -Seconds 2 }
}
if (-not $ok) { Log "ABORT https unreachable"; exit 1 }

$loginOut = (& curl.exe -k -s --max-time 15 "https://192.168.4.1/api/admin/login?user=admin&pass=admin123" 2>&1) -join "`n"
Log "LOGIN $loginOut"
$tok = $null
if ($loginOut -match '"token":"([^"]+)"') { $tok = $matches[1] }
if (-not $tok) { Log "ABORT no token"; exit 1 }

$rootPath = "C:\Users\Xandi\Documents\Digetal dead drop\wiki_articles\root.html"
& curl.exe -k -s --max-time 60 -o $rootPath "https://192.168.4.1/" 2>&1 | Out-Null
$rootLen = (Get-Item $rootPath -ErrorAction SilentlyContinue).Length
$rootText = ""
if (Test-Path $rootPath) { $rootText = Get-Content $rootPath -Raw }
Log "ROOT len=$rootLen black=$($rootText -match 'background:#000') wikiTab=$($rootText -match 'data-t=.wiki.')"

$col = (& curl.exe -k -s --max-time 15 "https://192.168.4.1/api/wiki/collection/create?token=$tok&name=survival" 2>&1) -join "`n"
Log "CREATE_COL $col"

$zip = "C:\Users\Xandi\Documents\Digetal dead drop\wiki_articles\survival.zip"
$upOut = (& curl.exe -k -s --max-time 120 -X POST -H "Expect:" --data-binary "@$zip" "https://192.168.4.1/api/wiki/zip/upload?token=$tok" 2>&1) -join "`n"
Log "ZIP_UPLOAD $upOut"

$impOut = (& curl.exe -k -s --max-time 120 "https://192.168.4.1/api/wiki/zip/import?token=$tok&collection=survival" 2>&1) -join "`n"
Log "ZIP_IMPORT $impOut"

$artsOut = (& curl.exe -k -s --max-time 30 "https://192.168.4.1/api/wiki/articles?token=$tok&collection=survival" 2>&1) -join "`n"
try {
  $aj = $artsOut | ConvertFrom-Json
  Log "ARTICLES count=$($aj.articles.Count)"
  $aj.articles | ForEach-Object { Log (" - " + $_.title) }
} catch { Log "ARTICLES_PARSE_FAIL $artsOut" }
Log "DONE"
