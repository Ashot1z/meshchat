# Автоматический прогон демо-сценария MeshChat.
#
# Топология (все узлы на одной машине, разные порты):
#   N1 (:51001) и N3 (:51003), N5 (:51005) — сегмент discovery :50000
#   N4 (:51004) — сегмент discovery :50001
#   N2 (:51002) — участник обоих сегментов, промежуточный ретранслятор
#   TAP (:51009) — перехватчик трафика
#
# Сценарий: обнаружение соседей, прямая доставка, пересылка через N2,
# broadcast, тайм-аут N5 по TTL, история и поиск (вариант D).
#
# Запуск:  pwsh -File demo\run_demo.ps1
# Результаты: каталог capture\

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

New-Item -ItemType Directory -Force -Path capture, docs | Out-Null
Get-ChildItem capture -ErrorAction SilentlyContinue | Remove-Item -Force
Remove-Item logs\*.log, history_*.db -ErrorAction SilentlyContinue

$env:PYTHONUTF8 = "1"

$procs = @()
foreach ($n in @(
    @{ id = "N1"; port = 51001; beacon = "50000" },
    @{ id = "N2"; port = 51002; beacon = "50000,50001" },
    @{ id = "N3"; port = 51003; beacon = "50000" },
    @{ id = "N4"; port = 51004; beacon = "50001" },
    @{ id = "N5"; port = 51005; beacon = "50000" }
)) {
    $argLine = "-m meshchat --id $($n.id) --port $($n.port) --beacon-port $($n.beacon)"
    $procs += Start-Process python -ArgumentList $argLine `
        -RedirectStandardInput "demo\$($n.id).cmd" `
        -RedirectStandardOutput "capture\$($n.id).out.txt" `
        -RedirectStandardError "capture\$($n.id).err.txt" `
        -WorkingDirectory $root -PassThru -NoNewWindow
}

$tap = Start-Process python -ArgumentList "tools\wiretap.py --tcp-port 51009 --beacon-port 50000 --duration 45 --out capture\wiretap_capture.txt" `
    -RedirectStandardOutput "capture\TAP.out.txt" `
    -WorkingDirectory $root -PassThru -NoNewWindow

foreach ($p in ($procs + $tap)) {
    if (-not $p.WaitForExit(120000)) { $p.Kill() }
}

Copy-Item capture\wiretap_capture.txt docs\capture_wiretap.txt -Force -ErrorAction SilentlyContinue
Write-Host "DEMO DONE — результаты в capture\"