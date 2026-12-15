# XAI-IDS demo trên Windows 10/11: dựng một distro WSL2 Ubuntu riêng ("xai-lab") rồi chạy demo.sh trong đó.
#   powershell -ExecutionPolicy Bypass -File demo_windows.ps1                 (distro đặt ở C:\xai-wsl, cần ~10 GB trống)
#   powershell -ExecutionPolicy Bypass -File demo_windows.ps1 -Dir E:\xai-wsl -Distro xai-lab2
# Cần WSL2 (nếu chưa có: mở PowerShell quyền Admin, chạy `wsl --install --no-distribution`, khởi động lại máy).
# Đóng cửa sổ này là dừng demo.
param([string]$Dir = "C:\xai-wsl", [string]$Distro = "xai-lab")
$ErrorActionPreference = "Stop"
$Rootfs = "https://cloud-images.ubuntu.com/wsl/releases/24.04/current/ubuntu-noble-wsl-amd64-wsl.rootfs.tar.gz"

function Invoke-Wsl([string]$cmd) {
    wsl -d $Distro -u root -- bash -c $cmd
    if ($LASTEXITCODE -ne 0) { throw "Lệnh trong WSL lỗi: $cmd" }
}

wsl --status *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Chưa có WSL. Mở PowerShell quyền Admin, chạy: wsl --install --no-distribution, rồi khởi động lại máy."
    exit 1
}

$have = (wsl -l -q) -replace "`0", "" | Where-Object { $_.Trim() -eq $Distro }
if (-not $have) {
    New-Item -ItemType Directory -Force $Dir | Out-Null
    $tar = Join-Path $Dir "ubuntu.tar.gz"
    $ProgressPreference = "SilentlyContinue"
    $sums = Join-Path $Dir "SHA256SUMS"
    Invoke-WebRequest ($Rootfs -replace "[^/]+$", "SHA256SUMS") -OutFile $sums
    $want = (Select-String -Path $sums -SimpleMatch "ubuntu-noble-wsl-amd64-wsl.rootfs.tar.gz").Line.Split(" ")[0].ToUpper()
    # a cached copy goes stale when Ubuntu republishes "current", or corrupt on a bad disk: fetch it again
    if ((Test-Path $tar) -and (Get-FileHash $tar -Algorithm SHA256).Hash -ne $want) { Remove-Item $tar }
    if (-not (Test-Path $tar)) {
        Write-Host "Tải Ubuntu 24.04 cho WSL (~350 MB)..."
        Invoke-WebRequest $Rootfs -OutFile $tar
    }
    if ((Get-FileHash $tar -Algorithm SHA256).Hash -ne $want) { Remove-Item $tar; throw "File Ubuntu tải về sai checksum, kiểm tra mạng rồi chạy lại" }
    wsl --import $Distro (Join-Path $Dir "distro") $tar --version 2
    if ($LASTEXITCODE -ne 0) { throw "wsl --import lỗi" }
    Invoke-Wsl "printf '[boot]\nsystemd=true\n' > /etc/wsl.conf"   # docker chạy như service
    wsl --terminate $Distro | Out-Null
}

$src = (wsl -d $Distro -u root -- wslpath -a ($PSScriptRoot -replace "\\", "/")) -replace "`0", ""
Write-Host "Chép dự án vào WSL: /root/xai-ids"
Invoke-Wsl "mkdir -p /root/xai-ids && cd '$src' && tar --exclude=.venv --exclude=.venv-linux --exclude=.git --exclude=data/raw -cf - . | tar -xf - -C /root/xai-ids"

Write-Host "Khởi động demo (lần đầu phải build image, mất 10-20 phút)..."
# giữ một phiên WSL mở: Windows tắt distro khi không còn phiên nào, kéo theo lab và web
wsl -d $Distro -u root -- bash -c "cd /root/xai-ids && bash demo.sh up && echo && echo 'Nhật ký phát hiện (Ctrl+C hoặc đóng cửa sổ để dừng):' && tail -f logs/inference.log"
