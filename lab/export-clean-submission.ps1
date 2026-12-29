# -*- coding: utf-8 -*-
# Export clean submission folder & ZIP for OpenGuard Kids (OGK).
# Safe to push directly to GitHub/GitLab or zip and upload to Moodle.
$ErrorActionPreference = 'Stop'

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$ExportRoot = Join-Path $Root 'export'
$OutDir = Join-Path $ExportRoot 'OGK-NopBai-Sach'
$OutZip = Join-Path $ExportRoot 'OGK-NopBai-Sach.zip'

Write-Host "[1/4] Dang chuan bi thu muc xuat sach: $OutDir"
New-Item -ItemType Directory -Path $ExportRoot -Force | Out-Null
if (Test-Path -LiteralPath $OutDir) { Remove-Item -LiteralPath $OutDir -Recurse -Force }
if (Test-Path -LiteralPath $OutZip) { Remove-Item -LiteralPath $OutZip -Force }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

# Whitelist thu muc & tep sach can nop
$CopyDirs = @('agent', 'server', 'dashboard', 'lab', 'tests', 'evidence', 'docs')
$CopyRootFiles = @(
    'README.md',
    '.gitignore',
    'launcher.py',
    'ogk_console.py',
    'ogk-agent.spec',
    'ogk-launcher.spec',
    '1-server.cmd',
    '2-server-lan.cmd',
    '3-agent.cmd',
    '4-tray.cmd',
    '10-dat-lai-agent.cmd',
    '13-loc-web.cmd',
    '14-khoi-phuc-dns.cmd',
    'build-service.cmd',
    'dong-goi-may-tre.cmd',
    'DONG-GOI-NOP-BAI.cmd',
    'reset-password.cmd',
    'install-service.ps1',
    'update-service.ps1',
    'uninstall-service.ps1'
)

$ExcludeDirNames = @('__pycache__', '.pytest_cache', '.ruff_cache', 'build', 'nhat_ki_ai_cua_vinh')
$ExcludeFileExts = @('.pyc', '.pyo', '.aux', '.log', '.out', '.toc', '.fls', '.fdb_latexmk', '.synctex.gz')
$ExcludeRelPaths = @(
    'docs\DoAn_UD_QL_SD_PC_TreEm.docx',
    'docs\BaoCao_OpenGuardKids.docx',
    'docs\latex\main.pdf',
    'docs\latex\technical.pdf',
    'docs\latex\ai_usage.pdf'
)

Write-Host "[2/4] Dang sao chep ma nguon, minh chung va bao cao sach..."
foreach ($relFile in $CopyRootFiles) {
    $src = Join-Path $Root $relFile
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $OutDir $relFile) -Force
    }
}

foreach ($dirName in $CopyDirs) {
    $srcDir = Join-Path $Root $dirName
    $allFiles = Get-ChildItem -LiteralPath $srcDir -Recurse -File -Force
    foreach ($f in $allFiles) {
        $rel = $f.FullName.Substring($Root.Length + 1)
        $parts = $rel -split '\\'
        $skip = $false
        foreach ($p in $parts) {
            if ($ExcludeDirNames -contains $p) { $skip = $true; break }
        }
        if ($skip) { continue }
        if ($ExcludeFileExts -contains $f.Extension.ToLowerInvariant()) { continue }
        if ($ExcludeRelPaths -contains $rel) { continue }
        $dst = Join-Path $OutDir $rel
        $dstParent = Split-Path -Parent $dst
        if (-not (Test-Path -LiteralPath $dstParent)) {
            New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
        }
        Copy-Item -LiteralPath $f.FullName -Destination $dst -Force
    }
}

# Neu docs\BaoCao_OpenGuardKids.docx moi hon (do BaoCao.docx dang mo trong Word), dung ban moi lam docs\BaoCao.docx
$FreshDocx = Join-Path $Root 'docs\BaoCao_OpenGuardKids.docx'
if (Test-Path -LiteralPath $FreshDocx) {
    Copy-Item -LiteralPath $FreshDocx -Destination (Join-Path $OutDir 'docs\BaoCao.docx') -Force
}

Write-Host "[3/4] Dang kiem tra an toan, quyen rieng tu va du tai lieu bat buoc..."
$RequiredFiles = @(
    'README.md',
    'docs\BaoCao.docx',
    'docs\BaoCao.pdf',
    'docs\BaoCaoKyThuatMang.pdf',
    'docs\AI_USAGE.pdf',
    'docs\AI_USAGE.md',
    'docs\PRIVACY.md',
    'docs\THREATMODEL.md',
    'docs\HUONG_DAN_TEST.md',
    'evidence\README.md',
    'evidence\merged-windows\Tests-228-Windows-final.txt',
    'tests\test-results.txt'
)
foreach ($req in $RequiredFiles) {
    if (-not (Test-Path -LiteralPath (Join-Path $OutDir $req))) {
        throw "THIEU TEP BAT BUOC trong goi nop sach: $req"
    }
}

$ForbiddenNames = @('identity.bin', 'new.bin', 'wipe.bin', 'tray.token', 'LOI.md', 'CON_THIEU.md', 'DoAn_UD_QL_SD_PC_TreEm.pdf')
$ForbiddenExts = @('.sqlite3', '.sqlite3-wal', '.sqlite3-shm', '.key', '.mp4', '.pyc', '.pyo')
$ExportFiles = Get-ChildItem -LiteralPath $OutDir -Recurse -File -Force
foreach ($ef in $ExportFiles) {
    if ($ForbiddenNames -contains $ef.Name) {
        throw "PHAT HIEN TEP CAM trong goi nop sach: $($ef.FullName)"
    }
    if ($ForbiddenExts -contains $ef.Extension.ToLowerInvariant()) {
        throw "PHAT HIEN DUOI TEP CAM trong goi nop sach: $($ef.FullName)"
    }
}

# Quet nhanh thong tin ca nhan trong tep van ban (bo qua chinh script nay va fixture gia lap)
$TextExts = @('.py', '.md', '.txt', '.csv', '.tex', '.ps1', '.cmd', '.sh', '.html', '.css', '.js', '.json', '.spec')
$LeakHits = @()
foreach ($ef in $ExportFiles) {
    $relCheck = $ef.FullName.Substring($OutDir.Length + 1)
    if ($relCheck -eq 'lab\export-clean-submission.ps1') { continue }
    if ($TextExts -contains $ef.Extension.ToLowerInvariant()) {
        $hits = Select-String -LiteralPath $ef.FullName -Pattern 'anh54(?!2007)|C:\\Users\\(?!kid\\AppData\\Local)' -SimpleMatch:$false -ErrorAction SilentlyContinue
        if ($hits) {
            foreach ($h in $hits) {
                $LeakHits += "${relCheck}:$($h.LineNumber)"
            }
        }
    }
}
if ($LeakHits.Count -gt 0) {
    Write-Host "CANH BAO: Phat hien duong dan/ten ca nhan trong:" -ForegroundColor Yellow
    $LeakHits | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
    throw "Hay kiem tra va luoc bo thong tin ca nhan truoc khi nop."
}

Write-Host "[4/4] Dang nen tep ZIP sach: $OutZip"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($OutDir, $OutZip, [System.IO.Compression.CompressionLevel]::Optimal, $false)

$DirBytes = ($ExportFiles | Measure-Object -Property Length -Sum).Sum
$ZipBytes = (Get-Item -LiteralPath $OutZip).Length
Write-Host ""
Write-Host "=== HOAN TAT XUAT GOI NOP BAI SACH ===" -ForegroundColor Green
Write-Host ("Thu muc sach : {0} ({1} tep, {2:N2} MB)" -f $OutDir, $ExportFiles.Count, ($DirBytes / 1MB))
Write-Host ("Tep ZIP sach : {0} ({1:N2} MB)" -f $OutZip, ($ZipBytes / 1MB))
Write-Host "Kiem tra cam/rieng tu: PASS (0 tep nhay cam, 0 duong dan ca nhan)"
Write-Host ""
Write-Host "Lenh day len GitHub/GitLab tu thu muc sach (chi giu dung file can nop):"
Write-Host "  cd `"$OutDir`""
Write-Host "  git init"
Write-Host "  git branch -M main"
Write-Host "  git add ."
Write-Host "  git commit -m `"OpenGuard Kids: ban nop do an sach`""
Write-Host "  git remote add origin https://github.com/anh542007-svg/OpenGuard-Kids.git"
Write-Host "  git push -u origin main"
