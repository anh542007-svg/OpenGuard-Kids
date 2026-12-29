$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
foreach ($name in @('main', 'technical', 'ai_usage')) {
    pdflatex -interaction=nonstopmode -halt-on-error "$name.tex" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Khong the bien dich $name.tex" }
    pdflatex -interaction=nonstopmode -halt-on-error "$name.tex" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Khong the bien dich $name.tex lan 2" }
    $logLine = Select-String -Path "$name.log" -Pattern 'Output written on' | Select-Object -Last 1
    if ($logLine) { Write-Host $logLine.Line }
}
Copy-Item 'main.pdf' '..\BaoCao.pdf' -Force
Copy-Item 'technical.pdf' '..\BaoCaoKyThuatMang.pdf' -Force
Copy-Item 'ai_usage.pdf' '..\AI_USAGE.pdf' -Force
# Don tep trung gian de thu muc docs/latex/ luon sach se
Remove-Item -Path '*.aux','*.log','*.out','*.toc','*.fls','*.fdb_latexmk','*.synctex.gz','main.pdf','technical.pdf','ai_usage.pdf' -Force -ErrorAction SilentlyContinue
if (Test-Path 'build') { Remove-Item -Path 'build' -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host 'Da tao BaoCao.pdf, BaoCaoKyThuatMang.pdf va AI_USAGE.pdf'
