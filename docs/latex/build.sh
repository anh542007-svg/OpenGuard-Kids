#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
for name in main technical ai_usage; do
  pdflatex -interaction=nonstopmode -halt-on-error "$name.tex" >/dev/null
  pdflatex -interaction=nonstopmode -halt-on-error "$name.tex" >/dev/null
  grep 'Output written on' "$name.log" | tail -n 1 || true
done
cp -f main.pdf ../BaoCao.pdf
cp -f technical.pdf ../BaoCaoKyThuatMang.pdf
cp -f ai_usage.pdf ../AI_USAGE.pdf
rm -f *.aux *.log *.out *.toc *.fls *.fdb_latexmk *.synctex.gz main.pdf technical.pdf ai_usage.pdf
rm -rf build
echo "Da tao BaoCao.pdf, BaoCaoKyThuatMang.pdf va AI_USAGE.pdf"
