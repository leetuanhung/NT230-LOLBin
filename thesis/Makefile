SHELL := /bin/bash
BUILD := build
OUT := khoa-luan-lolbin-r8.pdf

.PHONY: pdf clean

pdf:
	mkdir -p $(BUILD)
	pdflatex -interaction=nonstopmode -halt-on-error -output-directory=$(BUILD) main.tex
	BIBINPUTS=.: BSTINPUTS=.: bibtex $(BUILD)/main
	pdflatex -interaction=nonstopmode -halt-on-error -output-directory=$(BUILD) main.tex
	pdflatex -interaction=nonstopmode -halt-on-error -output-directory=$(BUILD) main.tex
	cp $(BUILD)/main.pdf $(OUT)
	@echo "Built $(OUT)"

clean:
	rm -rf $(BUILD)
