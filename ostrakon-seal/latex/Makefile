# OstrakonSeal whitepaper Makefile.
# Builds main.pdf via pdflatex + bibtex + pdflatex + pdflatex.

LATEX  ?= pdflatex
BIBTEX ?= bibtex
NAME   ?= main
PDF    ?= OstrakonSeal_Whitepaper.pdf

.PHONY: all clean buildinfo

all: $(PDF)

# Regenerate the build-info include with the *current* UTC date/time and the
# source commit (TSEAL-00119; git describe --dirty, "unknown" outside a git checkout).
buildinfo:
	@DATE=$$(date -u +"%B %-d, %Y"); \
	 TIME=$$(date -u +"%H:%M UTC"); \
	 COMMIT=$$(git describe --always --dirty --abbrev=12 2>/dev/null || echo unknown); \
	 printf '%% Auto-generated at build time. Do not edit.\n\\newcommand{\\buildDate}{%s}\n\\newcommand{\\buildTime}{%s}\n\\newcommand{\\buildCommit}{%s}\n' "$$DATE" "$$TIME" "$$COMMIT" > _buildinfo.tex; \
	 echo "Regenerated _buildinfo.tex: $$DATE $$TIME $$COMMIT"

$(PDF): buildinfo $(NAME).tex references.bib $(wildcard sec*.tex)
	$(LATEX)  -interaction=nonstopmode -halt-on-error $(NAME).tex
	$(BIBTEX) $(NAME)
	$(LATEX)  -interaction=nonstopmode -halt-on-error $(NAME).tex
	$(LATEX)  -interaction=nonstopmode -halt-on-error $(NAME).tex
	@# Longtable widths and page labels can need further passes (TSEAL-00119).
	@for i in 1 2; do grep -Eq 'Rerun to get|Rerun LaTeX' $(NAME).log || break; \
	  $(LATEX) -interaction=nonstopmode -halt-on-error $(NAME).tex || exit 1; done
	@if grep -Eq 'Rerun to get|Rerun LaTeX' $(NAME).log; then echo 'warning: LaTeX still asks for a rerun'; fi
	cp $(NAME).pdf $(PDF)

clean:
	rm -f *.aux *.bbl *.blg *.log *.out *.toc *.synctex.gz $(NAME).pdf $(PDF)
