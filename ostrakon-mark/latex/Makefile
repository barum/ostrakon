# OstrakonMark whitepaper Makefile.
# Builds main.pdf via pdflatex + bibtex + pdflatex + pdflatex.
# Mirrors ostrakon-hash/latex/Makefile (TMARK-00013).

LATEX  ?= pdflatex
BIBTEX ?= bibtex
NAME   ?= main
PDF    ?= OstrakonMark_Whitepaper.pdf

.PHONY: all clean buildinfo

all: $(PDF)

# Regenerate the build-info include with the *current* UTC date/time.
buildinfo:
	@DATE=$$(date -u +"%B %-d, %Y"); \
	 TIME=$$(date -u +"%H:%M UTC"); \
	 printf '%% Auto-generated at build time. Do not edit.\n\\newcommand{\\buildDate}{%s}\n\\newcommand{\\buildTime}{%s}\n' "$$DATE" "$$TIME" > _buildinfo.tex; \
	 echo "Regenerated _buildinfo.tex: $$DATE $$TIME"

$(PDF): buildinfo $(NAME).tex references.bib $(wildcard sec*.tex)
	$(LATEX)  -interaction=nonstopmode -halt-on-error $(NAME).tex
	$(BIBTEX) $(NAME)
	$(LATEX)  -interaction=nonstopmode -halt-on-error $(NAME).tex
	$(LATEX)  -interaction=nonstopmode -halt-on-error $(NAME).tex
	# One more pass if the last one still reports moved labels (longtable
	# column widths and cleveref names can take an extra run to settle).
	if grep -q 'Rerun to get' $(NAME).log; then \
	  $(LATEX) -interaction=nonstopmode -halt-on-error $(NAME).tex; \
	fi
	cp $(NAME).pdf $(PDF)

clean:
	rm -f *.aux *.bbl *.blg *.log *.out *.toc *.synctex.gz $(NAME).pdf $(PDF)
