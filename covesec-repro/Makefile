PY ?= python3

.PHONY: reproduce test paper single checksums clean all

all: reproduce test paper

# Regenerate every table/number of the paper from the archived records and verify them (no GPU needed).
reproduce:
	$(PY) scripts/reproduce_deterministic.py
	$(PY) scripts/reproduce_llm_tables.py
	$(PY) scripts/reproduce_flow_tables.py
	$(PY) scripts/make_appendix.py
	$(PY) scripts/check_paper_numbers.py

test:
	$(PY) -m unittest discover -s tests -v

paper: reproduce
	cd paper && latexmk -pdf -interaction=nonstopmode main.tex

single:
	$(PY) scripts/flatten_paper.py

checksums:
	cd . && find data src notebooks scripts paper/sections paper/main.tex paper/references.bib -type f | sort | xargs sha256sum > SHA256SUMS

clean:
	cd paper && latexmk -C
