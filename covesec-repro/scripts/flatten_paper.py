#!/usr/bin/env python3
"""Inline every \\input{...} of paper/main.tex into paper/main_single.tex (for arXiv or journal upload)."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = os.path.join(ROOT, "paper")


def inline(text):
    def rep(m):
        path = os.path.join(P, m.group(1) if m.group(1).endswith(".tex") else m.group(1) + ".tex")
        return inline(open(path).read())
    return re.sub(r"\\input\{([^}]+)\}", rep, text)


out = inline(open(os.path.join(P, "main.tex")).read())
open(os.path.join(P, "main_single.tex"), "w").write(out)
print("wrote paper/main_single.tex (keep references.bib next to it, or paste main.bbl for submission)")
