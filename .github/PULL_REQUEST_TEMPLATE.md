## Summary
What does this pull request change and why?

## Verification Checklist
- [ ] Pure Python 3.11+ standard library only (zero new runtime dependencies)
- [ ] Strict 7-bit ASCII, LF line endings, zero emojis, `allow_nan=False` on JSON dumps
- [ ] Cold hook startup (`-I -S -O`) remains `< 75 ms` P50 (`python benchmarks/run_benchmarks.py --quick --markdown`)
- [ ] Unit tests added or updated and passing cleanly (`python -m unittest discover -s tests -p "test_*.py" -v`)
- [ ] All commits signed off with DCO (`git commit -s` / `Signed-off-by:` trailer)
- [ ] Documentation / `CHANGELOG.md` updated if CLI flags or schemas changed
