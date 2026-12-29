# umber-finch: what Claude Desktop sees, and how it asks

[Read the report](https://voidlet.github.io/umber-finch-report/) · [Research repository](https://github.com/voidlet/umber-finch)

The report is a single self-contained HTML page, with no externally loaded fonts, scripts or analytics.

To rebuild from the Markdown and diagram sources, install Python 3.10+, Pandoc and lxml, then run:

```bash
python3 build_site.py
python3 check_site.py
```

GitHub Pages can serve the committed `index.html` directly from the root of the `main` branch. No build service is required.

## Licensing

Upstream attribution and license notices are preserved in [LICENSES](LICENSES/). They apply to the respective upstream materials; no new repository-wide license is declared.
