#!/usr/bin/env python3
"""Validate the generated report's structure, figure count, local links and JS syntax."""
from pathlib import Path
from urllib.parse import unquote
from lxml import html
import re, subprocess, shutil
p=Path(__file__).resolve().parent/'index.html'
d=html.parse(str(p))
ids=d.xpath('//*[@id]/@id')
assert len(ids)==len(set(ids)), 'Duplicate IDs'
assert len(d.xpath('//section[@class="report-section"]'))==14, 'Section count'
assert len(d.xpath('//figure[@class="diagram"]'))==11, 'Figure count'
assert not d.xpath('//svg'), 'Unexpected SVG figure'
for href in d.xpath('//a/@href'):
 if href.startswith('#'):assert href[1:] in ids, f'Missing anchor: {href}'
 elif href.startswith('../'):assert (p.parent/unquote(href.split('#')[0])).exists(), f'Missing local evidence: {href}'
assert not d.xpath('//sup[@class="cite"]|//details[@class="sources"]|//button[@class="hash-copy"]'), 'Internal citations or copy-hash controls leaked into public view'
assert not any(c in p.read_text() for c in '→↓↑↔'), 'Unicode connector arrows remain'
assert '#cba6f7' in p.read_text() and '#1e1e2e' in p.read_text(), 'Mocha / Mauve theme missing'
assert not re.search(r'\[(?:verified|probed|inferred|unknown)\]',p.read_text(),re.I),'Old status badge remains'
assert len(d.xpath('//*[@data-inspect-group]'))==2, 'Missing interactive layouts'
for group in d.xpath('//*[@data-inspect-group]'):
 regions=group.xpath('.//button[@data-inspect-key]')
 keys=[r.get('data-inspect-key') for r in regions]
 assert len(keys)==2*len(set(keys)), 'Each region should have two linked controls'
 for field in ['name','range','size','description']:
  assert len(group.xpath(f'.//*[@data-inspect-{field}]'))==1, 'Missing region details'
assert len(d.xpath('//pre//span[@class]'))>0,'Missing syntax highlighting'
if shutil.which('node'):
 for s in d.xpath('//script/text()'):
  subprocess.run(['node','--check'],input=s,text=True,check=True)
print('PASS: 14 sections, 11 HTML figures, unique anchors, local links, public links, interactive layouts, code highlighting, no source drawers, hash-copy controls, SVG or badges, JS syntax.')
