#!/usr/bin/env python3
"""Render article.md + native HTML figures to a portable, offline HTML report.

Requires Python 3.10+, pandoc and lxml. Run from any directory.
"""
from pathlib import Path
import html, re, subprocess, sys
from urllib.parse import quote
from lxml import html as lh
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(HERE/'site'))
from figures import figure
E=html.escape
ARTICLE=HERE/'article.md'
# Optional: set to the public repository root at publication time.
import os
REPO_URL=os.getenv('UMBER_FINCH_REPO_URL','https://github.com/voidlet/umber-finch').rstrip('/')
REF_BRANCH=os.getenv('UMBER_FINCH_REPO_BRANCH','main')
REPO_LINK=REPO_URL or '../README.md'
def render(md,sid):
 result=subprocess.run(['pandoc','-f','gfm+raw_html','-t','html5','--wrap=none'],input=md,text=True,capture_output=True,check=True).stdout
 result=re.sub(r'<!-- FIGURE (\d+):.*?-->',lambda m:figure(int(m.group(1))),result)
 root=lh.fragment_fromstring(result,create_parent='div')
 for tab in root.xpath('.//table[not(ancestor::figure)]'):
  old=tab.getparent();i=old.index(tab);wrap=lh.Element('div',{'class':'table-scroll','tabindex':'0','role':'region','aria-label':'Scrollable data table'})
  old.remove(tab);wrap.append(tab);old.insert(i,wrap)
 # Pandoc generates per-section line anchors. Remove them so copied code is clean
 # and section-local generated IDs cannot collide.
 for node in root.xpath('.//div[contains(concat(" ",normalize-space(@class)," ")," sourceCode ")]'):
  node.attrib.pop('id',None)
 for anchor in root.xpath('.//pre//a[starts-with(@href,"#cb")]'):
  anchor.drop_tree()
 for node in root.xpath('.//pre//*[@id]'):
  node.attrib.pop('id',None)
 for pre in root.xpath('.//pre'):
  parent=pre.getparent()
  container=parent if 'sourceCode' in parent.get('class','').split() else pre
  preceding=container.getprevious()
  label=''
  if preceding is not None and isinstance(preceding,lh.HtmlComment):
   match=re.fullmatch(r'\s*CODETITLE:\s*(.*?)\s*',preceding.text or '')
   if match:
    label=match.group(1);preceding.getparent().remove(preceding)
  if not label:
   code=pre.find('code')
   classes=(code.get('class','').split() if code is not None else [])
   label=next((c.removeprefix('language-').upper() for c in classes if c!='sourceCode'),'')
  owner=container.getparent();i=owner.index(container)
  wrap=lh.Element('div',{'class':'codewrap'})
  bar=lh.fragment_fromstring(f'<div class="code-top"><span>{E(label)}</span><button class="small-button" type="button" data-copy aria-label="Copy code">Copy</button></div>')
  owner.remove(container);wrap.append(bar);wrap.append(container);owner.insert(i,wrap)
 for code in root.xpath('.//code[not(ancestor::pre) and not(ancestor::figure)]'):
  if re.fullmatch('[0-9a-f]{64}',code.text_content()):code.set('class','hash')
 # Only explicit reader-facing links are kept; no auto-linking analysis citations or filenames.
 if REPO_URL:
  for a in root.xpath('.//a[starts-with(@href,"../")]'):
   path=a.get('href')[3:]
   a.set('href',REPO_URL if path=='README.md' else REPO_URL+'/blob/'+quote(REF_BRANCH,safe='/.-_')+'/'+quote(path,safe='/.-_'))
 return ''.join(lh.tostring(x,encoding='unicode',method='html',with_tail=True) for x in root)
def slug(h):
 return re.sub(r'[^a-z0-9]+','-',h.lower().replace("can't","can-t")).strip('-')
raw=ARTICLE.read_text()
parts=re.split(r'^## (.+)$',raw,flags=re.M)
intro=parts[0].split('\n',1)[1].strip()
intro_body=render(intro,'intro')
# Move first paragraph into hero (plain Markdown paragraph) and keep provenance beneath.
intro_root=lh.fragment_fromstring(intro_body,create_parent='div')
lead=intro_root.xpath('./p')[0];lead.set('class','lead');intro_root.remove(lead)
lead_html=lh.tostring(lead,encoding='unicode',method='html')
intro_html=''.join(lh.tostring(x,encoding='unicode',method='html') for x in intro_root)
secs=[];nav=[]
for i in range(1,len(parts),2):
 title=parts[i];md=parts[i+1];sid=slug(title);n=(i+1)//2
 title_html=E(title).replace('`umberFinchStep`','<code>umberFinchStep</code>')
 nav.append(f'<li><a href="#{sid}"><span class="toc-num">{n:02d}</span><span>{title_html}</span></a></li>')
 secs.append(f'<section class="report-section" id="{sid}" aria-labelledby="{sid}-title"><h2 id="{sid}-title">{title_html}<a class="heading-link" href="#{sid}" aria-label="Link to section">#</a></h2>{render(md,sid)}</section>')
nav_html='<ol class="toc-list">'+''.join(nav)+'</ol>'
stats=''.join(f'<div class="hero-stat"><strong>{n}</strong><span>{label}</span></div>' for n,label in [('680','Inner functions'),('78','Opcode encodings'),('185','Field IDs'),('8,291 B','Fixture envelope')])
css=(HERE/'site/style.css').read_text();js=(HERE/'site/script.js').read_text()
doc=f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="description" content="A technical reconstruction of Claude Desktop’s Umber Finch device-check runtime, from encrypted WASM to native attestation."><meta name="author" content="voidlet"><meta name="color-scheme" content="dark"><title>umber-finch: what Claude Desktop sees, and how it asks</title><style>{css}</style></head>
<body><a class="skip" href="#report">Skip to report</a><header class="topbar"><div class="top-inner"><a class="brand" href="#top"><span class="brand-mark" aria-hidden="true"></span>umber-finch / report</a><div class="top-actions"><a class="repo-link" href="{E(REPO_LINK,quote=True)}">Repository</a><a href="#contents">Contents</a></div></div><div id="progress" aria-hidden="true"></div></header>
<div class="shell" id="top"><aside class="sidebar"><nav aria-label="Table of contents" id="contents"><div class="toc-title">Contents</div>{nav_html}</nav><div class="side-meta">Windows x64<br>20.3155.1 / 19.39161.4<br><a href="#remaining-questions">Limitations</a></div></aside><article id="report"><header class="hero"><div class="eyebrow">Reverse engineering / technical report</div><h1><span>umber-finch:</span> what Claude Desktop sees, and how it asks</h1><div class="byline"><span>By <strong>voidlet</strong></span><span>Versions <strong>20.3155.1 / 19.39161.4</strong></span></div>{lead_html}<div class="hero-stats">{stats}</div><div class="intro-copy">{intro_html}</div><details class="mobile-toc" id="contents-mobile"><summary>Table of contents</summary><nav aria-label="Mobile table of contents">{nav_html}</nav></details></header>
{''.join(secs)}<footer><span>umber-finch / technical report</span><a class="backtop" href="#top">Back to top</a></footer></article></div><script>{js}</script></body></html>'''
# Route contents button to mobile details on small displays, otherwise sidebar.
doc=doc.replace('</script></body>',"\n document.querySelector('.top-actions a[href=\"#contents\"]').addEventListener('click',event=>{if(matchMedia('(max-width:760px)').matches){event.preventDefault();const toc=document.querySelector('#contents-mobile');toc.open=true;toc.scrollIntoView();}});\n</script></body>")
(HERE/'index.html').write_text(doc)
print("Rendered",len(secs),"sections,",doc.count("<figure class="),"figures.")
