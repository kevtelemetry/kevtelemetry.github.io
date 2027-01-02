"""Draw 1200x630 link-preview pictures from the article charts. Usage: og.py SITE_DIR"""
import sys,glob,os,html,yaml,pathlib
from playwright.sync_api import sync_playwright
root=pathlib.Path(sys.argv[1]).resolve(); out=root/'assets/og'; out.mkdir(exist_ok=True)
arts=[yaml.safe_load(p.read_text().split('---')[1]) for p in sorted((root/'_articles').glob('*.md'))]
latest=max(arts,key=lambda a:str(a['run']))
jobs=[(a['cve'],f"{a['cve']} · {a.get('app',a['product'])}",a['title'],a['cve']) for a in arts]
jobs.append(('home','kevtelemetry','What an exploited server records, and what a healthy one does',latest['cve']))
tmp=root/'assets/_og.html'
with sync_playwright() as p:
    b=p.chromium.launch(executable_path='/usr/bin/google-chrome'); g=b.new_page(viewport={'width':1200,'height':630})
    for name,kicker,title,cve in jobs:
        svg=(root/f'_includes/charts/{cve}.svg').read_text()
        svg=svg[:svg.index('</svg>')+6]
        tmp.write_text(f"""<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="style.css">
<style>body{{margin:0;width:1200px;height:630px;overflow:hidden}}.og{{padding:44px 56px}}.og p{{margin:0;font-size:28px;font-weight:700}}.og h1{{margin:8px 0 28px;font-size:44px;line-height:1.15;max-width:none}}.og svg.rec{{display:block!important;width:1088px;height:auto;max-height:390px}}</style>
<div class="og"><p>{html.escape(kicker)}</p><h1>{html.escape(title)}</h1>{svg}</div>""")
        g.goto(tmp.as_uri()); g.evaluate('document.fonts.ready'); g.screenshot(path=str(out/f'{name}.png'))
    b.close()
tmp.unlink(); print(len(jobs),'pictures')
