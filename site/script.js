(() => {
  document.addEventListener('click', e => {
    const nav = e.target.closest('.mobile-toc a');
    if (nav) nav.closest('details').removeAttribute('open');
  });
  const headings = [...document.querySelectorAll('.report-section')];
  const links = [...document.querySelectorAll('.toc-list a')];
  let queued=false;
  const update=()=>{
    const h = document.documentElement;
    const max = h.scrollHeight-innerHeight;
    document.querySelector('#progress').style.width = (max>0 ? scrollY/max*100 : 0)+'%';
    let current='';
    for(const section of headings){if(section.getBoundingClientRect().top<=150) current=section.id;else break}
    links.forEach(a=>{const active=a.hash==='#'+current;a.classList.toggle('active',active);if(active)a.setAttribute('aria-current','location');else a.removeAttribute('aria-current')});
    queued=false;
  };
  addEventListener('scroll',()=>{if(!queued){queued=true;requestAnimationFrame(update)}},{passive:true});
  update();
  const search=document.querySelector('#field-search');
  search?.addEventListener('input',()=>{
    const value=search.value.trim().toLowerCase();
    let count=0;
    document.querySelectorAll('.field-group').forEach(group=>{
      let n=0;
      group.querySelectorAll('[data-field]').forEach(row=>{
        row.hidden=!row.textContent.toLowerCase().includes(value);
        if(!row.hidden){n++;count++}
      });
      group.hidden=n===0;
    });
    document.querySelector('#field-empty').hidden=count!==0;
  });
  document.addEventListener('click',async e=>{
    const btn=e.target.closest('[data-copy]');
    if(!btn) return;
    const source=btn.parentElement.querySelector('code') || btn.closest('.codewrap')?.querySelector('pre');
    const value=source?.textContent;
    if(!value) return;
    try{
      if(navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(value);
      else{
        const el=document.createElement('textarea');el.value=value;document.body.append(el);el.select();
        if(!document.execCommand('copy'))throw Error('Clipboard unavailable');el.remove();
      }
      const label=btn.textContent;btn.textContent='Copied';setTimeout(()=>btn.textContent=label,1200)
    }catch{btn.textContent='Select and copy'}
  });
})();
document.querySelectorAll('[data-series]').forEach(button=>{
  button.addEventListener('click',()=>{
    const f=button.closest('figure');
    f.classList.toggle('only-actions',button.dataset.series==='actions');
    f.classList.toggle('only-asks',button.dataset.series==='asks');
    f.querySelectorAll('[data-series]').forEach(b=>b.setAttribute('aria-pressed',String(b===button)));
  });
});

document.querySelectorAll('[data-inspect-group]').forEach(group=>{
  const regions=[...group.querySelectorAll('[data-inspect-key]')];
  if(!regions.length) return;
  let selected=regions[0].dataset.inspectKey;
  const show=key=>{
    const region=regions.find(r=>r.dataset.inspectKey===key);
    if(!region) return;
    regions.forEach(r=>{
      r.classList.toggle('is-active',r.dataset.inspectKey===key);
      r.setAttribute('aria-pressed',String(r.dataset.inspectKey===selected));
    });
    for(const field of ['name','range','size','description']){
      group.querySelector('[data-inspect-'+field+']').textContent=region.dataset[field];
    }
  };
  regions.forEach(region=>{
    const key=region.dataset.inspectKey;
    region.addEventListener('pointerenter',()=>show(key));
    region.addEventListener('pointerleave',()=>show(selected));
    region.addEventListener('focus',()=>show(key));
    region.addEventListener('blur',()=>show(selected));
    region.addEventListener('click',()=>{selected=key;show(key)});
  });
  show(selected);
});
