'use strict';
const toggle=document.querySelector('.menu-toggle');
const nav=document.getElementById('navigation');
if(toggle && nav){toggle.addEventListener('click',()=>{const open=toggle.getAttribute('aria-expanded')!=='true';toggle.setAttribute('aria-expanded',String(open));nav.classList.toggle('shown',open)});}
const vote=document.querySelector('[data-confirm-vote]');
if(vote){vote.addEventListener('submit',event=>{const checked=vote.querySelector('input[name=option_id]:checked');if(!checked||!window.confirm('Oyunuz kesinleşecek ve değiştirilemeyecek. Devam edilsin mi?'))event.preventDefault();});}
document.querySelectorAll('[data-confirm]').forEach(button=>button.addEventListener('click',e=>{if(!window.confirm(button.dataset.confirm))e.preventDefault()}));
document.querySelectorAll('[data-copy]').forEach(button=>button.addEventListener('click',async()=>{const el=document.getElementById(button.dataset.copy);if(!el)return;try{await navigator.clipboard.writeText(el.textContent.trim());button.textContent='Kopyalandı ✓'}catch(e){button.textContent='Kodu seçip kopyalayın';}}));
