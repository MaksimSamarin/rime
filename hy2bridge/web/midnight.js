"use strict";
(() => {
  const button=document.getElementById('motion-toggle');
  const plane=document.querySelector('.night-sky-parallax');
  const texture=document.querySelector('.night-sky-flow');
  if(!button||!plane||!texture)return;
  const reduced=matchMedia('(prefers-reduced-motion: reduce)');
  let enabled=true,pending=false;
  const active=()=>enabled&&!reduced.matches&&!document.hidden&&document.documentElement.dataset.theme!=='light';
  function updatePosition(){
    if(pending||!active())return;
    pending=true;
    requestAnimationFrame(()=>{
      pending=false;
      if(!active())return;
      const tile=parseFloat(getComputedStyle(texture).backgroundSize)||Math.max(900,innerWidth);
      const shift=-((Math.max(0,scrollY)*.12)%tile);
      plane.style.transform='translate3d(0,'+shift.toFixed(2)+'px,0)';
    });
  }
  function sync(){
    const running=active();
    document.body.classList.toggle('motion-paused',!running);
    button.hidden=reduced.matches||document.documentElement.dataset.theme==='light';
    button.setAttribute('aria-pressed',String(running));
    button.title=running?'Остановить анимацию фона':'Включить анимацию фона';
    button.setAttribute('aria-label',button.title);
    if(running)updatePosition();
  }
  button.addEventListener('click',()=>{enabled=!enabled;sync();});
  reduced.addEventListener('change',sync);
  addEventListener('scroll',updatePosition,{passive:true});addEventListener('resize',updatePosition,{passive:true});
  document.addEventListener('visibilitychange',sync);
  document.addEventListener('rime:theme',sync);
  sync();
})();
