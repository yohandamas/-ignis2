import * as T from 'three';

window.createIgnisMascot3D=function(canvas,onFailure){
  let gl;
  try{gl=new T.WebGLRenderer({canvas,alpha:true,antialias:true,powerPreference:'low-power'});}catch{return null;}
  gl.setClearColor(0x000000,0);
  gl.outputColorSpace=T.SRGBColorSpace;
  canvas.addEventListener('webglcontextlost',event=>{event.preventDefault();onFailure();},{once:true});
  const scene=new T.Scene(), camera=new T.OrthographicCamera(-4,4,1.4,-1.4,.1,60);
  camera.position.set(0,4.2,12);camera.lookAt(0,.24,0);
  const hemi=new T.HemisphereLight(0xfff4e4,0x8b92ad,2),sun=new T.DirectionalLight(0xffe1b6,2.2),rim=new T.DirectionalLight(0xc1d4ff,.8);
  sun.position.set(-4,7,5);rim.position.set(3,2,-4);scene.add(hemi,sun,rim);
  const round=new T.SphereGeometry(1,18,12),rod=new T.CapsuleGeometry(1,1,5,10);
  const colors=[{base:0x363141, muzzle:0xffebc9,accent:0xf69637,ear:0xbb777a,mz:0x90746a},{base:0xcc8340,muzzle:0xffeac0,accent:0x429360,ear:0xe79b90,mz:0xa6795b},{base:0x443847,muzzle:0xffe6d6,accent:0xeb6091,ear:0xcc818f,mz:0x876b64}];
  const cream=0xffeacb,black=0x33252d;
  const palette=new Map();
  function material(color){if(!palette.has(color))palette.set(color,new T.MeshStandardMaterial({color,roughness:.66}));return palette.get(color);}
  function shape(parent,x,y,z,sx,sy,sz,color){const o=new T.Mesh(round,material(color));o.position.set(x,y,z);o.scale.set(sx,sy,sz);parent.add(o);return o;}
  function pivot(p,x,y,z){const o=new T.Group();o.position.set(x,y,z);p.add(o);return o;}
  const floor=new T.CanvasTexture((()=>{const c=document.createElement('canvas');c.width=c.height=64;const g=c.getContext('2d'),r=g.createRadialGradient(32,32,0,32,32,31);r.addColorStop(0,'#21132166');r.addColorStop(.6,'#2113212b');r.addColorStop(1,'#21132100');g.fillStyle=r;g.fillRect(0,0,64,64);return c;})());
  function shadow(x,y){const o=new T.Mesh(new T.PlaneGeometry(x,y),new T.MeshBasicMaterial({map:floor,transparent:true,depthWrite:false}));o.rotation.x=-Math.PI/2;scene.add(o);return o;}
  function build(c,i){
    const root=pivot(scene,0,0,0), body=pivot(root,0,0,0), patch=shadow(1.7,.85);
    shape(body,0,.59,-.13,.43,.34,.61,c.base);
    shape(body,0,.63,.40,.27,.31,.23,c.muzzle);
    const head=pivot(body,0,.83,.32);
    shape(head,0,.325,.075,.465,.345,.366,c.base);
    shape(head,-.24,.25,.204,.215,.205,.20,c.base);shape(head,.24,.25,.204,.215,.205,.20,c.base);
    const ears=[-1,1].map(sign=>{const e=pivot(head,sign*.292,.53,.075);e.rotation.z=-sign*.17;shape(e,0,.09,0,.119,.159,.104,c.base);shape(e,0,.10,.078,.072,.105,.037,c.ear);return e;});
    shape(head,-.112,.209,.347,.158,.087,.075,c.mz);shape(head,.112,.209,.347,.158,.087,.075,c.mz);
    shape(head,0,.235,.415,.080,.046,.044,black);
    shape(head,0,.129,.405,.075,.041,.033,black);
    const eyes=[-1,1].map(s=>{const e=pivot(head,s*.191,.345,.384);shape(e,0,0,0,.064,.067,.039,black);shape(e,-.012,.025,.032,.013,.018,.012,0xfff5ee);return e;});
    shape(body,0,.645,.31,.325,.195,.251,i===2?0xf6e6cf:c.accent);
    shape(body,0,.745,.45,.284,.066,.204,i===2?0xe9d2b1:c.accent);
    shape(body,0,.685,.635,.065,.082,.044,i===2?0xffe7f4:0xffdc7e);
    if(i===0){
      const goggles=pivot(head,0,.49,.302);
      for(const s of [-1,1]){shape(goggles,s*.138,0,0,.145,.071,.061,0xffa640);shape(goggles,s*.138,.003,.047,.109,.049,.035,0x65466a);shape(goggles,s*.158,.021,.075,.037,.013,.010,0xe8c4ee);}
      shape(goggles,0,-.003,0,.064,.026,.044,0xffad48);
    }else if(i===1){
      shape(head,0,.60,.098,.278,.135,.246,c.accent);shape(head,0,.55,.29,.242,.041,.162,c.accent);
      shape(head,0,.625,.291,.052,.04,.021,cream);
    }else{
      const bow=pivot(head,0,.64,.242);for(const s of [-1,1])shape(bow,s*.119,0,0,.129,.079,.053,c.accent).rotation.z=s*.26;shape(bow,0,0,.038,.064,.061,.049,0xffb6cc);
    }
    const tail=pivot(body,0,.63,-.61);shape(tail,0,.14,-.123,.091,.217,.087,c.base).rotation.x=-.52;shape(tail,0,.27,-.177,.064,.098,.066,c.muzzle).rotation.x=-.55;
    const legs=[];
    for(const front of [true,false])for(const sign of [-1,1]){
      const foot=shape(root,0,0,0,.105,.077,.142,c.muzzle);
      const a=new T.Mesh(rod,material(c.base)),b=new T.Mesh(rod,material(c.base));root.add(a,b);
      legs.push({foot,a,b,front,sign});
    }
    return {root,body,head,ears,eyes,tail,legs,patch,angle:i===1?-.48:.4,rest:0,low:0,phase:i*.31,prev:null,speed:0};
  }
  const dogs=colors.map(build);
  const ball=shape(scene,0,0,0,.127,.127,.127,0xb5d43b), seam=new T.Mesh(new T.TorusGeometry(.115,.009,6,28),material(0xfaffde));seam.rotation.x=Math.PI/2.8;seam.rotation.y=.48;ball.add(seam);seam.scale.setScalar(7.6);
  const ballShadow=shadow(.33,.22);
  const up=new T.Vector3(0,1,0),u=new T.Vector3(),v=new T.Vector3();
  function bone(o,a,b,r){u.set(b.x-a.x,b.y-a.y,b.z-a.z);o.position.copy(a).addScaledVector(u,.5);o.scale.set(r,Math.max(.05,u.length()/3),r);o.quaternion.setFromUnitVectors(up,u.normalize());}
  let W=0,H=0,scale=1,stamp=null;
  const lerp=(a,b,t)=>a+(b-a)*t,clamp=(p)=>Math.max(0,Math.min(1,p));
  function render(st){
    const {marks,w,h,ms,bx,by,hasBall,elapsed,playing}=st;
    if(w<1||h<1||gl.getContext().isContextLost())return;
    if(W!==w||H!==h){W=w;H=h;scale=h/1.95;const width=w/scale;camera.left=-width/2;camera.right=width/2;camera.top=1.18;camera.bottom=-.77;camera.updateProjectionMatrix();gl.setPixelRatio(Math.min(1.65,window.devicePixelRatio||1));gl.setSize(w,h,false);}
    const dt=stamp===null?.016:Math.min(.05,Math.max(.002,(ms-stamp)/1000));stamp=ms;
    marks.forEach((m,i)=>{
      const a=dogs[i],dx=a.prev===null?0:(m.center-a.prev)/scale;
      a.prev=m.center;a.speed=lerp(a.speed,Math.min(2.5,Math.abs(dx/dt)),.23);
      a.phase+=a.speed*dt*.75;
      const sleep=m.mode==='sleep'?1:0; a.rest=lerp(a.rest,sleep,1-Math.exp(-dt*5));
      const low=m.mode==='crouch'?1:0; a.low=lerp(a.low,low,1-Math.exp(-dt*7));
      const goal=m.side*(a.speed>.18?1.04:.50);
      a.angle=lerp(a.angle,goal,1-Math.exp(-dt*6));
      const z=(m.depth-.47)*1.32;
      a.root.position.set((m.center-w/2)/scale,-.39,z);a.root.rotation.y=a.angle;a.root.visible=!m.hidden;
      a.patch.position.set(a.root.position.x,-.385,z);a.patch.visible=a.root.visible;
      const pace=clamp((a.speed-.07)*.76),t=ms*.001;
      const bob=Math.cos(a.phase*Math.PI*4)*pace*.031 + Math.sin(t*2.5+i)*.016*(1-pace);
      a.body.position.y=bob-a.rest*.295-a.low*.105; a.body.rotation.x=.09*a.low+.12*a.rest + pace*Math.sin(a.phase*6.283)*.045;
      a.head.rotation.x=(m.carry?.20:0)+a.rest*.28+Math.sin(t*2+i)*.038 + a.low*.2;
      a.head.rotation.y=Math.sin(t*.92+i*2)*(.15-.10*pace);
      const blink=Math.pow(Math.max(0,Math.cos(t*1.43+i*2)),80);
      for(const e of a.eyes)e.scale.y=Math.max(.07,1-.93*Math.max(blink,a.rest));
      a.ears.forEach((e,j)=>e.rotation.x=Math.sin(t*2.8+i+j)*.07*pace-.32*a.rest);
      a.tail.rotation.y=Math.sin(t*(pace>.35?7:4.8)+i)*(1-a.rest)*.42;
      a.tail.rotation.x=.35*a.rest;
      a.legs.forEach((leg,j)=>{
        const diag=[0,.5,.5,0],walk=[.22,.72,0,.5],phi=(a.phase+lerp(walk[j],diag[j],pace)+10)%1;
        const duty=lerp(.72,.54,pace),stance=phi<duty,sw=clamp((phi-duty)/(1-duty));
        const stride=pace*(.13+pace*.21),walkZ=stance?stride*(.5-phi/duty):stride*(-.5+sw);
        const lift=stance?0:Math.sin(Math.PI*sw)*pace*.17;
        const z0=leg.front?.38:-.47,s=leg.sign;
        const shoulder=new T.Vector3(s*.245,.59+a.body.position.y,z0);
        const foot=new T.Vector3(s*.27,.078+lift*(1-a.rest),z0+walkZ*(1-a.rest)+(leg.front?.19:-.12)*a.rest);
        const knee=new T.Vector3(s*.267,(shoulder.y+foot.y)*.5,lerp(shoulder.z,foot.z,.5)+(leg.front?-.093:.135)*(.7+.3*pace));
        leg.foot.position.copy(foot);bone(leg.a,shoulder,knee,.081);bone(leg.b,knee,foot,.068);
      });
    });
    ball.visible=hasBall;ballShadow.visible=hasBall;
    if(hasBall){const carrier=marks.findIndex(m=>m.carry&&!m.hidden);
      if(carrier>=0){const d=dogs[carrier];d.root.updateMatrixWorld(true);ball.position.copy(d.head.localToWorld(new T.Vector3(0,.146,.487)));}
      else {ball.position.set((bx+6-w/2)/scale,-.26+Math.max(0,(-by-2)/scale),.15);}
      ball.rotation.x=(bx||0)/8;ball.rotation.z=(bx||0)/13+.3;ballShadow.position.set(ball.position.x,-.384,ball.position.z);
    }
    gl.render(scene,camera);
    const p=new T.Vector3(),q=new T.Vector3();
    return dogs.map(d=>{
      if(!d.root.visible)return null;
      const points=[[0,.34,.53],[0,.55,-.69],[-.36,.72,.21],[.36,.72,.21],[0,1.55-d.rest*.29,.23],[0,.03,.12]];
      let x=Infinity,y=Infinity,right=-Infinity,bottom=-Infinity;
      for(const point of points){p.set(...point);q.copy(d.root.localToWorld(p)).project(camera);
        const a=(q.x+1)*W*.5,b=(1-q.y)*H*.5;
        x=Math.min(x,a);y=Math.min(y,b);right=Math.max(right,a);bottom=Math.max(bottom,b);
      }
      return {x:x-4,y:y-1,w:right-x+8,h:bottom-y+3};
    });
  }
  return {render,get ready(){return !gl.getContext().isContextLost();}};
};
