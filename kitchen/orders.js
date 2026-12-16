/* Buddies Cafe — kitchen order link (demo setup)
   Customer page se order free public MQTT brokers par retained message
   ke roop me jata hai; kitchen page teeno brokers sunti hai, isliye
   ek broker down ho to bhi order pahunchta hai. Topic me secret hai.
   Asli cafe setup me private backend lagega — ye demo ke liye hai. */
(function(){
"use strict";
var TOPIC = "buddies-kitchen-a05iblkyk6tiu6yhj1ne/order/";
var BROKERS = [
  "wss://mqtt.eclipseprojects.io:443/mqtt",
  "wss://broker.emqx.io:8084/mqtt",
  "wss://broker.hivemq.com:8884/mqtt"
];
function encLen(n){var o=[];do{var b=n%128;n=Math.floor(n/128);if(n>0)b|=128;o.push(b);}while(n>0);return o;}
function encStr(s){var b=new TextEncoder().encode(s);return [b.length>>8,b.length&255].concat(Array.from(b));}
function packet(type,flags,payload){return new Uint8Array([type<<4|flags].concat(encLen(payload.length),payload));}
function parsePublish(d){
  var i=1,mult=1,len=0,b;
  do{b=d[i++];len+=(b&127)*mult;mult*=128;}while(b&128);
  var tlen=(d[i]<<8)|d[i+1];i+=2;
  var topic=new TextDecoder().decode(d.slice(i,i+tlen));i+=tlen;
  var qos=(d[0]>>1)&3, pid=null;
  if(qos>0){pid=(d[i]<<8)|d[i+1];i+=2;}
  return {topic:topic,payload:new TextDecoder().decode(d.slice(i)),qos:qos,pid:pid,retain:!!(d[0]&1)};
}
/* Ek broker connection. opts: onMessage(topic,payload), onState(ok) */
function connect(url,opts){
  var ws=null,alive=false,closed=false,ping=null,retry=1000,queue=[];
  function send(p){ if(ws&&ws.readyState===1){ws.send(p);return true;} return false; }
  function open(){
    if(closed)return;
    try{ws=new WebSocket(url,"mqtt");}catch(e){schedule();return;}
    ws.binaryType="arraybuffer";
    ws.onopen=function(){
      var cid="bc-"+Math.random().toString(16).slice(2,12);
      send(packet(1,0,encStr("MQTT").concat([4,2,0,60],encStr(cid))));
    };
    ws.onmessage=function(ev){
      var d=new Uint8Array(ev.data),type=d[0]>>4;
      if(type===2){ /* CONNACK */
        if(d[3]!==0){try{ws.close();}catch(e){}return;}
        alive=true;retry=1000;opts.onState&&opts.onState(true);
        if(opts.subscribe)send(packet(8,2,[0,1].concat(encStr(TOPIC+"+"),[1])));
        queue.splice(0).forEach(function(p){send(p);});
        clearInterval(ping);ping=setInterval(function(){send(packet(12,0,[]));},25000);
      }else if(type===3){
        var m=parsePublish(d);
        if(m.qos===1&&m.pid!=null)send(packet(4,0,[m.pid>>8,m.pid&255]));
        opts.onMessage&&opts.onMessage(m.topic,m.payload);
      }
    };
    ws.onclose=function(){alive=false;clearInterval(ping);opts.onState&&opts.onState(false);schedule();};
    ws.onerror=function(){try{ws.close();}catch(e){}};
  }
  function schedule(){if(!closed)setTimeout(open,retry),retry=Math.min(retry*2,20000);}
  open();
  return {
    publish:function(topic,payload){ /* QoS1 + retain */
      var p=packet(3,3,encStr(topic).concat([0,9],Array.from(new TextEncoder().encode(payload))));
      if(alive)send(p);else queue.push(p);
    },
    clear:function(topic){ /* khaali retained = order hatao */
      var p=packet(3,1,encStr(topic));
      if(alive)send(p);else queue.push(p);
    },
    isAlive:function(){return alive;},
    close:function(){closed=true;clearInterval(ping);try{ws&&ws.close();}catch(e){}}
  };
}
window.BuddiesKitchen={TOPIC:TOPIC,BROKERS:BROKERS,connect:connect};

/* ---- Customer demo pages: order button dabte hi kitchen ko bhejo ---- */
if(/\/kitchen\//.test(location.pathname))return;
var sentAt=0;
document.addEventListener("click",function(e){
  var btn=e.target.closest&&e.target.closest("button");
  if(!btn)return;
  var txt=(btn.textContent||"").trim();
  if(!/order\s*(karo|bhejo|bhejein|place)|place\s*(karo|order)/i.test(txt))return;
  if(/dekho/i.test(txt))return;
  var now=Date.now(); if(now-sentAt<3000)return; sentAt=now;
  try{
    var cart=window.cart||{};
    var lookup=window.ITEMS||window.byId||window.ALL||{};
    var items=[],total=0;
    Object.keys(cart).forEach(function(id){
      var it=lookup[id]||{};var q=cart[id];
      items.push({n:it.n||id,q:q,p:(it.p!=null?it.p:null)});
      if(it.p!=null)total+=it.p*q;
    });
    if(!items.length)return;
    var table=window.tableNo||window.TABLE||new URLSearchParams(location.search).get("table")||null;
    var nameEl=document.getElementById("custName");
    var noteEl=document.getElementById("custNote")||document.getElementById("orderNote");
    var demo=(location.pathname.match(/demo-(\d+)/)||[])[1]||"";
    var order={
      id:"BC-"+now.toString(36).toUpperCase()+"-"+Math.floor(100+Math.random()*900),
      table:table?String(table):null,
      items:items,total:total,
      name:nameEl?nameEl.value.trim():"",
      note:noteEl?noteEl.value.trim():"",
      demo:demo,ts:now
    };
    var payload=JSON.stringify(order);
    BROKERS.forEach(function(url){
      var c=connect(url,{});
      c.publish(TOPIC+order.id,payload);
      setTimeout(function(){c.close();},6000);
    });
  }catch(err){/* demo order screen phir bhi chalega */}
},true);
})();
