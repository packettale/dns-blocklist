import test from 'node:test';
import assert from 'node:assert/strict';
import {originalSourceDate} from '../src/source-date.mjs';

const now=Date.parse('2026-11-26T12:00:00Z');
const revision='2023-12-01T17:06:18Z';

test('registry mirrors use the original exact GitHub file revision even when it is years old',async()=>{
  const calls=[];
  const downloader={async get(url){
    calls.push(new URL(url));
    return {text:JSON.stringify([{commit:{committer:{date:revision}}}])};
  }};
  const source={upstreamUrl:'https://raw.githubusercontent.com/bkrucarci/turk-adlist/master/hosts',updatedAt:'2026-11-17T20:27:13Z'};
  assert.equal(await originalSourceDate(source,{downloader,now}),'2023-12-01T17:06:18.000Z');
  assert.equal(calls[0].pathname,'/repos/bkrucarci/turk-adlist/commits');
  assert.equal(calls[0].searchParams.get('path'),'hosts');
  assert.equal(calls[0].searchParams.get('sha'),'master');
  assert.equal(calls[0].searchParams.get('per_page'),'1');
});

test('jsDelivr feed URLs resolve their original file and respect explicit branches',async()=>{
  const calls=[];
  const downloader={async get(url){
    calls.push(new URL(url));
    return {text:JSON.stringify([{commit:{committer:{date:revision}}}])};
  }};
  await originalSourceDate({upstreamUrl:'https://cdn.jsdelivr.net/gh/example/list@latest/Some%20Folder/feed.txt'},{downloader,now});
  await originalSourceDate({upstreamUrl:'https://cdn.jsdelivr.net/gh/example/list@release/feed.txt'},{downloader,now});
  assert.equal(calls[0].pathname,'/repos/example/list/commits');
  assert.equal(calls[0].searchParams.get('path'),'Some Folder/feed.txt');
  assert.equal(calls[0].searchParams.get('sha'),null);
  assert.equal(calls[1].searchParams.get('sha'),'release');
});

test('unknown GitHub dates never fall back to a mirror or raw CDN timestamp',async()=>{
  for(const text of ['[]','not json',JSON.stringify([{commit:{committer:{date:'invalid'}}}]),JSON.stringify([{commit:{committer:{date:'2027-01-01T00:00:00Z'}}}])]){
    const value=await originalSourceDate({upstreamUrl:'https://raw.githubusercontent.com/example/list/main/feed.txt',updatedAt:'2026-11-25T00:00:00Z'},{
      now,downloader:{async get(){return {text};}},fetchImpl(){throw Error('No fallback expected');}
    });
    assert.equal(value,null);
  }
  assert.equal(await originalSourceDate({upstreamUrl:'https://raw.githubusercontent.com/example/list/main/feed.txt'},{
    now,downloader:{async get(){throw Error('Unavailable');}}
  }),null);
});

test('HTTP dates come from the original producer and responses are closed',async()=>{
  const calls=[];
  let cancelled=false;
  const date=await originalSourceDate({upstreamUrl:'https://producer.test/feed.txt',url:'https://mirror.test/feed.txt'},{
    now,fetchImpl:async(url,options)=>{
      calls.push({url,options});
      return {ok:true,status:200,headers:new Headers({'Last-Modified':'Fri, 01 Dec 2023 17:06:18 GMT'}),body:{async cancel(){cancelled=true;}}};
    }
  });
  assert.equal(date,'2023-12-01T17:06:18.000Z');
  assert.equal(calls[0].url,'https://producer.test/feed.txt');
  assert.equal(calls[0].options.method,'HEAD');
  assert(cancelled);
});

test('producers without HEAD support can supply a date through GET without reading their bodies',async()=>{
  const methods=[],cancelled=[];
  const date=await originalSourceDate({upstreamUrl:'https://producer.test/feed'},{
    now,fetchImpl:async(_url,{method})=>{
      methods.push(method);
      return {ok:method==='GET',status:method==='GET'?200:405,headers:new Headers(method==='GET'?{'Last-Modified':revision}:{}),body:{async cancel(){cancelled.push(method);}}};
    }
  });
  assert.equal(date,'2023-12-01T17:06:18.000Z');
  assert.deepEqual(methods,['HEAD','GET']);
  assert.deepEqual(cancelled,['HEAD','GET']);
});

test('missing, failed, invalid and future producer timestamps remain unknown',async()=>{
  for(const [status,value] of [[200,null],[200,'invalid'],[200,'2027-01-01T00:00:00Z'],[503,revision]]){
    const headers=new Headers();
    if(value)headers.set('last-modified',value);
    assert.equal(await originalSourceDate({upstreamUrl:'https://producer.test/feed',updatedAt:revision},{
      now,fetchImpl:async()=>new Response(null,{status,headers})
    }),null);
  }
  assert.equal(await originalSourceDate({upstreamUrl:'https://producer.test/feed'},{now,fetchImpl:async()=>{throw Error('Timeout');}}),null);
  assert.equal(await originalSourceDate({},{now}),null);
  assert.equal(await originalSourceDate({upstreamUrl:'http://producer.test/feed'},{now}),null);
});
