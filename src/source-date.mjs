import {githubPath} from './catalogs.mjs';

function verifiedDate(value,now){
  if(typeof value!=='string'||!value.trim())return null;
  const timestamp=Date.parse(value);
  return Number.isFinite(timestamp)&&timestamp<=now?new Date(timestamp).toISOString():null;
}

export async function originalSourceDate(source,{downloader,fetchImpl=fetch,now=Date.now(),timeoutMs=45000}){
  try{
    const url=new URL(source.upstreamUrl);
    if(url.protocol!=='https:'||url.username||url.password)return null;
    const github=githubPath(url.href);
    if(github){
      const query=new URLSearchParams({path:github.path,per_page:'1'});
      if(github.branch)query.set('sha',github.branch);
      const response=await downloader.get(`https://api.github.com/repos/${github.repo}/commits?${query}`,{maxBytes:1000000});
      const commits=JSON.parse(response.text);
      return verifiedDate(commits[0]?.commit?.committer?.date,now);
    }
    const options={headers:{'User-Agent':'DNS-IP-Blocklist/1.0'},redirect:'follow',signal:AbortSignal.timeout(timeoutMs)};
    let response=await fetchImpl(url.href,{...options,method:'HEAD'});
    if(response.status===405||response.status===501){
      await response.body?.cancel();
      response=await fetchImpl(url.href,{...options,method:'GET'});
    }
    try{
      return response.ok?verifiedDate(response.headers.get('last-modified'),now):null;
    }finally{
      await response.body?.cancel();
    }
  }catch{
    return null;
  }
}
