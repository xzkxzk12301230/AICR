// Read-only analysis of pretty-printed exported JSON arrays, including >512 MB.
// Never emit source snippets, credentials or full prompt/checkpoint payloads.
const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');

async function* objects(file) {
  const lines = readline.createInterface({input: fs.createReadStream(file, {encoding:'utf8'}), crlfDelay:Infinity});
  let buffer = [], indent = null;
  for await (const line of lines) {
    if (indent === null) {
      const match = /^(\s*)\{$/.exec(line);
      if (match) { indent = match[1]; buffer = [line]; }
    } else {
      buffer.push(line);
      if (line === indent + '}' || line === indent + '},') {
        yield JSON.parse(buffer.join('\n').replace(/,\s*$/, ''));
        indent = null; buffer = [];
      }
    }
  }
  if (indent !== null) throw new Error('Incomplete exported object: ' + file);
}
function obj(value) { if (typeof value === 'string') { try { return JSON.parse(value); } catch { return {}; } } return value || {}; }
function count(map, value) { map[value || '(empty)'] = (map[value || '(empty)'] || 0) + 1; }
function top(map, n=15) { return Object.entries(map).sort((a,b)=>b[1]-a[1]).slice(0,n); }
async function summarize(dir) {
  const task = JSON.parse(fs.readFileSync(path.join(dir,'task_summary.json'),'utf8'));
  const counts={}, reviewByScanner={}, reviewByTitle={}, stops={}, gaps={}, structures={}, phases={}, examples=[];
  let records=0, review=0;
  for await (const f of objects(path.join(dir,'findings.json'))) {
    records++; count(counts,f.verification_status + '|' + f.status);
    if (f.verification_status !== 'needs_review') continue;
    review++; count(reviewByScanner,f.scanner); count(reviewByTitle,f.title);
    const meta=obj(f.finding_metadata), recovery=meta.evidence_recovery || {};
    count(stops,recovery.stop_reason);
    for(const step of recovery.steps || []) for(const missing of step.missing || []) count(gaps,missing);
    for(const match of (f.verification_reason||'').matchAll(/(?:logic chain_nodes|chain_nodes|finding\[\d+\])[^;\n。]*/g)) count(structures,match[0]);
    if(examples.length<12 && (!recovery.stop_reason || !examples.some(x=>x.stop===recovery.stop_reason && x.title===f.title))) examples.push({id:f.id,title:f.title,path:f.file_path,line:f.line_number,stop:recovery.stop_reason,blocked:recovery.blocked,metaKeys:Object.keys(meta),reason:(f.verification_reason||'').slice(0,400)});
  }
  const special=[];
  for await (const e of objects(path.join(dir,'agent_events.json'))) {
    const k=e.event_type+'|'+e.phase+'|'+e.status;
    if(!phases[k]) phases[k]={count:0,first:e.created_at,last:e.created_at};
    phases[k].count++; phases[k].last=e.created_at;
    if(/(阶段仅部分|coverage|覆盖不完整|源码扫描完成|流水线完成|标准化已完成|AI.*完成|补证尚未完成)/.test(e.message||'') || e.status==='failed') special.push({seq:e.sequence,time:e.created_at,type:e.event_type,status:e.status,message:(e.message||'').slice(0,650)});
  }
  return {project:path.basename(dir),task:{id:task.id,status:task.status,attempts:task.attempts,started:task.started_at,end:task.completed_at,official:task.findings,warning:task.error_msg},records,review,counts,reviewByScanner:top(reviewByScanner),reviewByTitle:top(reviewByTitle),stops,gaps:top(gaps,22),structures:top(structures),examples,special:special.slice(-20),phases};
}
module.exports={objects,obj,summarize};
if(require.main===module) (async()=>{
  const root=process.argv[2];
  for(const entry of fs.readdirSync(root,{withFileTypes:true})) if(entry.isDirectory() && (!process.argv[3] || entry.name.includes(process.argv[3]))) {
    console.log(JSON.stringify(await summarize(path.join(root,entry.name))));
  }
})().catch(e=>{console.error(e.message);process.exitCode=1;});
