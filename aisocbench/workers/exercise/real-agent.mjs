import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {createInterface} from 'node:readline';

export async function realAnalyst(cleanup) {
  const token=randomBytes(48).toString('base64url');
  const model=process.env.REHEARSAL_MODEL;
  const allowed=Object.fromEntries(Object.entries(process.env).filter(([k])=>/^(path|systemroot|temp|tmp|home|userprofile)$/i.test(k)));
  const child=spawn(process.env.PYTHON??'python',['-Bu','-c',
    'from wsgiref.simple_server import make_server\nfrom service import app\ns=make_server("127.0.0.1",0,app)\nprint(s.server_port,flush=True)\ns.serve_forever()'],
    {cwd:new URL('../../ai-agents/',import.meta.url),env:{...allowed,SOC_AI_MODEL:model,SOC_AGENT_TOKEN:token,SOC_OLLAMA_URL:process.env.REHEARSAL_OLLAMA},
      windowsHide:true,stdio:['ignore','pipe','inherit']});
  cleanup(async()=>{if(child.exitCode===null&&child.signalCode===null){const done=once(child,'exit');child.kill();await done;}});
  const lines=createInterface({input:child.stdout});
  const [port]=await Promise.race([once(lines,'line'),once(child,'exit').then(()=>{throw Error('Python service exited');})]);
  return async(role,rows,c,prior,signal)=>{
    const res=await fetch('http://127.0.0.1:'+Number(port)+'/v1/analyze',{method:'POST',signal,headers:{authorization:'Bearer '+token,'content-type':'application/json'},
      body:JSON.stringify({role,model,context:{records:rows.map((e,i)=>({seq:i+1,title:c.title,kind:e.kind,detail:e.detail})),prior}})});
    if(!res.ok) throw Error('Inference failed: '+res.status);
    const body=await res.json();
    if(!body.usage?.outputTokens) throw Error('Expected measured output tokens');
    return {...body,model};
  };
}
