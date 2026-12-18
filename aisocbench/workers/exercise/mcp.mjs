import {createServer} from 'node:http';
import {once} from 'node:events';

export async function mcp(cleanup,tool,result) {
  const server=createServer(async(req,res)=>{
    if(req.method!=='POST') return res.writeHead(405).end();
    const chunks=[];
    for await(const chunk of req) chunks.push(chunk);
    const body=JSON.parse(Buffer.concat(chunks));
    const send=payload=>res.writeHead(200,{'content-type':'application/json'}).end(JSON.stringify({jsonrpc:'2.0',id:body.id,...payload}));
    if(body.method==='initialize') return send({result:{protocolVersion:'2025-11-25',capabilities:{tools:{}},serverInfo:{name:'acceptance',version:'1'}}});
    if(body.method==='notifications/initialized') return res.writeHead(202).end();
    if(body.method==='tools/list') return send({result:{tools:[{name:tool,inputSchema:{type:'object'},annotations:{readOnlyHint:true}}]}});
    if(body.method==='tools/call' && body.params.name===tool) return send({result:{content:[],structuredContent:result(body.params.arguments)}});
    send({error:{code:-32601,message:'Unknown method'}});
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');
  cleanup(()=>new Promise(r=>server.close(r)));
  return 'http://127.0.0.1:'+server.address().port+'/mcp';
}
