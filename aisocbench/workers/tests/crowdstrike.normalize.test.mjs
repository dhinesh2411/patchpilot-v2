import assert from 'node:assert/strict';
import {test} from 'node:test';
import {normalize,readAlerts,settings} from '../../integrations/crowdstrike/alerts-mcp.mjs';

const at='2026-12-10T08:00:00Z';
const env={CS_CLIENT_ID:'id',CS_CLIENT_SECRET:'secret',CS_MCP_TOKEN:'x'.repeat(40)};

test('NG-SIEM correlation detections map host arrays, MITRE list and vendor', () => {
  const row=normalize({composite_id:'c:ngsiem:1',created_timestamp:at,product:'ngsiem',severity_name:'High',
    name:'Brute force followed by success',rule_name:'Okta brute force then success',
    host_names:['VPN-GW-01'],user_names:['asmith@corp.example'],source_ips:['203.0.113.9'],source_vendors:['Okta'],
    mitre_attack:[{tactic:'Credential Access',technique:'Brute Force',technique_id:'T1110'},{tactic:'Initial Access',technique_id:'T1078'}]});
  assert.equal(row.entity,'VPN-GW-01');
  assert.equal(row.rule,'Okta brute force then success');
  assert.equal(row.severity,'high');
  assert.deepEqual(row.techniques,['T1110','T1078']);
  assert.match(row.detail,/User: asmith@corp\.example/);
  assert.match(row.detail,/IP: 203\.0\.113\.9/);
  assert.match(row.detail,/Reported by: Okta/);
  assert.match(row.detail,/Falcon Next-Gen SIEM/);
});

test('identity detections fall back to the source account and endpoint', () => {
  const row=normalize({composite_id:'c:idp:1',created_timestamp:at,product:'idp',severity:65,
    display_name:'Unusual Kerberos ticket request',source_account_name:'svc_backup',source_endpoint_address_ip4:'10.0.4.12'});
  assert.equal(row.entity,'svc_backup');
  assert.equal(row.severity,'high');
  assert.match(row.detail,/IP: 10\.0\.4\.12/);
  assert.match(row.detail,/Falcon Identity Protection/);
});

test('XDR and third-party alerts keep the product label, unknown products pass through', () => {
  const xdr=normalize({composite_id:'c:xdr:1',created_timestamp:at,product:'xdr',severity_name:'Critical',name:'Lateral movement chain',
    source_hosts:['FS-CORP-01'],source_products:['Palo Alto Networks NGFW']});
  assert.equal(xdr.entity,'FS-CORP-01');
  assert.match(xdr.detail,/Falcon Insight XDR/);
  assert.match(xdr.detail,/Reported by: Palo Alto Networks NGFW/);
  const other=normalize({composite_id:'c:new:1',created_timestamp:at,product:'newthing',severity_name:'Low',name:'Something'});
  assert.equal(other.entity,'unknown-entity');
  assert.match(other.detail,/Falcon product: newthing/);
});

test('EDR alerts include parent command line, path and hash', () => {
  const row=normalize({composite_id:'c:ind:1',created_timestamp:at,product:'epp',severity_name:'High',pattern_id:10,
    device:{hostname:'FIN-WS-042',local_ip:'10.1.2.3'},cmdline:'powershell -enc AAA',parent_details:{cmdline:'winword.exe doc.docm'},
    filepath:'\\Device\\HarddiskVolume3\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',sha256:'a'.repeat(64)});
  assert.match(row.detail,/Parent command line: winword\.exe/);
  assert.match(row.detail,/SHA256: a{64}/);
  assert.match(row.detail,/IP: 10\.1\.2\.3/);
});

test('CS_PRODUCTS becomes an FQL product filter combined with a custom filter', async () => {
  const config=settings({...env,CS_PRODUCTS:'epp, NGSIEM',CS_ALERT_FILTER:'severity:>=40'});
  assert.equal(config.filter,"product:['epp','ngsiem']+severity:>=40");
  assert.throws(()=>settings({...env,CS_PRODUCTS:"epp'];drop"}),/CS_PRODUCTS/);
  let seen;
  const client={call:async path=>{seen=new URL('https://x'+path).searchParams.get('filter');return {resources:[]};}};
  await readAlerts(client,config,at);
  assert.equal(seen,`created_timestamp:>='${at}'+product:['epp','ngsiem']+severity:>=40`);
});
