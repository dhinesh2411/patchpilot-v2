import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {resolveAgentOrigin, resolveAgentToken, resolveFalconSearchConfig, resolveIngestPollSource, resolveRuleDeployConfig} from '../config.mjs';

test('resolveAgentToken trims env and file values and rejects simultaneous sources',()=>{
  const dir=mkdtempSync(join(tmpdir(),'soc-worker-token-'));
  try {
    const file=join(dir,'token');
    writeFileSync(file,'  file-token-value  ','utf8');
    assert.equal(resolveAgentToken({SOC_AGENT_TOKEN:'  env-token-value  '}),'env-token-value');
    assert.equal(resolveAgentToken({SOC_AGENT_TOKEN_FILE:` ${file} `}),'file-token-value');
    assert.equal(resolveAgentToken({}),'');
    assert.throws(()=>resolveAgentToken({SOC_AGENT_TOKEN:'env-token',SOC_AGENT_TOKEN_FILE:file}),/Configure one source for SOC_AGENT_TOKEN/);
  } finally {
    rmSync(dir,{recursive:true,force:true});
  }
});

test('resolveAgentOrigin defaults on empty/whitespace and validates origin',()=>{
  assert.equal(resolveAgentOrigin({}).href,'http://agent:8081/');
  assert.equal(resolveAgentOrigin({SOC_AGENT_ORIGIN:''}).href,'http://agent:8081/');
  assert.equal(resolveAgentOrigin({SOC_AGENT_ORIGIN:'   '}).href,'http://agent:8081/');
  assert.equal(resolveAgentOrigin({SOC_AGENT_ORIGIN:' https://agent.example.test '}).href,'https://agent.example.test/');
  assert.throws(()=>resolveAgentOrigin({SOC_AGENT_ORIGIN:'http://remote.example:8081'}),/Invalid agent origin/);
  assert.throws(()=>resolveAgentOrigin({SOC_AGENT_ORIGIN:'not-a-url'}),/Invalid URL/);
});

test('resolveIngestPollSource returns null when unset and validates URL, token, and tenant/source',()=>{
  const dir=mkdtempSync(join(tmpdir(),'soc-worker-poll-'));
  try {
    const file=join(dir,'poll-token');
    writeFileSync(file,'  poll-file-secret  ','utf8');
    assert.equal(resolveIngestPollSource({}),null);
    assert.equal(resolveIngestPollSource({SOC_INGEST_POLL_URL:'   '}),null);

    const fromEnv=resolveIngestPollSource({
      SOC_INGEST_POLL_URL:' https://ingest.example.test/v1/events?type=all ',
      SOC_INGEST_POLL_TOKEN:'  poll-env-secret  ',
      SOC_INGEST_POLL_TENANT:'acme',
      SOC_INGEST_POLL_SOURCE:'web-waf',
    });
    assert.deepEqual(fromEnv,{
      type:'http',
      tenant:'acme',
      source:'web-waf',
      endpoint:'https://ingest.example.test/v1/events?type=all',
      token:'poll-env-secret',
    });

    const fromFile=resolveIngestPollSource({
      SOC_INGEST_POLL_URL:'http://127.0.0.1:9000/logs',
      SOC_INGEST_POLL_TOKEN_FILE:` ${file} `,
    });
    assert.deepEqual(fromFile,{
      type:'http',
      tenant:'default',
      source:'http-ingest',
      endpoint:'http://127.0.0.1:9000/logs',
      token:'poll-file-secret',
    });

    assert.throws(()=>resolveIngestPollSource({SOC_INGEST_POLL_URL:'http://remote.example.test/logs'}),/Invalid HTTP poll endpoint/);
    assert.throws(()=>resolveIngestPollSource({SOC_INGEST_POLL_URL:'https://user:pass@ingest.example.test/logs'}),/Invalid HTTP poll endpoint/);
    assert.throws(()=>resolveIngestPollSource({SOC_INGEST_POLL_URL:'https://ingest.example.test/logs#frag'}),/Invalid HTTP poll endpoint/);
    assert.throws(()=>resolveIngestPollSource({
      SOC_INGEST_POLL_URL:'https://ingest.example.test/logs',
      SOC_INGEST_POLL_TOKEN:'a',
      SOC_INGEST_POLL_TOKEN_FILE:file,
    }),/Configure one source for SOC_INGEST_POLL_TOKEN/);
  } finally {
    rmSync(dir,{recursive:true,force:true});
  }
});

test('resolveFalconSearchConfig and resolveRuleDeployConfig read .env.example names and _FILE variants',()=>{
  const dir=mkdtempSync(join(tmpdir(),'soc-worker-falcon-'));
  try {
    const searchIdFile=join(dir,'search-id');
    const ruleSecretFile=join(dir,'rule-secret');
    writeFileSync(searchIdFile,'search-id-value','utf8');
    writeFileSync(ruleSecretFile,'rule-secret-value','utf8');

    assert.equal(resolveFalconSearchConfig({}),null);
    assert.deepEqual(
      resolveFalconSearchConfig({
        FALCON_SEARCH_CLIENT_ID_FILE:searchIdFile,
        FALCON_SEARCH_CLIENT_SECRET:'search-secret-value',
        FALCON_BASE_URL:'https://api.us-2.crowdstrike.com',
      }),
      {clientId:'search-id-value',clientSecret:'search-secret-value',baseUrl:'https://api.us-2.crowdstrike.com'},
    );
    assert.throws(()=>resolveFalconSearchConfig({FALCON_SEARCH_CLIENT_ID:'only-id'}),/Configure both/);

    const deployCfg=resolveRuleDeployConfig({
      FALCON_RULE_DEPLOYMENT_ENABLED:'true',
      FALCON_RULE_CLIENT_ID:'rule-client-id',
      FALCON_RULE_CLIENT_SECRET_FILE:ruleSecretFile,
      RULE_MAX_NEW_DEPLOYMENTS_PER_DAY:'5',
      MONITORED_APPLICATIONS:'beh, upg',
    });
    assert.equal(deployCfg.enabled,true);
    assert.equal(deployCfg.clientId,'rule-client-id');
    assert.equal(deployCfg.clientSecret,'rule-secret-value');
    assert.equal(deployCfg.maxRules,5);
    assert.deepEqual([...deployCfg.authorizedApps],['beh','upg']);
  } finally {
    rmSync(dir,{recursive:true,force:true});
  }
});
