import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(process.env.PLAYWRIGHT_PACKAGE_JSON);
const { chromium } = require('playwright');
const browser = await chromium.launch({headless: true});
try {
  const page = await browser.newPage();
  const scan = '11111111-1111-4111-8111-111111111111';
  const finding = '22222222-2222-4222-8222-222222222222';
  const parent = '33333333-3333-4333-8333-333333333333';
  const child = '44444444-4444-4444-8444-444444444444';
  const job = '55555555-5555-4555-8555-555555555555';
  const date = '2026-12-09T00:00:00Z';
  const patch = {id: parent, finding_id: finding, scan_id: scan, status: 'NEEDS_REVIEW',
    machine_verdict: 'NEEDS_REVIEW', revision_number: 0, files_modified: ['main.py'],
    unified_diff: '--- a/main.py\n+++ b/main.py\n@@ -1 +1 @@\n-def f(x=[]):\n+def f(x=None):\n',
    explanation: 'Fixture proposal', expected_behavior_change: 'Requires review', created_at: date, updated_at: date};
  const revision = {...patch, id: child, parent_patch_id: parent, revision_number: 1,
    unified_diff: '--- a/main.py\n+++ b/main.py\n@@ -1 +1,2 @@\n-def f(x=[]):\n+_repolens_missing_default = object()\n+def f(x=_repolens_missing_default):\n'};
  let availabilityCalls = 0;
  let generationCalls = 0;
  let revisionCalls = 0;
  let saved = [];
  const unknown = [];
  const cors = {'access-control-allow-origin': 'http://127.0.0.1:3000',
    'access-control-allow-credentials': 'true', 'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'content-type, prefer, x-csrf-token', 'content-type': 'application/json'};
  await page.route('https://api.example.com/**', async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const method = request.method();
    const send = (body, status=200) => route.fulfill({status, headers:cors, body:JSON.stringify(body)});
    if (method === 'OPTIONS') return route.fulfill({status:204, headers:cors});
    if (path === '/health') return send({status:'healthy', service:'fixture', version:'test', environment:'test', database:'healthy'});
    if (path === '/api/v1/auth/me') return send({id:'fixture-user', email:'fixture@example.invalid', role:'USER', is_active:true});
    if (path === '/api/v1/scans') return send([{id:scan, repository_url:'https://github.com/example/fixture', status:'COMPLETED', findings_count:1, created_at:date}]);
    if (path === '/api/v1/scans/'+scan+'/findings') return send([{id:finding, scan_id:scan, title:'Mutable default', description:'Fixture confirmed finding',
      severity:'MEDIUM', status:'OPEN', verification_verdict:'CONFIRMED', category:'correctness', detector_id:'MUTABLE_DEFAULT_MUTATION',
      source_tool:'repolens-python-correctness', detector_kind:'static_scanner', mitigation_guidance:'Review shared collection',
      evidences:[{id:'ev', file_path:'main.py', start_line:1, end_line:1, code_snippet:'def f(x=[]):'}], created_at:date, updated_at:date}]);
    if (path === '/api/v1/findings/'+finding+'/remediation-capability') {
      availabilityCalls++;
      if (availabilityCalls === 1) return send({detail:'Controlled availability error'},503);
      return send({mode:'DETERMINISTIC', research:true, plan:true, patch:true, revision:true,
        revision_command:'preserve-explicit-none', reason:null, guidance:'Review shared collection'});
    }
    if (path === '/api/v1/patches/scan/'+scan) return send(saved);
    if (path === '/api/v1/jobs') return send({items:[], next_cursor:null});
    if (path === '/api/v1/findings/'+finding+'/patch' && method === 'POST') {
      generationCalls++;
      return send({job_id:job, state:'PENDING'},202);
    }
    if (path === '/api/v1/jobs/'+job) return send({id:job, state:'SUCCEEDED', resource_type:'FINDING',
      resource_id:finding, work_kind:'PATCH_GENERATION', failures:[]});
    if (path === '/api/v1/jobs/'+job+'/result') {
      saved = [patch];
      return send({finding_id:finding, proposal:patch, verification_result:{status:'NEEDS_REVIEW',
        checks_passed:[], checks_failed:[], explanation:'Controlled static evidence only'}, machine_verdict:'NEEDS_REVIEW',
        final_verdict:'NEEDS_REVIEW', revision_count:0, critic_escalated:false});
    }
    if (path === '/api/v1/patches/'+parent+'/revise' && method === 'POST') {
      revisionCalls++;
      assert.equal(request.postDataJSON().user_feedback,'preserve-explicit-none');
      saved = [revision, patch];
      return send(revision);
    }
    unknown.push(method+' '+path);
    return send({detail:'Unconfigured browser fixture'},404);
  });
  await page.goto('http://127.0.0.1:3000/findings');
  await page.getByRole('button',{name:'View Suggested Fix'}).click();
  await page.getByRole('button',{name:'Retry availability check'}).waitFor();
  assert.equal(await page.getByRole('button',{name:'Generate Patch Candidate'}).isDisabled(),true);
  await page.getByRole('button',{name:'Retry availability check'}).click();
  await page.getByRole('button',{name:'Generate Patch Candidate'}).click();
  await page.getByRole('button',{name:'Request Revision'}).click();
  const feedback = page.locator('input[value="preserve-explicit-none"]');
  await feedback.waitFor();
  assert.equal(await feedback.getAttribute('readonly'),'');
  await page.getByRole('button',{name:'Submit',exact:true}).click();
  await page.getByText('_repolens_missing_default = object()', {exact:false}).first().waitFor();
  assert.equal(await page.getByRole('button',{name:'Request Revision'}).isDisabled(),true);
  assert.equal(generationCalls,1);
  assert.equal(revisionCalls,1);
  assert.deepEqual(unknown,[]);
  await page.reload();
  await page.getByRole('button',{name:'View Suggested Fix'}).click();
  await page.getByText('_repolens_missing_default = object()', {exact:false}).first().waitFor();
  assert.equal(await page.getByRole('button',{name:'Request Revision'}).isDisabled(),true);
  assert.equal(generationCalls,1);
  console.log('Production frontend Chromium smoke passed against controlled API fixture.');
} finally {
  await browser.close();
}
