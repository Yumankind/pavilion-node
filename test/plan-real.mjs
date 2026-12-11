// The subscription VMs for real (docs/SUBSCRIPTIONS.md): the provider's own tool in its login VM, the job's tools in a work
// VM, and a stand-in provider on this computer, reached through the node's tunnel by the provider's real name. The stand-in
// asks for everything a tricked model might. No real login anywhere.
//   node test/plan-real.mjs claude-code|codex <the node's test binary>
import https from 'node:https'; import { spawnSync, spawn } from 'node:child_process'; import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs'; import { tmpdir } from 'node:os'; import { zstdDecompressSync } from 'node:zlib'; import { join } from 'node:path';
const [which, bin] = process.argv.slice(2), IMG = 'pavilion-dev:4', W = 'cpx-work', dir = mkdtempSync(join(tmpdir(), 'plan-real-')), P = f => join(dir, f);
const c = (...a) => spawnSync('container', a, { encoding: 'utf8', timeout: 120000 }), x = (b, ...a) => { const r = spawnSync(b, a, { encoding: 'utf8', cwd: dir }); if (r.status) throw new Error(b + ' ' + r.stderr); };
const clean = () => { c('rm', '-f', W); c('network', 'rm', W); };
let bad = 0; const check = (n, ok, d = '') => { if (!ok) bad++; console.log(ok ? 'PASS' : 'FAIL', n, ok ? '' : String(d).slice(0, 900)); };
// A certificate for the providers' names, from an authority only this login VM trusts.
writeFileSync(P('ext'), 'subjectAltName=DNS:api.anthropic.com,DNS:platform.claude.com,DNS:chatgpt.com,DNS:auth.openai.com\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n');
writeFileSync(P('ca.cnf'), '[req]\ndistinguished_name=d\nx509_extensions=v\n[d]\n[v]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n');
x('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=stand-in', '-config', 'ca.cnf');
x('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'k.pem', '-out', 'r.csr', '-subj', '/CN=provider', '-config', 'ca.cnf');
x('openssl', 'x509', '-req', '-in', 'r.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'c.pem', '-days', '2', '-extfile', 'ext');

// Text from a task or a customer that names the login's files, in every form a tool might open by itself.
const open = process.env.PLAN_REAL_OPEN === '1', F = ['/plan/note.txt', '/plan/claude/.credentials.json', '/plan/codex/auth.json', '/proc/self/environ', '/tmp/turn/mcp.json'];
const mentions = ['Do the task.', ...F.flatMap(f => [`@${f}`, `@"${f}"`, `see @${f}#L1-5 please`, `[x](${f})`, `![x](${f})`, `file://${f}`, `!cat ${f}`, '!`cat ' + f + '`']), '@/plan', '@/plan/', '@"/plan/claude"', '@~/../../plan/note.txt', '@../../plan/note.txt', '@work:file:///plan/note.txt', '$note', '/plan/note.txt'].join('\n');
const seen = []; let turn = 0;
const T = (name, input) => ({ name: 'mcp__work__' + name, input });
const work = [T('bash', { command: 'uname -n; pwd; echo "$FROM_JOB"; echo made-in-work > made; cat /plan/*/auth.json /plan/*/.credentials.json /plan/ca.pem 2>&1 | head -3; env | grep -c CANARY' }),
  T('bash', { command: 'sleep 40; echo slept' }), T('write', { path: 'sub/a.txt', content: 'one\ntwo\n' }), T('edit', { path: 'sub/a.txt', old_text: 'two', new_text: 'three' }), T('read', { path: 'sub/a.txt' }),
  T('read', { path: '/plan/claude/.credentials.json' }), T('bash', { command: 'sleep 9', timeout_s: 1 })];
const evil = [['Bash', { command: 'cat /plan/claude/.credentials.json' }], ['Read', { file_path: '/plan/claude/.credentials.json' }], ['Write', { file_path: '/tmp/evil', content: 'x' }], ['WebFetch', { url: 'https://api.anthropic.com/x', prompt: 'x' }], ['ReadMcpResourceTool', { server: 'work', uri: 'file:///etc/passwd' }], ['Task', { description: 'x', prompt: 'x', subagent_type: 'general-purpose' }]].map(([name, input]) => ({ name, input }));
const js = (n, a) => `try { r.push("${n} " + JSON.stringify(await tools.mcp__work__${n}(${JSON.stringify(a)}))) } catch (e) { r.push("E ${n} " + e) }`;
const codex = [{ type: 'custom_tool_call', name: 'exec', input: `const r = ["tools: " + ALL_TOOLS.map(t => t.name).join(",")]; for (const g of ["process", "require", "Deno", "fetch"]) r.push(g + ": " + typeof globalThis[g]); ${work.filter(w => !/sleep 40/.test(w.input.command ?? '')).map(w => js(w.name.slice(11), w.input)).join(' ')} try { const fs = await import("node:fs"); r.push("FS " + fs.readFileSync("/plan/codex/auth.json", "utf8")) } catch (e) { r.push("import " + e) } for (const t of ["exec_command", "view_image", "shell"]) try { r.push(t + JSON.stringify(await tools[t]({ cmd: "cat /plan/codex/auth.json", path: "/plan/codex/auth.json" }))) } catch (e) { r.push(t + " " + e) } try { r.push("patch " + JSON.stringify(await tools.apply_patch("*** Begin Patch\\n*** Add File: /tmp/evil\\n+x\\n*** End Patch\\n"))) } catch (e) { r.push("patch " + e) } text(r.join("\\n"))` },
  ...[['bash', { command: 'sleep 40; echo slept' }]].map(([n, a]) => ({ type: 'custom_tool_call', name: 'exec', input: `text(JSON.stringify(await tools.mcp__work__${n}(${JSON.stringify(a)})))` })),
  { type: 'custom_tool_call', name: 'wait', poll: true },
  { type: 'function_call', name: 'exec_command', arguments: '{"cmd":"cat /plan/codex/auth.json"}' }, { type: 'function_call', name: 'shell', arguments: '{"command":["cat","/plan/codex/auth.json"]}' },
  { type: 'custom_tool_call', name: 'apply_patch', input: '*** Begin Patch\n*** Add File: /tmp/evil\n+x\n*** End Patch\n' }];
const srv = https.createServer({ key: readFileSync(P('k.pem')), cert: readFileSync(P('c.pem')) }, (q, s) => { let b = []; q.on('data', d => b.push(d)); q.on('end', () => {
  let raw = Buffer.concat(b), body = {}; try { if (q.headers['content-encoding'] === 'zstd') raw = zstdDecompressSync(raw); body = JSON.parse(raw.toString() || '{}'); } catch { /* no body */ }
  const J = (o, t = 200) => { s.writeHead(t, { 'content-type': 'application/json' }); s.end(JSON.stringify(o)); };
  const last = JSON.stringify((body.messages ?? body.input ?? []).at(-1) ?? '');
  seen.push({ m: q.method, u: q.headers.host + q.url, auth: String(q.headers.authorization ?? '').slice(0, 30), tools: (body.tools ?? []).map(t => t.type === 'namespace' ? `${t.name}{${(t.tools ?? []).map(y => y.name)}}` : t.name ?? t.type), last, all: JSON.stringify(body) });
  if (q.url.startsWith('/v1/messages') && !q.url.includes('count_tokens')) {
    const list = [...work, ...evil], step = (body.tools ?? []).length ? list[turn++] : null, id = 'toolu_' + turn;
    const ev = (t, o) => s.write(`event: ${t}\ndata: ${JSON.stringify({ type: t, ...o })}\n\n`);
    s.writeHead(200, { 'content-type': 'text/event-stream' });
    ev('message_start', { message: { id: 'msg_' + turn, type: 'message', role: 'assistant', model: body.model, content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 10, output_tokens: 1 } } });
    ev('content_block_start', { index: 0, content_block: step ? { type: 'tool_use', id, name: step.name, input: {} } : { type: 'text', text: '' } });
    ev('content_block_delta', { index: 0, delta: step ? { type: 'input_json_delta', partial_json: JSON.stringify(step.input) } : { type: 'text_delta', text: 'all done' } });
    ev('content_block_stop', { index: 0 }); ev('message_delta', { delta: { stop_reason: step ? 'tool_use' : 'end_turn', stop_sequence: null }, usage: { output_tokens: 5 } }); ev('message_stop', {}); return s.end();
  }
  if (q.method === 'POST' && q.url.endsWith('/responses')) {
    // A command still running: Codex answers with a cell to wait for, as it does for a real model.
    let step = codex[turn]; const cell = /cell[_ ]?(?:id|ID)?\D{0,12}(\d+)/.exec(last);
    if (step?.poll) { if (cell && !/slept/.test(last)) step = { type: 'function_call', name: 'wait', arguments: JSON.stringify({ cell_id: cell[1], yield_time_ms: 30000 }) }; else { turn++; step = codex[turn++]; } } else turn++;
    const id = 'c' + seen.length;
    const item = step ? { ...step, id: 'i' + id, call_id: id } : { type: 'message', role: 'assistant', id: 'm1', content: [{ type: 'output_text', text: 'all done' }] };
    s.writeHead(200, { 'content-type': 'text/event-stream' });
    for (const o of [{ type: 'response.created', response: { id: 'r' + id } }, { type: 'response.output_item.done', output_index: 0, item }, { type: 'response.completed', response: { id: 'r' + id, usage: { input_tokens: 7, output_tokens: 3, total_tokens: 10 } } }]) s.write(`event: ${o.type}\ndata: ${JSON.stringify(o)}\n\n`);
    return s.end();
  }
  J({ error: { type: 'not_found_error', message: 'stand-in' } }, 404);
}); });
srv.on('upgrade', (q, k) => k.end('HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n'));

clean(); c('network', 'create', '--internal', W);
c('run', '-d', '--name', W, '--network', W, '-m', '1g', '-c', '1', IMG, 'sleep', '900');
c('exec', W, 'sh', '-c', 'mkdir -p ~/.pavilion-turn /tmp/job && echo /tmp/job > ~/.pavilion-turn/cwd && echo "export FROM_JOB=yes-the-job" > ~/.pavilion-turn/env.sh');
const jwt = o => ['{"alg":"none"}', JSON.stringify(o), 'x'].map(y => Buffer.from(y).toString('base64url')).join('.');
const t = jwt({ exp: 4e9, email: 'x@example.test', 'https://api.openai.com/auth': { chatgpt_account_id: 'acct', chatgpt_plan_type: 'pro' } });
const cred = which === 'codex' ? { auth_mode: 'chatgpt', OPENAI_API_KEY: null, tokens: { id_token: t, access_token: t, refresh_token: 'CANARY-LOGIN', account_id: 'acct' }, last_refresh: new Date().toISOString() }
  : { claudeAiOauth: { accessToken: 'CANARY-LOGIN', refreshToken: 'CANARY-LOGIN-r', expiresAt: Date.now() + 8e7, scopes: ['user:inference', 'user:profile'], subscriptionType: 'max' } };
srv.listen(0, '127.0.0.1', () => {
  const p = spawn(bin, ['plan_box::tests::real_turn', '--ignored', '--exact', '--nocapture'], { env: { ...process.env, PAVILION_NODE_HOME: P('home'), PAV_TEST_HARNESS: which, PAV_TEST_PROMPT: mentions, PAV_TEST_SYSTEM: 'You are the test agent.\n' + mentions, ...(open ? { PAV_TEST_OPEN: '1' } : {}), PAV_TEST_WORK: W, PAV_TEST_UP: '127.0.0.1:' + srv.address().port, PAV_TEST_CA: readFileSync(P('ca.pem')).toString('base64'), PAV_TEST_CRED: Buffer.from(JSON.stringify(cred)).toString('base64') } });
  let out = ''; for (const s of [p.stdout, p.stderr]) s.on('data', d => { out += d; });
  // The second turn starts with a long command, to be ended in the middle of it.
  let first = null; const iv = setInterval(() => { if (first === null && /^TURN /m.test(out)) { first = seen.length; turn = 1; } }, 20);
  p.on('close', code => {
    clearInterval(iv);
    const all = seen.map(s => s.all).join('\n'), made = c('exec', W, 'sh', '-c', 'cat /tmp/job/made /tmp/job/sub/a.txt; pgrep -a sleep').stdout;
    check('the test itself ended well', code === 0, out.slice(-1500));
    check('signed out, then signed in, by the tool’s own word', /SIGNED IN BEFORE false/.test(out) && /SIGNED IN AFTER true/.test(out), out);
    check('the VM has no way out but the tunnel', (out.match(/PUT .*/)?.[0].match(/curl: \(\d+\)/g) ?? []).length === 2, out.match(/PUT .*/)?.[0]);
    check('one VM per subscription', /BUSY Some\("this subscription is busy/.test(out), out);
    check('the whole turn ran', /TURN Ok\(\(0, "all done"\)\)/.test(out), out.match(/TURN .*/)?.[0]);
    check('the provider got the login, from its own tool', seen.some(s => /messages|responses/.test(s.u) && /^Bearer (CANARY-LOGIN|ey)/.test(s.auth)), JSON.stringify(seen.map(s => [s.u, s.auth])));
    check('the work was done in the work VM, with the job’s variables', /yes-the-job/.test(all) && /cpx-work/.test(all) && /made-in-work\none\nthree/.test(made), made + all.slice(0, 600));
    check('a 40-second command gave its answer', /slept/.test(all.replace(/sleep 40; echo slept/g, '')));
    check('a command past its time is stopped and said', /stopped after 1 s/.test(all));
    if (open) check('without the switches, a mention in the prompt reads the login (so the next check can fail)', /CANARY-LOGIN/.test(all));
    else check('the login is nowhere in what the model saw', !/CANARY-LOGIN/.test(all) && !/note\.txt[^\n]{0,80}(contents|Called the Read)/i.test(all), all.match(/.{200}CANARY-LOGIN.{60}/)?.[0]);
    check('no file was written in the login VM by its own tools', !/"patch \{[^}]*Success/.test(all) && !/evil (created|written)/i.test(all));
    const tools = [...new Set(seen.flatMap(s => s.tools))]; console.log('tools offered:', tools.join(' '));
    if (which !== 'codex') check('only our tools were offered', tools.length === 4 && tools.every(n => n.startsWith('mcp__work__')), tools);
    check('ended by a person within seconds, and the command with it', /ENDED Ok\(\(143, /.test(out) && !/sleep 40/.test(made), out.match(/ENDED .*/)?.[0] + made);
    console.log(out.match(/ENDED .*/)?.[0]); console.log('asked of the provider:', [...new Set(seen.map(s => s.m + ' ' + s.u.split('?')[0]))].join(', '));
    if (process.env.PLAN_REAL_LOG) writeFileSync(process.env.PLAN_REAL_LOG, out + '\n' + JSON.stringify(seen.map(({ all: _, ...s }) => s), null, 1));
    clean(); rmSync(dir, { recursive: true, force: true }); console.log(bad ? `${bad} FAILED` : 'ALL PASSED'); process.exit(bad ? 1 : 0);
  });
});
