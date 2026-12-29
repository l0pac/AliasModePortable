import assert from 'node:assert/strict';
import { repository, sha } from './authority.mjs';

export function fakeGitHub(p,previous,fail = '') {
  const calls = [], assets = [], data = [];
  let draft, reads = 0;
  const pr = { number: p.origin.pr, state: 'open', draft: false, merged: false, mergeable: true, mergeable_state: 'clean',
    user: { login: p.origin.author }, head: { repo: { full_name: repository }, sha: p.revision },
    base: { repo: { full_name: repository }, ref: 'main', sha: p.origin.baseSha } };
  const response = (obj,status = 200) => Response.json(obj,{ status });
  const send = async (url,options) => {
    const { origin,pathname,searchParams } = new URL(url);
    const method = options.method ?? 'GET';
    assert.equal(options.redirect,'manual');
    if (origin === 'https://release-assets.githubusercontent.com') {
      assert.equal(options.headers,undefined);
      return new Response(data[Number(pathname.slice(1))]);
    }
    const root = '/repos/' + repository;
    assert.ok(pathname.startsWith(root + '/'));
    assert.equal(options.headers.Authorization,'Bearer synthetic');
    const path = pathname.slice(root.length);
    calls.push(method + ' ' + path);
    if (path === '/releases/42/assets' && method === 'POST') {
      assert.equal(origin,'https://uploads.github.com');
      if (fail === 'upload') return response({},502);
      const name = searchParams.get('name');
      const buf = Buffer.from(await options.body.arrayBuffer());
      const a = { name, id: data.push(buf), size: buf.length, state: 'uploaded', digest: 'sha256:' + sha(buf) };
      assets.push(a);
      return response(fail === 'rename' ? { ...a,name:'wrong' } : a,201);
    }
    assert.equal(origin,'https://api.github.com');
    if (path === '/pulls/' + p.origin.pr) {
      reads++;
      if (fail === 'head') pr.head.sha = '0'.repeat(40);
      if (fail === 'conflict') pr.mergeable = false;
      if (fail === 'ci') pr.mergeable_state = 'blocked';
      if (fail === 'base') pr.base.sha = '0'.repeat(40);
      return response(pr);
    }
    if (path.endsWith('/reviews')) {
      const row = { user: { login: p.origin.reviewer }, state: 'APPROVED', commit_id: p.revision };
      if (fail === 'review') row.commit_id = '0'.repeat(40);
      if (fail === 'dismissed' && reads === 2) row.state = 'DISMISSED';
      return response([row]);
    }
    if (path.startsWith('/git/matching-refs/tags/')) {
      return response(fail === 'tag' || (fail === 'race' && draft) ? [{}] : []);
    }
    if (path.startsWith('/git/ref/tags/')) return response({ object: { type:'commit',sha:previous.gitRevision } });
    if (path === '/releases' && method === 'GET') {
      const rows = draft ? [draft] : [];
      if (previous) rows.push({ id: 21, draft:false, tag_name: 'portable-beta-' + previous.forkBuild, target_commitish: previous.gitRevision });
      if (fail === 'replay') rows.push({ id: 1, draft:true, tag_name:'portable-beta-2', target_commitish:p.revision });
      return response(rows);
    }
    if (path === '/releases' && method === 'POST') {
      const body = JSON.parse(options.body);
      assert.equal(body.draft,true);
      assert.equal(body.target_commitish,p.revision);
      draft = { id:42, ...body, assets };
      if (fail === 'draft') draft.target_commitish = 'main';
      return response(draft,201);
    }
    if (path === '/releases/42/assets') return response(fail === 'extra' ? [...assets,{ id:99 }] : assets);
    if (path.startsWith('/releases/assets/')) {
      assert.equal(options.headers.Accept,'application/octet-stream');
      const i = Number(path.split('/').at(-1)) - 1;
      if (fail === 'corrupt') return new Response(Buffer.alloc(data[i].length));
      if (fail === 'truncated') return new Response(data[i].subarray(1));
      if (fail === 'redirect') return Response.redirect('https://example.invalid/',302);
      if (fail === 'swap') assets[i].id += 100;
      return i % 2 ? Response.redirect('https://release-assets.githubusercontent.com/' + i,302) : new Response(data[i]);
    }
    if (path === '/releases/42' && method === 'GET') return response(draft);
    if (path === '/releases/42' && method === 'PATCH') {
      const body = JSON.parse(options.body);
      assert.equal(body.draft,false);
      assert.equal(body.target_commitish,p.revision);
      if (fail === 'timeout') throw new TypeError('timeout');
      return response({ ...draft,...body });
    }
    assert.fail('Unexpected request');
  };
  return { send, calls, assets, data };
}
