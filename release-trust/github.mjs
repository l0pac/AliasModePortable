import { createHash } from 'node:crypto';
import { openAsBlob } from 'node:fs';
import { join } from 'node:path';
import { check, positive, repository } from './authority.mjs';
import { MiB } from './metadata.mjs';

const api = 'https://api.github.com/repos/' + repository;
const uploads = 'https://uploads.github.com/repos/' + repository;
const binary = 'application/octet-stream';
const headers = token => ({
  Authorization: 'Bearer ' + token, Accept: 'application/vnd.github+json',
  'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'AliasModePortable-publisher',
});

async function hashBody(body, f) {
  const hash = createHash('sha256');
  let size = 0;
  for await (const chunk of body) {
    size += chunk.length;
    check(size <= f.size,'Лишние байты вложения');
    hash.update(chunk);
  }
  check(size === f.size && hash.digest('hex') === f.sha256,'Подмена вложения');
}

async function json(response, status) {
  check(response.status === status,'Отказ GitHub HTTP ' + response.status);
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    check(size <= 16 * MiB,'Превышен размер ответа GitHub');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function client(token, send) {
  check(typeof token === 'string' && /^[a-zA-Z0-9._-]+$/.test(token),'Нет токена публикации');
  const request = (url,options,ms = 60000) => send(url,{
    redirect: 'manual', signal: AbortSignal.timeout(ms), ...options,
  });
  async function rest(path, method = 'GET', data) {
    const response = await request(api + path,{
      method, headers: { ...headers(token), 'Content-Type': 'application/json' }, body: JSON.stringify(data),
    });
    return json(response,method === 'POST' ? 201 : 200);
  }
  async function list(path) {
    const items = [];
    for (let page = 1; page <= 100; page++) {
      const rows = await rest(path + '?per_page=100&page=' + page);
      check(Array.isArray(rows) && rows.length <= 100,'Неверный список GitHub');
      items.push(...rows);
      if (rows.length < 100) return items;
    }
    throw new Error('Слишком много страниц GitHub');
  }
  async function upload(id,dir,f) {
    const body = await openAsBlob(join(dir,f.path));
    await hashBody(body.stream(),f);
    const url = uploads + '/releases/' + id + '/assets?name=' + encodeURIComponent(f.path);
    return json(await request(url,{ method: 'POST', headers: { ...headers(token),
      'Content-Type': binary, 'Content-Length': String(f.size) }, body }, 900000),201);
  }
  async function download(id,f) {
    let response = await request(api + '/releases/assets/' + id,{
      headers: { ...headers(token), Accept: binary },
    },900000);
    if (response.status === 302) {
      const url = new URL(response.headers.get('location'));
      check(url.origin === 'https://release-assets.githubusercontent.com' && !url.username && !url.password,
        'Посторонний сервер вложений');
      // Never forward authorization, even on a GitHub CDN redirect.
      response = await request(url.href,{},900000);
    }
    check(response.status === 200,'Не удалось скачать вложение');
    await hashBody(response.body,f);
  }
  return { rest,list,upload,download };
}

async function origin(gh,{ p,baseSha }) {
  const o = p.origin;
  const path = '/pulls/' + o.pr;
  const pr = await gh.rest(path);
  check(pr.number === o.pr && pr.state === 'open' && pr.draft === false && pr.merged === false &&
    pr.mergeable === true && pr.mergeable_state === 'clean' && pr.user.login.toLowerCase() === o.author &&
    pr.head.repo.full_name === repository && pr.base.repo.full_name === repository &&
    pr.base.ref === 'main' && pr.base.sha === baseSha && pr.head.sha === p.revision,
    'PR изменён, закрыт, конфликтует или проверки не завершены');
  const reviews = await gh.list(path + '/reviews');
  const decisions = new Map();
  for (const r of reviews) {
    check(['APPROVED','DISMISSED','CHANGES_REQUESTED','COMMENTED','PENDING'].includes(r.state),'Неизвестный статус ревью');
    if (!['COMMENTED','PENDING'].includes(r.state)) decisions.set(r.user.login.toLowerCase(),r);
  }
  const approval = decisions.get(o.reviewer);
  check(approval?.state === 'APPROVED' && approval.commit_id === p.revision &&
    ![...decisions.values()].some(r => r.state === 'CHANGES_REQUESTED'),'Нет действующего независимого ревью SHA');
}

function asset(a,f,id) {
  check(positive(id) && a.id === id && a.state === 'uploaded' && a.name === f.path && a.size === f.size &&
    a.digest === 'sha256:' + f.sha256 && !a.label,'Неверные атрибуты вложения');
}

function exactAssets(rows,files,ids) {
  check(Array.isArray(rows) && rows.length === files.length && new Set(rows.map(a => a.id)).size === files.length,
    'Изменён состав вложений');
  for (const f of files) asset(rows.find(a => a.name === f.path) ?? {},f,ids.get(f.path));
}

// Only the production entry point holds a token. The transport is injectable
// for offline tests, never selected by a job, policy, environment URL or PR.
export async function publish(plan,token,stillAuthorized,send = fetch) {
  const { p, tag, files, dir, previous, title } = plan;
  const gh = client(token,send);
  const expected = { tag_name: tag, target_commitish: p.revision, name: title,
    body: 'SHA ' + p.revision, draft: true, prerelease: p.channel === 'beta' };
  const ids = new Map();
  function identity(r,id,draft) {
    check(positive(id) && r.id === id && Object.entries({ ...expected,draft }).every(([k,v]) => r[k] === v),
      'Подмена выпуска или SHA');
  }
  async function conflicts(id) {
    const rows = await gh.list('/releases');
    let prior = null, own = 0;
    for (const r of rows) {
      check(positive(r.id) && typeof r.tag_name === 'string' && typeof r.draft === 'boolean','Неверные данные выпуска');
      if (r.id === id) { identity(r,id,true); own++; continue; }
      check(r.tag_name.toLowerCase() !== tag && r.target_commitish !== p.revision,'Повтор выпуска');
      const prefix = 'portable-' + p.channel + '-';
      if (!r.tag_name.toLowerCase().startsWith(prefix)) continue;
      const build = Number(r.tag_name.slice(prefix.length));
      check(positive(build) && r.tag_name === prefix + build && !r.draft && previous && build <= previous.forkBuild,
        'Конфликт версий или черновиков');
      if (build === previous.forkBuild) {
        check(!prior && r.target_commitish === previous.gitRevision,'Чужой предшественник GitHub');
        prior = r;
      }
    }
    check(own === (id ? 1 : 0) && Boolean(prior) === Boolean(previous),'Изменилась история выпусков');
    if (prior) {
      const ref = await gh.rest('/git/ref/tags/' + prior.tag_name);
      check(ref.object.type === 'commit' && ref.object.sha === previous.gitRevision,'Изменён тег N-1');
    }
    const refs = await gh.rest('/git/matching-refs/tags/' + tag);
    check(Array.isArray(refs) && !refs.length,'Тег занят');
  }

  stillAuthorized();
  await origin(gh,plan);
  await conflicts();
  stillAuthorized();
  const draft = await gh.rest('/releases','POST',expected);
  const id = draft.id, path = '/releases/' + id;
  identity(draft,id,true);
  check(Array.isArray(draft.assets) && !draft.assets.length,'Черновик не пуст');
  for (const f of files) {
    const a = await gh.upload(id,dir,f);
    asset(a,f,a.id);
    ids.set(f.path,a.id);
  }
  exactAssets(await gh.list(path + '/assets'),files,ids);
  for (const f of files) await gh.download(ids.get(f.path),f);
  await origin(gh,plan);
  await conflicts(id);
  const latest = await gh.rest(path);
  identity(latest,id,true);
  exactAssets(latest.assets,files,ids);
  stillAuthorized();
  // No retries, cleanup or additional writes, even on an ambiguous response.
  try {
    const published = await gh.rest(path,'PATCH',{ ...expected,draft:false,make_latest:'false' });
    identity(published,id,false);
    exactAssets(published.assets,files,ids);
  } catch {
    throw new Error('Исход publish неизвестен. Сверьте GitHub, не повторяйте запрос');
  }
  return { repository, tag, revision: p.revision, id };
}
