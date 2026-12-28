#!/usr/bin/env node
// Trusted network host only. No checkout, signing keys or commands from the job.
import { existsSync, unlinkSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { check, digest, exact, parse, policy, revision, sha, small } from './authority.mjs';
import { copyChecked, localPaths, physical, preflight, stage, writeNew } from './filesystem.mjs';
import { publish } from './github.mjs';
import { names } from './installation.mjs';
import { installZip } from './install-zip.mjs';
import { manifest, MiB } from './metadata.mjs';
import { feedFiles, verifySigned } from './trusted-release.mjs';

export function publicBuild(p,m) {
  check(p.previous && ['stable','beta'].includes(p.channel) && m.channel === p.channel &&
    m.gitRevision === p.revision && !/(debug|test-local)/i.test(m.appVersion) &&
    m.package.fileName === 'AliasModePortable-' + m.appVersion + '-build.' + m.forkBuild + '-win-x64.amupkg' &&
    m.package.size < 2048 * MiB,'Непубличный канал, версия или пакет');
  const app = new Set(m.files.filter(f => f.size > 0).map(f => f.path));
  // Match the managed installer requirements, including optional-looking
  // files which are actually required by the base portable runtime.
  for (const path of ['firefox/xul.dll','firefox/omni.ja','firefox/browser/omni.ja',
    ...['import-schema.json','script-runner.mjs','script-runner.py','playwright-proxy.mjs',
      'playwright-runner.mjs','runtime-client.mjs'].map(n => 'playwright/agent/' + n),
    ...['playwright','playwright-core','ws','@modelcontextprotocol/sdk','@playwright/mcp']
      .map(n => 'playwright/node_modules/' + n + '/package.json')]) {
    check(app.has(path),'Неполная среда Portable');
  }
}

function prepare(job,root,state) {
  const trust = join(root,'trust'), signed = join(root,'signed'), evidence = join(root,'evidence');
  names(root,['trust','signed','evidence']);
  for (const dir of [trust,signed,evidence]) physical(dir);
  const p = policy(small(join(trust,'policy.json'),8 * MiB),job.policySha256);
  check(p.revision === job.revision && p.revocationsSha256 === job.revocationsSha256,
    'Нет внешнего подтверждения SHA или последнего отзыва');
  const a = verifySigned(p,trust,signed,evidence);
  const m = a.m;
  publicBuild(p,m);
  check(p.build.includes('release-profile-and-ci'),'Нет подтверждения release и CI');
  let previous = null;
  if (p.previous.visibility === 'public') {
    const raw = small(join(trust,'previous','bundle','manifest.json'),8 * MiB);
    const old = policy(small(join(trust,'previous','policy.json'),8 * MiB),p.previous.policySha256);
    check(sha(raw) === old.manifestSha256,'Изменён манифест N-1');
    previous = manifest(raw,p.channel);
  }
  const tag = 'portable-' + p.channel + '-' + m.forkBuild;
  const dir = join(state,tag);
  const files = feedFiles(a);
  stage(dir,temp => {
    copyChecked(signed,temp,files);
    const path = m.package.fileName.replace(/\.amupkg$/,'.zip');
    const zip = installZip(join(signed,'install'),a.inv,join(temp,path));
    const sum = Buffer.from(zip.sha256 + '  ' + path + '\n');
    writeNew(join(temp,path + '.sha256'),sum);
    files.push({ path,...zip },{ path: path + '.sha256', size: sum.length, sha256: sha(sum) });
    names(temp,files.map(f => f.path));
  });
  return { p, tag, dir, files, previous, baseSha: job.baseSha, expires: Date.parse(a.list.expiresAt),
    title: 'AliasModePortable ' + m.appVersion + ' (' + tag + ')' };
}

export async function automatic([control,root,state,...extra],token,send) {
  check(!extra.length && control && root && state,'Требуются control.json, вход и хранилище');
  localPaths([control,root,state]);
  preflight([[control,false]],join(state,'active'));
  const raw = small(control,2048);
  const job = parse(raw);
  exact(job,'policySha256 revision baseSha revocationsSha256 expiresAt');
  check(digest(job.policySha256) && revision(job.revision) && revision(job.baseSha) &&
    digest(job.revocationsSha256) && Number.isSafeInteger(job.expiresAt) &&
    job.expiresAt <= Date.now() + 3600000,'Неверное задание выпуска');
  function live() {
    check(Date.now() < job.expiresAt && small(control,2048).equals(raw),'Задание истекло или отозвано');
  }
  live();
  // Atomic delivery by the trusted bridge is the event. An incomplete
  // directory fails immediately; no retry or promotion of a failed draft.
  physical(dirname(root));
  while (!existsSync(root)) { live(); await sleep(1000); }
  preflight([[control,false],[root,true]],join(state,'active'));
  live();
  writeNew(join(state,'active'),raw);
  const plan = prepare(job,root,state);
  const result = await publish(plan,token,() => {
    live();
    check(Date.now() < plan.expires,'Истёк список отзывов');
    names(plan.dir,plan.files.map(f => f.path));
  },send);
  try { unlinkSync(join(state,'active')); }
  catch { throw new Error('Выпуск опубликован, блокировка не снята'); }
  return result;
}

if (import.meta.main) {
  const token = process.env.ALIASMODE_PUBLISH_TOKEN;
  delete process.env.ALIASMODE_PUBLISH_TOKEN;
  try {
    console.log(JSON.stringify(await automatic(process.argv.slice(2),token)));
  } catch (e) {
    const reason = e?.constructor === Error && !e.code ? e.message : 'Ошибка входа, файловой операции или связи';
    console.error('::error title=AliasModePortable::Ошибка выпуска. ' + reason + '. Автоповтор запрещён.');
    process.exitCode = 1;
  }
}
