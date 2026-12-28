#!/usr/bin/env node
// Offline entry point. Install only the pinned production .mjs files on the trusted host.
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { runtimeChecks, accepts, validateEvidence, afterSigning, attestationDomain, authenticate, beforeSigning, bytes, check, detached, installDomain,
  manifestDomain, parse, policy, revocationDomain, sha, small, subject } from './authority.mjs';
import { decisions } from './cleanliness.mjs';
import { preflight, copyChecked, physical, stage, writeNew } from './filesystem.mjs';
import { installation, names } from './installation.mjs';
import { advance, allowed, revoked, manifest, MiB, revocations, upgrade } from './metadata.mjs';
import { inspectPackage } from './package.mjs';

const manifestName = 'manifest.json', inventoryName = 'installation.json', listName = 'revocations.json';
const file = (path, data) => ({ path, size: data.length, sha256: sha(data) });
const sorted = files => [...files].sort((a,b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
const key = path => createPrivateKey(small(physical(path,false), 16384));
const signature = (dir, name) => small(join(dir,name + '.sig'),1024);
const packageFile = m => ({ path: m.package.fileName, size: m.package.size, sha256: m.package.sha256 });

const sealDomain = 'aliasmode-portable-offline-policy-v2';
const sealName = 'policy.json.sig';
const readPolicy = (dir,pin) => policy(small(join(dir,'policy.json'),8*MiB),pin);

// The latest signed list may be newer than the one shipped with N-1.
// Both are historical facts, never authorizations to install old bytes.
function previous(p,trust,list,next) {
  if (!p.previous) return;
  const dir = join(trust,'previous');
  const old = readPolicy(dir,p.previous.policySha256);
  const isPrivate = p.previous.visibility === 'private';
  check(old.channel === p.channel && isPrivate === (old.previous === null) &&
    old.manifestSha256 !== p.manifestSha256 && p.minSequence >= old.minSequence &&
    (p.client.minRevocationIssuedAt ?? '') >= (old.client.minRevocationIssuedAt ?? ''), 'Чужой предшественник или понижение порога');
  for (const role of ['release','revocation']) {
    check(accepts(old.client,role,p.keys[role]),'Ключ не был заранее доверен клиентом N-1');
    if (isPrivate) check(!p.client.keys.some(k => k.keyId === old.keys[role].id) &&
      !Object.values(p.keys).some(k => k.id === old.keys[role].id),'Тестовый ключ в публичном доверии');
  }
  const a = inspect(old,join(dir,'bundle'),dir,true,true);
  check(sha(bytes(a.frozen)) === p.previous.filesSha256,'Подмена подписанного предшественника');
  beforeSigning(old,join(dir,'evidence'),a.unsigned);
  if (!isPrivate) afterSigning(old,join(dir,'evidence'),a.frozen);

  const raw = small(join(dir,'baseline.json'),256*1024);
  const sig = signature(dir,'baseline.json');
  const id = parse(sig).keyId;
  const signer = old.client.keys.find(k => k.keyId === id && k.roles[0] === 'revocation');
  check(signer,'Чужой ключ предыдущего списка');
  const key = { id, publicKey: createPublicKey({ key: Buffer.from(signer.spkiBase64,'base64'),type:'spki',format:'der' }) };
  authenticate(revocationDomain,raw,sig,key);
  const prior = revocations(raw,{ ...old, revocationsSha256: p.baselineSha256, keys: { revocation: key } },true);
  advance(a.list,prior);
  advance(prior,list);
  check(p.minSequence >= prior.sequence,'Порог новой установки ниже последнего подписанного списка');
  if (next) upgrade(a.m,next);
  // A revoked source can receive a fix, but must never become a rollback target.
  const denied = revoked(a.m,list) || list.revokedKeys.some(k => k.keyId === old.keys.release.id);
  check(denied === p.previous.revoked, 'Статус отзыва N-1 не совпадает с матрицей');
}

function inspect(p, dir, trust, signed, historical = false) {
  const metadata = signed ? dir : trust;
  const raw = small(join(dir,manifestName), 8 * MiB);
  check(sha(raw) === p.manifestSha256, 'Манифест не закреплен');
  const m = manifest(raw,p.channel);
  check(m.gitRevision === p.revision, 'Чужой SHA ревизии');
  const inv = small(join(metadata,inventoryName),64 * MiB);
  const rev = small(join(metadata,listName),256 * 1024);
  const revSig = signature(metadata,listName);
  authenticate(revocationDomain,rev,revSig,p.keys.revocation);
  check(m.minRevocationSequence === p.minSequence,'Порог манифеста не совпадает с доверием клиента');
  const list = revocations(rev,p,historical);
  allowed(m,list);
  const external = [[inventoryName,inv],[listName,rev],[listName + '.sig',revSig]];
  const signatures = [];
  if (signed) {
    const seal = small(join(dir,sealName),1024);
    authenticate(sealDomain,bytes({ policySha256: p.pin }),seal,p.keys.release);
    signatures.push(file(sealName,seal));
    for (const [name, data, domain] of [[manifestName,raw,manifestDomain],[inventoryName,inv,installDomain]]) {
      const sig = signature(dir,name);
      authenticate(domain,data,sig,p.keys.release);
      signatures.push(file(name + '.sig',sig));
    }
  }
  names(dir,[manifestName,m.package.fileName,'install',...(signed ? external.map(([n]) => n) : []),
    ...signatures.map(f => f.path)]);
  const review = decisions(p.decisions);
  const root = installation(join(dir,'install'), inv,p,m,trust,review.report);
  inspectPackage(join(dir,m.package.fileName),m,review.report);
  review.finish();
  const source = [file(manifestName,raw),packageFile(m),...root];
  const unsigned = sorted([...source,...external.map(([n,data]) => file(n,data))]);
  const frozen = sorted([...unsigned,...signatures]);
  return { m, raw, inv, list, source, external, unsigned, frozen };
}

function signBundle(p, trust, dir, evidence, pem, output) {
  const a = inspect(p,dir,trust,false);
  beforeSigning(p,evidence,a.unsigned);
  if (p.previous) previous(p,trust,a.list,a.m);
  stage(output, temp => {
    copyChecked(dir,temp,a.source);
    mkdirSync(join(temp,'install','sets',parse(a.inv).set,'data'));
    for (const [name,data] of a.external) writeNew(join(temp,name),data);
    // Only the already authenticated in-memory payloads reach the release key.
    const release = key(pem);
    writeNew(join(temp,sealName),detached(sealDomain,bytes({ policySha256: p.pin }),p.keys.release,release));
    writeNew(join(temp,manifestName + '.sig'), detached(manifestDomain,a.raw,p.keys.release,release));
    writeNew(join(temp,inventoryName + '.sig'), detached(installDomain,a.inv,p.keys.release,release));
    const frozen = inspect(p,temp,trust,true);
    check(bytes(a.unsigned).equals(bytes(frozen.unsigned)), 'Изменены подписанные файлы');
  });
}

export function feedFiles(a) {
  const feedNames = [manifestName,manifestName + '.sig',listName,listName + '.sig',a.m.package.fileName];
  const files = a.frozen.filter(f => feedNames.includes(f.path));
  check(files.length === feedNames.length,'Неполная лента');
  return files;
}

function feed(p, dir, output, a) {
  const files = feedFiles(a);
  stage(output,temp => {
    copyChecked(dir,temp,files);
    names(temp,files.map(f => f.path));
    for (const f of files) {
      if (f.path === a.m.package.fileName) inspectPackage(join(temp,f.path),a.m,decisions(p.decisions).report);
      else check(sha(small(join(temp,f.path),8 * MiB)) === f.sha256, 'Изменена лента');
    }
  });
}

// Shared by the offline CLI and the separately installed verifier on the
// publication host. Call only after filesystem preflight of all input trees.
export function verifySigned(p, trust, dir, evidence, final = true) {
  const a = inspect(p,dir,trust,true);
  beforeSigning(p,evidence,a.unsigned);
  previous(p,trust,a.list,a.m);
  if (final) afterSigning(p,evidence,a.frozen);
  return a;
}

const arity = new Map([
  ['checks',0], ['sign-revocations',1], ['attest',4], ['inspect',1], ['sign',4],
  ['inspect-signed',2], ['verify',2], ['verify-install',3], ['prepare-feed',3],
]);

function run([cmd, trustDir, pin, ...args]) {
  check(arity.get(cmd) === args.length && trustDir && pin, 'Команды и параметры см. в README.md');
  const trust = trustDir;
  const output = (cmd === 'sign' || cmd === 'prepare-feed') ? args.at(-1) : null;
  const inputs = [[trust,true]];
  if (cmd === 'sign-revocations') inputs.push([args[0],false]);
  else if (cmd === 'attest') inputs.push([args[1],true],[args[2],true],[args[3],false]);
  else if (cmd !== 'checks') {
    inputs.push([args[0],true]);
    if (cmd !== 'inspect') inputs.push([args[1],true]);
    if (cmd === 'sign' || cmd === 'verify-install') inputs.push([args[2],cmd === 'verify-install']);
  }
  preflight(inputs,output);
  const p = readPolicy(trust,pin);
  if (cmd === 'checks') return { build: p.build, runtime: runtimeChecks, matrix: p.previous ? p.matrix : null };
  if (cmd === 'sign-revocations') {
    const raw = small(join(trust,listName),256 * 1024);
    previous(p,trust,revocations(raw,p));
    writeNew(join(trust,listName + '.sig'),detached(revocationDomain,raw,p.keys.revocation,key(args[0])));
    return;
  }
  if (cmd === 'attest') {
    const [role,dir,evidence,pem] = args;
    check(['provenance','build','runtime','review','owner','matrix'].includes(role), 'Неверная роль');
    const matrix = role === 'matrix';
    const a = inspect(p,dir,trust,matrix);
    previous(p,trust,a.list,a.m);
    if (matrix) {
      check(p.previous,'Для матрицы нужен предшественник');
      beforeSigning(p,evidence,a.unsigned);
    }
    const target = matrix ? frozenSubject(p,a) : subject(p,a.unsigned);
    const path = join(evidence,role + '.json');
    const raw = small(path,8*MiB);
    validateEvidence(p,evidence,role,target,raw);
    writeNew(path + '.sig',detached(attestationDomain(role),raw,p.keys[role],key(pem)));
    return;
  }

  const dir = physical(args[0]);
  const evidence = args[1] && physical(args[1]);
  if (cmd === 'inspect') {
    const a = inspect(p,dir,trust,false);
    previous(p,trust,a.list,a.m);
    return subject(p,a.unsigned);
  }
  if (cmd === 'sign') {
    return signBundle(p,trust,dir,evidence,args[2],output);
  }

  const a = verifySigned(p,trust,dir,evidence,cmd === 'verify' || cmd === 'prepare-feed');
  const target = frozenSubject(p,a);
  if (cmd === 'inspect-signed') return target;
  if (cmd === 'verify-install') {
    installation(args[2],a.inv,p,a.m,trust,decisions(p.decisions).report);
    return target;
  }
  if (cmd === 'prepare-feed') feed(p,dir,output,a);
  return target;
}

function frozenSubject(p,a) {
  return { ...subject(p,a.frozen), previousSha256: p.previous?.filesSha256 ?? null };
}

// Earlier Node versions must not silently return success without running.
if (import.meta.main === undefined) throw new Error('Требуется Node.js 24.2+');
if (import.meta.main) try {
  const result = run(process.argv.slice(2));
  console.log(result ? JSON.stringify(result) : 'OK');
} catch (e) {
  // Never echo parser exceptions, OS paths, payloads, private keys or secret snippets.
  const reason = e.constructor === Error && !e.code ? e.message : 'Ошибка формата, ключа или файловой операции';
  console.error('Выпуск заблокирован. ' + reason);
  process.exitCode = 1;
}
