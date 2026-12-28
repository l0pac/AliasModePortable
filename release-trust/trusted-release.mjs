#!/usr/bin/env node
// Offline entry point. Install only the pinned production .mjs files on the trusted host.
import { createPrivateKey } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { afterSigning, attestationDomain, authenticate, beforeSigning, bytes, check, detached, installDomain,
  manifestDomain, parse, policy, revocationDomain, sha, small, subject } from './authority.mjs';
import { decisions } from './cleanliness.mjs';
import { preflight, copyChecked, physical, stage, writeNew } from './filesystem.mjs';
import { installation, names } from './installation.mjs';
import { allowed, manifest, MiB, revocations, upgrade } from './metadata.mjs';
import { inspectPackage } from './package.mjs';

const manifestName = 'manifest.json', inventoryName = 'installation.json', listName = 'revocations.json';
const file = (path, data) => ({ path, size: data.length, sha256: sha(data) });
const sorted = files => [...files].sort((a,b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
const key = path => createPrivateKey(small(physical(path,false), 16384));
const signature = (dir, name) => small(join(dir,name + '.sig'),1024);
const packageFile = m => ({ path: m.package.fileName, size: m.package.size, sha256: m.package.sha256 });

function previous(p, trust, list, next) {
  check(p.previous !== null, 'Непубличный тестовый предшественник нельзя выдать в ленту');
  const dir = physical(join(trust,'previous'));
  const raw = small(join(dir,manifestName), 8 * MiB);
  check(sha(raw) === p.previous.manifestSha256, 'Подмена предшественника');
  const sig = signature(dir,manifestName);
  authenticate(manifestDomain,raw,sig,p.keys.release);
  const old = manifest(raw,p.channel);
  names(dir,[manifestName, manifestName + '.sig', old.package.fileName]);
  allowed(old,list);
  upgrade(old,next);
  inspectPackage(join(dir,old.package.fileName),old);
  return sorted([file(manifestName,raw), file(manifestName + '.sig',sig), packageFile(old)]);
}

function inspect(p, dir, trust, signed) {
  const metadata = signed ? dir : trust;
  const raw = small(join(dir,manifestName), 8 * MiB);
  check(sha(raw) === p.manifestSha256, 'Манифест не закреплен');
  const m = manifest(raw,p.channel);
  check(m.gitRevision === p.revision, 'Чужой SHA ревизии');
  const inv = small(join(metadata,inventoryName),64 * MiB);
  const rev = small(join(metadata,listName),256 * 1024);
  const revSig = signature(metadata,listName);
  authenticate(revocationDomain,rev,revSig,p.keys.revocation);
  const list = revocations(rev,p);
  allowed(m,list);
  const external = [[inventoryName,inv],[listName,rev],[listName + '.sig',revSig]];
  const signatures = [];
  if (signed) {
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
    writeNew(join(temp,manifestName + '.sig'), detached(manifestDomain,a.raw,p.keys.release,release));
    writeNew(join(temp,inventoryName + '.sig'), detached(installDomain,a.inv,p.keys.release,release));
    const frozen = inspect(p,temp,trust,true);
    check(bytes(a.unsigned).equals(bytes(frozen.unsigned)), 'Изменены подписанные файлы');
  });
}

function feed(p, dir, output, a) {
  const feedNames = [manifestName,manifestName + '.sig',listName,listName + '.sig',a.m.package.fileName];
  const files = a.frozen.filter(f => feedNames.includes(f.path));
  stage(output,temp => {
    copyChecked(dir,temp,files);
    names(temp,feedNames);
    for (const f of files) {
      if (f.path === a.m.package.fileName) inspectPackage(join(temp,f.path),a.m,decisions(p.decisions).report);
      else check(sha(small(join(temp,f.path),8 * MiB)) === f.sha256, 'Изменена лента');
    }
  });
}

const arity = new Map([
  ['sign-revocations',1], ['attest',3], ['inspect',1], ['sign',4],
  ['inspect-signed',2], ['verify',2], ['verify-install',3], ['prepare-feed',3],
]);

function run([cmd, trustDir, pin, ...args]) {
  check(arity.get(cmd) === args.length && trustDir && pin, 'Команды и параметры см. в README.md');
  const trust = resolve(trustDir);
  const output = (cmd === 'sign' || cmd === 'prepare-feed') ? resolve(args.at(-1)) : null;
  const inputs = [[trust,true]];
  if (cmd === 'sign-revocations') inputs.push([args[0],false]);
  else if (cmd === 'attest') inputs.push([dirname(args[1]),true],[args[2],false]);
  else {
    inputs.push([args[0],true]);
    if (args[1]) inputs.push([args[1],true]);
    if (cmd === 'sign' || cmd === 'verify-install') inputs.push([args[2],cmd === 'verify-install']);
  }
  preflight(inputs,output);
  const p = policy(small(join(trust,'policy.json')),pin);
  if (cmd === 'sign-revocations') {
    const raw = small(join(trust,listName),256 * 1024);
    revocations(raw,p);
    writeNew(join(trust,listName + '.sig'),detached(revocationDomain,raw,p.keys.revocation,key(args[0])));
    return;
  }
  if (cmd === 'attest') {
    const [role,path,pem] = args;
    check(['provenance','build','review','owner','matrix'].includes(role), 'Неверная роль');
    const raw = small(physical(path,false));
    const a = parse(raw);
    check(a.schema === 1 && a.role === role && a.subject.policySha256 === pin && a.subject.revision === p.revision,
      'Чужая роль или политика');
    writeNew(path + '.sig',detached(attestationDomain(role),raw,p.keys[role],key(pem)));
    return;
  }

  const dir = physical(args[0]);
  const evidence = args[1] && physical(args[1]);
  if (cmd === 'inspect') {
    const a = inspect(p,dir,trust,false);
    return subject(p,a.unsigned);
  }
  if (cmd === 'sign') {
    return signBundle(p,trust,dir,evidence,args[2],output);
  }

  const a = inspect(p,dir,trust,true);
  beforeSigning(p,evidence,a.unsigned);
  const old = previous(p,trust,a.list,a.m);
  const target = { ...subject(p,a.frozen), previousSha256: sha(bytes(old)) };
  if (cmd === 'inspect-signed') return target;
  afterSigning(p,evidence,a.frozen,old);
  if (cmd === 'verify-install') {
    const copy = physical(args[2]);
    installation(copy,a.inv,p,a.m,trust,decisions(p.decisions).report);
  }
  if (cmd === 'prepare-feed') feed(p,dir,output,a);
  return target;
}

try {
  const result = run(process.argv.slice(2));
  console.log(result ? JSON.stringify(result) : 'OK');
} catch (e) {
  // Never echo parser exceptions, OS paths, payloads, private keys or secret snippets.
  const reason = e.constructor === Error && !e.code ? e.message : 'Ошибка формата, ключа или файловой операции';
  console.error('Выпуск заблокирован. ' + reason);
  process.exitCode = 1;
}
