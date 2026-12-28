#!/usr/bin/env node
// Untrusted developer-side diagnostics only. No signing, policy or approvals.
import { join } from 'node:path';
import { check, parse, small } from './authority.mjs';
import { preflight } from './filesystem.mjs';
import { inspectTree, names } from './installation.mjs';
import { manifest, MiB } from './metadata.mjs';
import { inspectPackage } from './package.mjs';

try {
  const [packed,install,channel] = process.argv.slice(2);
  check(process.argv.length === 5 && channel,'args');
  preflight([[packed,true],[install,true]]);
  const m = manifest(small(join(packed,'manifest.json'),8*MiB),channel);
  names(packed,['manifest.json',m.package.fileName]);
  const { pair } = parse(small(join(install,'current.json'),1024));
  const results = new Map();
  function report(finding,hard) {
    const id = JSON.stringify(finding);
    if (!results.has(id)) console.log(JSON.stringify({ hard,finding }));
    results.set(id,hard);
  }
  inspectPackage(join(packed,m.package.fileName),m,report);
  const files = inspectTree(install,pair.slice(5),m,report);
  const blocked = [...results.values()].filter(Boolean).length;
  console.log(JSON.stringify({ files: files.length, packaged: m.files.length, blocked, review: results.size-blocked }));
  if (results.size) process.exitCode = 1;
} catch (e) {
  console.error('Incomplete audit',e.constructor === Error && !e.code ? e.message : 'invalid input');
  process.exitCode = 2;
}
