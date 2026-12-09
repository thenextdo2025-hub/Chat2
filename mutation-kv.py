# Mutation check against the KV v1.1.1 implementation (class L). Each mutation is applied to ONE source file, the mapped test file(s)
# are run, and the file is restored byte-for-byte. KILLED = at least one test failed. SURVIVED = all passed (a coverage gap or equivalent mutant).
import subprocess, json, sys, shutil, time
M = [
 ('kv.put-no-readback','src/db/kv.ts',"if (r.value !== null && (await sha256Hex(r.value)) === sha) return;","return;",'kv'),
 ('kv.put-wrong-integrity-record','src/db/kv.ts',"metadata: { sha256: sha, bytes, v: 1 } satisfies Meta","metadata: { sha256: 'x'.repeat(64), bytes, v: 1 } satisfies Meta",'kv'),
 ('kv.get-no-missing-metadata-refusal','src/db/kv.ts',"if (!r.metadata?.sha256) throw new KernelError(","if (false) throw new KernelError(",'kv'),
 ('kv.getVerified-accepts-any-hash','src/db/kv.ts',"=== expectedSha256) return r.value;","!== '') return r.value;",'kv'),
 ('kv.delete-no-confirmation','src/db/kv.ts',"if ((await read(key)).value === null) return;","return;",'kv'),
 ('kv.no-size-limit','src/db/kv.ts',"if (bytes > KV_MAX_VALUE_BYTES)","if (false)",'kv'),
 ('restore.no-empty-target-check','src/kernel/backup.ts',"if ((await st.list('')).length > 0)","if (false)",'kv'),
 ('restore.no-finally-guard','src/kernel/backup.ts',"finally { if (suspended) await db.run(consentTrigger); }","finally { }",'kv'),
 ('restore.trigger-never-recreated','src/kernel/backup.ts',"if (t === 'event') { await db.run(consentTrigger); suspended = false; }","if (t === 'event') { suspended = false; }",'kv'),
 ('restore.no-reliance-check','src/kernel/backup.ts',"bad.length === 0, bad.length ?","true, bad.length ?",'gate1'),
 ('restore.fetchVerified-ok-always','src/kernel/backup.ts',"ok: (await sha256Hex(text)) === sha }","ok: true }",'kv'),
 ('M1.genesis-skips-schema-assertion','src/kernel/genesis.ts',"const schema = await assertCanonicalSchema(ctx.db);","const schema = { tables: 7, views: 1, triggers: 24 };",'gate1'),
 ('M2.mismatch-allowed','src/kernel/environment.ts',"if (g !== runtime) throw","if (false) throw",'gate1'),
 ('M2.binding-not-called','src/worker/common.ts',"await assertEnvironmentBound(ctx.db, ctx.environment, opts);","",'gate1'),
 ('M3.payment-confirm-open','src/kernel/authority.ts',"if (d.kind === 'payment.confirm') throw","if (false) throw",'gate1'),
 ('M4.erase-skips-vault-delete','src/kernel/consent.ts',"await ctx.vault.delete(key); deleted.push(key);","deleted.push(key);",'gate1'),
 ('M5.jwt-audience-unchecked','src/worker/access.ts',"if (!auds.includes(cfg.aud)) throw","if (false) throw",'gate1'),
 ('M5.jwt-expiry-unchecked','src/worker/access.ts',"|| claims.exp <= t)","|| false)",'gate1'),
 ('M5.jwt-signature-unchecked','src/worker/access.ts',"if (!ok) throw","if (false) throw",'gate1'),
 ('M5.jwt-issuer-unchecked','src/worker/access.ts',"if (claims.iss !== `https://${cfg.team}`) throw","if (false) throw",'gate1'),
]
tests = {'kv':['tests/kv.test.ts'], 'gate1':['tests/gate1.test.ts']}
out = []
for name, f, old, new, tk in M:
    src = open(f).read()
    if src.count(old) != 1: out.append({'mutation':name,'result':'INVALID (anchor count %d)' % src.count(old)}); print(out[-1], flush=True); continue
    open(f,'w').write(src.replace(old,new)); t0=time.time()
    try:
        r = subprocess.run(['node','--test','--test-concurrency=1','--test-timeout=60000']+tests[tk], capture_output=True, text=True, timeout=420)
        fails = [l for l in r.stdout.split('\n') if l.startswith('not ok') and 'tests/' not in l]
        res = 'KILLED' if r.returncode != 0 else 'SURVIVED'
        if r.returncode != 0 and not fails: res = 'KILLED (suite-level failure only)'
    except subprocess.TimeoutExpired: res, fails = 'KILLED (timeout)', []
    finally: open(f,'w').write(src)
    out.append({'mutation':name,'file':f,'tests':tests[tk],'result':res,'failing_tests':[x[:110] for x in fails][:3],'secs':round(time.time()-t0)}); print(out[-1], flush=True)
json.dump(out, open('evidence/L/mutation-kv.json','w'), indent=1)
print('SUMMARY', sum(1 for o in out if o['result'].startswith('KILLED')), 'killed of', len(out), '| survived:', [o['mutation'] for o in out if o['result']=='SURVIVED'], '| invalid:', [o['mutation'] for o in out if o['result'].startswith('INVALID')])
