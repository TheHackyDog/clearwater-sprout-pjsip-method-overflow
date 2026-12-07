# Clearwater sprout — global-buffer-overflow READ in bundled pjsip (`pjsip_method_init_np`)

Out-of-bounds Read vulnerability in Clearwater sprout. This issue affects Clearwater sprout: all versions.

## Summary

Clearwater sprout bundles a Metaswitch fork of pjsip (`pjsip-upstream`,
2.1.0-svn) as its SIP parser. `pjsip_method_init_np()`
(`pjsip/src/pjsip/sip_msg.c:261` in the bundle) compares the incoming
request method against the static method-name literals using the
**attacker-controlled input length**:

```c
if (pj_memcmp(str->ptr, method_names[i]->ptr, str->slen)==0 || ...
```

Any request method longer than the literal it is compared with reads past
that literal. A fully standards-compliant `OPTIONS` request (7 bytes)
over-reads the 4-byte `"ACK"` literal by 3 bytes — AddressSanitizer
reports `global-buffer-overflow` and aborts the whole sprout process.
In a non-instrumented build the same out-of-bounds read is undefined
behavior (bounded read of adjacent globals; no write).

## Impact

Deterministic, unauthenticated remote denial of service of the SIP edge
node: a single `OPTIONS` request (over TCP or UDP, before any
authentication — the request-line parse precedes auth) aborts the whole
sprout process. Reproduced 2/2 on fresh deployments; the `INFO` control
request is always answered (`403 Forbidden`), proving the crash is
specific to the over-long method. Availability impact only.

## Affected

- **Clearwater sprout: all versions.** The archived bundle ships the same
  pjsip-upstream 2.1.0-svn fork throughout; the vulnerable comparison is
  present in the archived source.
- Upstream pjproject fixed the bug on 2016-10-07 (commits
  `668b97f` r5450 + `ca33970` r5451 — comparing the two `pj_str_t`
  structs with `sizeof(pj_str_t)` instead of the input length). **No CVE
  was ever assigned** for this fix.

## Fix status

- The Metaswitch bundle never imported the upstream fix.
- The project is archived (Metaswitch/sprout, archived 2020; last sprout
  commit 2018). No vendor fix will be published; upgrading to a supported
  SIP platform is the only remediation.
- This advisory exists to give CVE consumers a record for the archived
  bundle; it is not a new pjproject finding.

## Reproduce

```
python3 poc.py control -H <host> -p <port>   # INFO  -> daemon must reply
python3 poc.py probe   -H <host> -p <port>   # OPTIONS -> daemon must die
python3 poc.py both    -H <host> -p <port>
```

Default port 5052 (sprout's untrusted P-CSCF SIP port). `poc.py` is
stdlib-only (Python 3).

## References

- Product: https://github.com/Metaswitch/sprout (archived)
- Bundled SIP stack: https://github.com/Metaswitch/pjsip-upstream (archived)
- Upstream fixes:
  - https://github.com/pjsip/pjproject/commit/668b97ff1577ad145bcec99fdf8cc388831a8ec3 (r5450)
  - https://github.com/pjsip/pjproject/commit/ca33970d3a891e2a209b3ef8a810555a04e05666 (r5451)

## Credit

TheHackyDog (https://github.com/TheHackyDog)
