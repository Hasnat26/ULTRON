# Script SHA-256 table (computed 2026-12-19 with Get-FileHash, LF working tree)

Moved out of `docs/STATUS.md` (line limit). Column "Old table" shows whether the previous STATUS table had the same hash. Run column = what the old STATUS table said, or UNVERIFIED if no old row.

| Script | SHA-256 | Old table | Run |
|---|---|---|---|
| scripts\check-engine-acls.ps1 | B5ADA59F72CFB0D7B5467670F5F9C511D400AED3D816086179DD2F304FE23626 | match | yes (read-only) |
| scripts\checks\scan-c-user-writable.ps1 | 9668891E438B012AB8F7F47EE49ABDB45D5FB1574F63636B6245ADEB15D8E26D | match | yes (read-only) |
| scripts\checks\scan-explicit-broad-write-acl.ps1 | 02FFC9E60EBC70C21B6B7BB367F107F7DF88DB48C05ECB27C89164EB82C576D8 | match | yes (read-only) |
| scripts\close-folder-windows.ps1 | C9561341DE178DE2CDE4C6A966EF0487B6CB4F822C516286A55ECAC0EF6024B5 | no row | UNVERIFIED (not in the old table) |
| scripts\kill-copy-apply.ps1 | 42DD52638B6CAC503270AAD43984193FCAB23394AEDDC5BE675BF7DA135D6BBE | no row | yes (DL-074 apply PASS; hash then UNVERIFIED) |
| scripts\kill-copy-rollback.ps1 | 0C47E179FA194F749E7C402147D78DB73AA0E29FA7B696EFAFC8ED0BC1CBAADB | no row | no |
| scripts\kill-copy-verify.ps1 | D658CE8DCC3E9C9944A6BE43743ED3988A014756F051B8F541F360BFAFC13FFE | no row | yes (DL-074 verify 8/0/1; hash then UNVERIFIED) |
| scripts\kill-task-harden.ps1 | E1451679A26A5B9101B3A369ADD30A3752C154E37156F69A0CD37967AEE52A41 | match | yes (owner run 2026-12-12; the 2026-12-17 probe PASS confirms the hardened SD); test30 |
| scripts\kill-task-probe.ps1 | 3DEC51BA1821B8BEEDD94BFD6771116CC1546457228622E1AA82AA63A1D86976 | match | yes (real run, stamp 20261217-164835: PASS; /disable exit 1 Access denied, XML/SD/Enabled unchanged, task Ready afterwards); test30 |
| scripts\kill-task-run-proof.ps1 | 7455D0B8FE032123F1A27EED59074AA5EE1CAB151CB6E2F3597B8736A5CB0239 | match | **no** (test31 52/0 offline only) |
| scripts\kill.ps1 | B028940066B373C57DC6EB66E8111C47534DBCBB6FFE9F0CB4BEA47974E3E113 | match | **no** (hash changed 2026-12-11: LOG WRITE FAILED marker in KILL; part A ran with the older 5875116D...) |
| scripts\llm-key-set.ps1 | C1F1FCAA459588061EC106ACCA3A2E9DA44BDA852FF6723A4E2E59989CE9972D | no row | UNVERIFIED (not in the old table) |
| scripts\llm-key.ps1 | 810777DF8C240255A74F75DF8CBA149D5A38B2D53BD28B55E89689E7F0AD0FC1 | no row | UNVERIFIED (not in the old table) |
| scripts\m2-real-call.ps1 | 7A280035680BD7F7C319EFDDC48DF68C330925C1D3AB1D0B17A592FC3E8547C7 | no row | UNVERIFIED (not in the old table) |
| scripts\m4-demo.ps1 | A9493C263245C6F838CBD4B3D3E92D9FF831BA7B7DC32813A4DACA436EF56762 | no row | UNVERIFIED (not in the old table) |
| scripts\memory-acl-apply.ps1 | B8E71FF2282D31F033B805742327785E8E8B7EB781E7CFD0F4C69E232E9DE14F | no row | yes: owner run 20261219-113524, `MEMORY ACL RESULT: PASS` (transcript read; the hash then used is UNVERIFIED to equal this one) |
| scripts\memory-acl-rollback.ps1 | BD2F670B792F4AE27195B3F8EACDC88AF15C408DEF5041B2102D479D23DD303B | no row | no |
| scripts\memory-console.ps1 | 65C8FD9178B2F7969CF5B8F51282F85653DC2DE4451FCE044E840319FBBF8ED3 | no row | no (offline tests only; rewritten 2026-12-19 for charter v1.4: delete/restore/purge) |
| scripts\reset-engine-acls.ps1 | A51A897C393843149A0A2852ED6B31ABDDB3940188DF855D01B4CA2A52AA8F80 | match | yes |
| scripts\run-ultron.ps1 | 3C335CBC2F9A6B972A87616A1CC1D60959215FAB618C3F87104C7EAF80C5CD76 | no row | UNVERIFIED (not in the old table) |
| scripts\s1-firewall.ps1 | 284BE0DD273EE302AEB136808338B531127665EAC80B071BF0359A15B5824955 | no row | no (deliberately not run, owner: security is second stage) |
| scripts\s1-owner-proof.ps1 | 691B3AEDBC4FF688C0D7BEA8F1DE62A9DC4BEEF05A3F42F99A85E6A0185FC19C | no row | UNVERIFIED (not in the old table) |
| scripts\s4-acl-probe-verify.ps1 | 2FA34A254EC8A528C79A2840BC3173FD68A0454372FD9C1D98D93AA138D6231E | **MISMATCH** (old 24727886..) | **no** (test24 124/0 incl. a real run of the probe code against a fixture) |
| scripts\s4-acls.ps1 | DA67544C7866B10D85FDA4A87BFAB4DBC81A39862927CF2327325775632161F8 | match | yes (run 163236; rollback -Stamp 20261209-163236) |
| scripts\s4-audit-append-probe.ps1 | 013672BA0C313D17EA537B04E7B41E8B5E06208B8A3625B35CD60C85D1EFF014 | match | yes (run 162635: NATIVE-APPEND-ONLY; old 0E32E846 ran 161839: NORESULT = script defect) |
| scripts\s4-kill-e2e.ps1 | B546F3293C1281DB3F29A15D2D6FCA33A0244A7041A5B6737DEDC051BE9B3170 | **MISMATCH** (old C3B93102..) | **no** (test25 103/0 incl. the real runner in broker test mode) |
| scripts\s4-rollback.ps1 | 5CAFA0C0C9BCF188CEF87DEA1374BE1F837DD388A91CAF5380C99EDB0CF99D1E | match | no |
| scripts\s4-verify.ps1 | 40A5C69068EDBD0275B6930F5A777CE500B12D9D20E029A16065C7DDBA07FF88 | match | yes (run 165713: all PASS; old 69689BF7 ran 163331: partial, Part B launch failed) |
| scripts\s5-harden-spike.ps1 | 5CB8890F1407C6BD453669A7517E16C2544F8EADC03A549B294DFFC0C17A6B6F | no row | UNVERIFIED (not in the old table) |
| scripts\s5-ipc-owner-kill.ps1 | F2D1B7375DDF66870ED43B1D339E1FF448C94C878CD3EE20AF77DF3599048CF6 | match | partly (the 2026-12-12 10:34 kill of S5.6 ran the previous 025F8A5B1C422D45582BA63E4BF820022280A3F47261C666B02220BA6E65006A; this version only in offline tests) |
| scripts\s5-ipc-verify.ps1 | EC02E980F853EF33D4258DBCFDBCEDB9B91A65F561E8F3B1F7470B08DE49A33C | match | **no** (test mode negative control only) |
| scripts\s5-pipe-spike.ps1 | 539C1B2B3CF5FBD399BDA0462DF4F0C365AE630FB1F602C0D1B70CD31ECFF5A1 | match | **no** (test20 142/0, incl. a real server/client run as hasna without -Credential) |
| scripts\s5-sidfile-rollback.ps1 | 0252D92790DCBC70E898F2F7912C5E8281394232B83FD1B9F1B1F273D44EE29E | match | no |
| scripts\s5-sidfile.ps1 | 26BD024244672B8EB7857FB9099E0CCBA53C58580A9B10A9424820B2DCBD8919 | match | **no** (test22 233/0) |
| scripts\s5-state-apply.ps1 | A214E39EEFDD5BD09BBF8432EC0E9030F3BB78D144FE0D7204F802807C4FAB09 | match | **no** (test26 282/0) |
| scripts\s5-state-rollback.ps1 | 6DAF858D030569AACD2786675E32D3E5E36807C0F1C9811C8A1B9CBAE4B0E55B | match | no |
| scripts\s5-state-verify.ps1 | 71280EC97D8586B75D8B41160D399B68FE09FC274E9337DE8298608F185E071A | match | **no** (test26 282/0 incl. a real phase B in broker test mode) |
| scripts\s56-batch-apply.ps1 | B70A2A36BD506DB8A56D4C4D791133E39127D5A54909AFF0C85F9EE436B31426 | match | yes (passes, DL-077..079) |
| scripts\s56-batch-rollback.ps1 | BB13E0AA857B2A0A5AD4B3C043F49869AE1F78AE21D683497BA7E0191B6435E9 | match | no |
| scripts\s56-batch-verify.ps1 | 90B2D8484CC86E5632C206744B1518051E36216C37DA76516499AFB39DEC86C8 | match | yes (run 20261212-102145: 13 passed, 0 failed, 2 inconclusive V15/V15b) |
| scripts\s56-logon-diag.ps1 | 81338FC6A1060BF07CF8A0654AAD81958558D1F9302468ECEF96355477B297D5 | no row | UNVERIFIED (not in the old table) |
| scripts\s56-post-kill-check.ps1 | EFA4F377892585706CCE9465EC0728FD3F904CC4BC43AD1B3280E10D1EB47AB3 | match | yes (run 20261212-102145-at-20261212-104459: 3 passed, 0 failed, 1 info) |
| scripts\stage1-accounts-and-runtime.ps1 | D9A332B7DE6FBDA57D72D45BD2CF758E53B55E4E6AADA25714BF3DDD9810D314 | match | yes |
| scripts\stage1-rollback.ps1 | D9E24C6335E79DEC7AE3C5BC7119A60A9A62566DBF387E83018F7FE7F148CB3A | match | no |
| scripts\stage2-acls.ps1 | CE2419723E986BD18EF5F5BE36D8325AA66FBB0EA3F788D48AC20C9C552A932C | match | yes |
| scripts\stage2-rollback.ps1 | 5E3583F87587A0CFBC85F5AAF8C550E063A1EBACC070B9D9B64AA2AC1F89A410 | match | no |
| scripts\stage2-verify.ps1 | BD9F571B567A1849FA16D5B66D9DCBBC106BB7FFAEE65A0285E844A1CCD7BB28 | match | yes (run 020733) |
| scripts\stage2b-broker-deny.ps1 | E69AF03C95045D89701500CD633EAEE1C75433E947BF3C98E55529A2DB8743A0 | match | yes |
| scripts\stage2b-rollback.ps1 | 5B931934F7CE41D20D2397CADBA5AC30137CD2117C671C7985EFBEB309905BED | match | no |
| scripts\stage3a-firewall-apply.ps1 | F3BBD7B05A50E61D9499032B83EFFFADA2C6530CCDD671693531D61CE85B325C | match | yes (run 030939) |
| scripts\stage3a-firewall-rollback.ps1 | 0781F896E48876786EB78DAF858701700C9133E61FBA6478AA665B18D08589D2 | match | no |
| scripts\stage3a-firewall-verify.ps1 | A18F697A48AC334DC11C662D1D14CD7868152D41D6612113C108D24CD39B3E97 | match | yes (run 032730; previous 5489A0F4 ran 031219) |
| scripts\stage4-kill-apply.ps1 | 9EAA6539F191F2F8B458683546C485CD9EECDBFF21EED44F3376B09C36503AC9 | match | no |
| scripts\stage4-kill-rollback.ps1 | B09212D2BC919BAA83FAF824D22F11BD99AF4BC6DDD2D489783D43B76D2AAB29 | match | no |
| scripts\stage4-kill-task.ps1 | 65F579B0692A53B2F8B97D6DE4F92A123737189489A3172A99D5BC881517B7A6 | match | no |
| scripts\stage4-kill-verify.ps1 | 13D251058850545DCCBFE1D7F907A9D6A31AA7BB1B35E2D443D5EDE88625C437 | match | test23, test30 |
| scripts\stop-ultron.ps1 | 0699E3BFF78F86F59B7C549209FCFC5AA649B99D006ECEBF437ADFA187946964 | no row | UNVERIFIED (not in the old table) |
| scripts\stt-benchmark.ps1 | 04E27BA29022C98B3F3EC3F72342107C10C0793C74C6051B66F029A708E640A8 | no row | UNVERIFIED (not in the old table) |
| scripts\stt-record.ps1 | 72E6A6AE231B0371D4BDBA619B9166E824A93ACF1F993C800B99E14ED9D253DF | no row | UNVERIFIED (not in the old table) |
| scripts\todo-acl-apply.ps1 | 4081B1F6FBA19BC0F4DB06EF2C250577A734DB78719212C6C905EB0CDA3059AC | no row | NEW 2026-12-19 (Stage 1 S2, NOT RUN yet; raw CRLF hash 79332ABC...) |
| scripts\todo-acl-rollback.ps1 | CD6C78B09EE8907AFE065B8A13DBDFEB44633480A22066C5238B6267096C8BB4 | no row | NEW 2026-12-19 (Stage 1 S2, NOT RUN yet; raw CRLF hash C8CB436F...) |

Hashes are of the LF-normalised file (same rule as the old table). Three files are CRLF in the working tree, so a raw `Get-FileHash` differs from the table (not a content change; checked 2026-12-19 by hashing both ways): `memory-acl-apply.ps1` raw 1501F103..., `s1-owner-proof.ps1` raw ED33A6D4..., `stt-record.ps1` raw C67BCAC0.... The other 56 files give the same value both ways.
Mismatches this session: scripts\s4-acl-probe-verify.ps1, scripts\s4-kill-e2e.ps1. `s4-kill-e2e.ps1` stale row is known since DL-072; `stage4-kill-verify.ps1` had two old rows, the first (13D25105...) matches; `s4-acl-probe-verify.ps1` changed since the old row and I found no decision entry for it (UNVERIFIED cause).
