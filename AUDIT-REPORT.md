# Nomad Launcher — Independent Security Audit

**Target:** `johnforbeses/Nomad-Launcher-Fork` @ `0fd9eaa` (v1.0.5)
**Upstream:** `cyph3rpuNk-dev/Nomad-Launcher`
**Date:** 2026-07-27
**Question asked:** *Is this malware — a RAT, trojan, stealer, or backdoor?*

## Verdict

**No malware found. Not a RAT, not a trojan, not a stealer, not a backdoor.**

I found no malicious code, no hidden payload, no covert exfiltration channel, no
persistence mechanism, and no tampered binary. Every finding below is a
**design tradeoff or a bug**, not hostile behaviour.

Confidence: **high** for the source tree and the bundled binaries (examined
directly, byte level). **Medium** for the *published release `.exe` files* — the
GitHub release CDN was unreachable from my sandbox, so I could not hash the
shipped artifacts myself. See "What I could not verify" and Next Steps.

---

## 1. Scope and method

125 files, 42 commits (full history recovered — the clone arrived shallow),
~17,900 lines of Rust, 655 dependencies, 2 vendored Windows PE binaries.

What I actually ran, not just read:

| Check | Tooling | Result |
|---|---|---|
| Fork-vs-upstream diff | `git diff` all trees + all 6 tags | **Byte-identical** |
| Malware signatures | YARA, 1,198 rule files (Yara-Rules + Neo23x0 signature-base) | **0 malware families** |
| PE structure | `pefile` | No overlay, no TLS callbacks, no W+X, EP in `.text` |
| PE disassembly | `capstone` | Normal MSVC codegen |
| Import analysis | `pefile` | **No network, exec, or injection APIs** |
| Key authenticity | `pgpy` + public cross-check | Genuine Mozilla / Tor Project keys |
| Release key | keys.openpgp.org | **Independently published, matches repo** |
| Repo integrity | `git fsck` | Clean |
| Dependency origin | `Cargo.lock` | All 655 from crates.io, **zero git deps** |
| Secret/payload hunt | regex over all non-test source | **0 blobs in production code** |

---

## 2. The bundled binaries (`7z.exe`, `7z.dll`)

These are the only executables in the repo, so they got the hardest look.

```
7z.exe  564,736 B  sha256 e2ca3ec168ae9c0b4115cd4fe220145ea9b2dc4b6fc79d765e91f415b34d00de
7z.dll  1,907,712 B sha256 882063948d675ee41b5ae68db3e84879350ec81cf88d15b9babf2fa08e332863
```

Both are 7-Zip 24.09, compiled 2024-11-29 — which matches Igor Pavlov's actual
24.09 release date, confirmed against the official 24.09 source tree
(`MY_DATE "2024-11-29"`).

**The decisive evidence that these are clean:**

- **Import table has no attack surface.** Only `KERNEL32`, `USER32`, `ADVAPI32`,
  `OLEAUT32`, `msvcrt`. **No `ws2_32`, `wininet`, `winhttp`, `urlmon`** — a RAT
  or stealer cannot phone home without networking. No `CreateProcess`, no
  `WriteProcessMemory`, no `VirtualAllocEx`, no `CreateRemoteThread`, no
  `SetWindowsHookEx`, no `CryptUnprotectData`, no `GetAsyncKeyState`.
- **No dynamic-resolution escape hatch.** I searched the raw bytes for the
  *strings* of those APIs (the usual `LoadLibrary`+`GetProcAddress` dodge).
  Absent.
- **Exported API is an exact 1:1 match** with the official 24.09 source: 14
  exports, all accounted for in upstream `CPP/`. No extra export.
- **Structurally pristine:** zero overlay bytes, no TLS callback directory
  (a classic pre-`main` execution trick), no writable+executable section,
  entry point inside `.text`.
- **Strings cross-checked against official 24.09 source.** Nothing unexplained —
  remainder is compiler runtime, RTTI, and x86-64 opcode noise.
- Hashes appear in public sandbox records as ordinary 7-Zip 24.09.

The 4 YARA hits on these files are all benign and I confirmed each:
`escalate_priv` = `AdjustTokenPrivileges` (7-Zip restoring file ACLs),
`maldoc_OLE_file_magic_number` = its MSI/DOC archive parser,
`VM_Generic_Detection` = generic string noise.

**Caveat, stated honestly:** both PEs are **unsigned** (no Authenticode), and my
sandbox could not reach 7-zip.org or the GitHub release CDN, so I could not do
the final byte-for-byte diff against an upstream-downloaded copy. Everything
*derivable from the bytes themselves* says genuine. The one-command fix is in
Next Steps.

---

## 3. Security posture — this is unusually well-built

I want to be clear that this is not "merely not-malware." The engineering is
better than most commercial software I review:

- **Fail-closed verification.** `updater::verify_package` tracks whether a
  crypto check *actually ran*, and refuses to extract if neither a GPG signature
  nor a hash was verified. This is the correct and frequently-missed design.
- **Genuine pinned keys** — verified fingerprints:
  - Mozilla: `14F26682D0916CDD81E37B6D61B7B526D98F0353` ✅ real
  - Tor Project (Mullvad): `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290` ✅ real
- **Release key `4F90CF11723DC3A2E7198331FEF981E909EF44ED` is independently
  published on keys.openpgp.org and byte-matches the repo copy** — so the repo
  copy isn't self-attesting.
- **No persistence.** `HKCU` only, never `HKLM`. No `Run` key, no `Winlogon`, no
  scheduled task, no service. Registration is tracked in a sidecar so
  unregistration removes *exactly* what was written, guarded by an
  owned-prefix allowlist.
- **Installers are never executed** — NSIS packages are unpacked *as archives*,
  which is why 7-Zip is bundled at all.
- **Defensive Windows hardening:** `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`,
  `/DEPENDENTLOADFLAG:0x800`, Control Flow Guard, absolute `explorer.exe` path
  (anti-CWE-426), unpredictable 7-Zip staging dir via OS-seeded RNG (anti-CWE-377/427).
- **Extraction is hostile-input aware:** path traversal + drive-prefix rejection,
  8 GiB decompression budget (zip bombs), 1 GiB download cap.
- **HTTPS→HTTP redirect downgrades refused** in all HTTP clients.
- **Cache-poisoning defence:** cached download URLs are checked against a host
  allowlist, so a tampered local cache file can't redirect a download.
- **CI is genuinely hardened:** `permissions: {}` default-deny, every action
  SHA-pinned, cargo cache deliberately disabled on release builds to prevent
  cache poisoning, SLSA build-provenance attestation, Scorecard + zizmor.
- All 655 deps from crates.io; **no git dependencies** (a common backdoor vector).
- **Honest threat model.** `SECURITY.md` explicitly says it does *not* defend
  against forensic examination, a compromised host, or provide network
  anonymity, and openly discloses a lost signing key. Malware does not
  volunteer its own limitations.

---

## 4. Real findings (bugs and tradeoffs, not malice)

### H-1 — Trace scrub deletes non-Nomad browser profiles (data loss)
`scrub_chromium_runtime_dirs` unconditionally deletes `%LOCALAPPDATA%\Chromium`
and `%LOCALAPPDATA%\imput\Helium`; the Gecko equivalent deletes brand dirs under
`%LOCALAPPDATA%`/`%PROGRAMDATA%`. If you *also* run a normally-installed Helium
or Chromium, **Nomad deletes that separate install's profile on exit.**

This is the root cause of upstream **issue #34** (your Google logins vanishing)
and is documented in-code as an "accepted tradeoff." v1.0.5 (`686308f`) mitigates
the common trigger by rerouting link clicks back through the launcher, but the
underlying wholesale delete remains. **Directly relevant to your daily-driver plan.**

### H-2 — Automatic registry write outside explicit opt-in
`repair_self_registration()` runs on **every launch** and rewrites `HKCU` URL/HTML
handler commands. The confinement is correct — it only touches commands whose exe
resolves *strictly inside this launcher's own install dir*, and `path_is_under`
properly rejects siblings and prefix-collisions (`Browser` vs `BrowserEvil`) — but
it contradicts the project's own stated rule that registry writes only happen via
`--register-default`. Documented in SPEC §10; still worth knowing.

### M-1 — Helium and LibreWolf have no signature verification
`core/keys/helium.asc` is **0 bytes**. LibreWolf's `public_key()` returns `None`.
For **both of your intended daily drivers**, the only integrity control is
SHA-256 taken from the *same distribution channel* as the download (GitHub's
asset digest / `sha256sums.txt`). That's a TLS-plus-hash trust model, not
publisher-key pinning. Upstream discloses this accurately. It's an upstream
limitation (neither project publishes a usable signing key), not a Nomad defect —
but it means a compromise of GitHub/`dl.librewolf.net` would not be caught.

### M-2 — LibreWolf hash is soft-fail
If `sha256sums.txt` fails to download, `sha256` becomes `None`. The fail-closed
check in `verify_package` still aborts the install (good), but the failure mode
is a fetch error rather than an explicit integrity refusal.

### L-1 — Unsigned launcher binaries
Deliberate (`SECURITY.md`): GPG-signed manifest is the anchor instead of
Authenticode. Practical cost: SmartScreen warnings on every release.

### L-2 — Unsigned commits and prior key loss
No commit is GPG-signed (`%G? = N`). Access to the pre-v1.0.2 key was lost in
July 2026 (disclosed). Two author identities appear — `Sam <llmplayerx@gmail.com>`
and `CXLVII <mriwatani@disroot.org>` — consistent with one maintainer across two
machines/identities; the timelines interleave cleanly and PRs merge under the
owner account. No anomaly, but worth noting for a solo, 3-star, ~5-month-old
project.

### L-3 — Won't run in VMs without 3D acceleration
Needs OpenGL 2.0 (upstream issue #27). Fixed to show a real error in v1.0.1+.

---

## 5. What I could not verify

Sandbox egress was filtered (7-zip.org, release CDNs, rustup, crates.io, apt all blocked):

1. **The published release `.exe` files** — could not download, so could not hash
   them or verify the SLSA attestation. *My clean verdict covers the source and
   the bundled 7-Zip, not the prebuilt artifacts you'd download.*
2. **Byte-for-byte 7-Zip diff** against an upstream-fetched 24.09.
3. **Compile + test run** — no Rust toolchain available, so the suite could not
   be executed (the tests themselves read as thorough and adversarial).

---

## 6. Next steps

### Before daily-driving — do these three (10 minutes)

**1. Verify the release you actually download** (closes gap #1 and #2):
```powershell
# Import the key and CROSS-CHECK it against the keyserver, not just the repo
gpg --keyserver keys.openpgp.org --recv-keys 4F90CF11723DC3A2E7198331FEF981E909EF44ED
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing

# Prove the exe was built by CI from this source (SLSA provenance)
gh attestation verify Nomad-Helium.exe --repo cyph3rpuNk-dev/Nomad-Launcher
```
That last command is the strongest control available and it cryptographically
closes my biggest gap. If it passes, the binary provably came from the source I audited.

**2. Confirm the bundled 7-Zip yourself:**
```powershell
# Download 7z2409-extra.7z from 7-zip.org, then compare:
# 7z.exe -> e2ca3ec168ae9c0b4115cd4fe220145ea9b2dc4b6fc79d765e91f415b34d00de
# 7z.dll -> 882063948d675ee41b5ae68db3e84879350ec81cf88d15b9babf2fa08e332863
```

**3. Protect yourself from H-1 (the real risk to you).** If you also run a
regular Helium/Chromium install, back up `%LOCALAPPDATA%\imput\Helium` and
`%LOCALAPPDATA%\Chromium` first, and set Nomad as default **via the launcher's
`--register-default`**, never via Helium's own "Make default" button.

### Diverging paths — pick based on your risk appetite

- **Path A — Use it (reasonable).** Nothing I found suggests hostility, and the
  security engineering is above average. Do the three steps above. Pin to a
  verified release rather than auto-updating blindly.
- **Path B — Build from source.** You have my byte-level assurance on this exact
  tree. `cargo build --release --workspace` on your own machine removes all
  trust in the prebuilt artifacts.
- **Path C — Harden the fork.** Since you own this fork, the highest-value
  patches are: make H-1 opt-in (`scrub_chromium_runtime_dirs` behind a config
  flag, defaulting off) and make H-2 opt-in. I can write those.
- **Path D — Re-audit on each upgrade.** The repo is young, solo-maintained, and
  moving fast. Today's clean bill applies to `0fd9eaa`, not to future commits.

### Worth reporting upstream
Issue #38 (your open one) is likely a *second* instance of the same scrub
behaviour as H-1 — extensions living in the host profile dir get removed when
hardening is toggled. Worth linking #38 to #34 in that report.

---

## Bottom line

I went looking for a RAT and found a privacy tool with unusually careful
security engineering, one genuinely dangerous *feature* (H-1, the trace scrub
eating unrelated browser profiles), and honest documentation of its own
weaknesses. Your fork is byte-identical to upstream — you introduced nothing and
nothing was slipped in.

The thing that should actually concern you as a daily driver isn't malware —
it's **H-1 deleting profile data you care about**, which is exactly the symptom
you already hit in issue #34.
