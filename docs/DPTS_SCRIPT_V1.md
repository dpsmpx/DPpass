# DPTest Script (DPTS/1) — v0.8.0-alpha1 foundation

This is an **actual, built-in interpreter**, not a general-purpose runtime or
a way to execute downloaded native code. It makes diagnostic permutations
user-editable without rebuilding an APK, provided the underlying protected
test adapter already supports the capability.

## Syntax

```text
dpts 1
name Compare the API and Google control
host youtubei.googleapis.com
learn observe
sni ips=2 attempts=3 timeout_ms=5000
tls versions=12,13 methods=plain compare_google=true ips=2 attempts=3 timeout_ms=5000
```

Exactly one public DNS `host`; DNS is prepared once through existing
certificate-verified fixed Google DoH using the original protected socket.
No raw IPv4, URL, path, port, cookie, account token, custom header, arbitrary
binary ClientHello or uploaded program is allowed in scripts.

Each operation is a **finite Cartesian product**. Comma-separated lists
cannot contain empty/duplicate/unknown items.

| Instruction | Existing engine capability | Example |
|---|---|---|
| `https` | TLS-verified GET using H1/H2 and actual public server identity | `https protocols=h1,h2 methods=plain,tlsrec-split ips=2 attempts=3 timeout_ms=5000` |
| `tls` | Force TLS 1.2 / 1.3, original SNI, verified cert | `tls versions=12,13 methods=plain ips=2 attempts=3 timeout_ms=5000` |
| `quic` | QUIC v1 TLS h3 handshake transport only | `quic methods=plain,fake-5 ips=2 attempts=3 timeout_ms=5000` |
| `sni` | Two fixed certificate-verified identities on same YouTube API IP | `sni ips=2 attempts=3 timeout_ms=5000` |
| `learn observe` | Export labelled, sanitized test results for review only | `learn observe` |

For the `tls` instruction, `compare_google=true` is only supported
for `youtubei.googleapis.com`, and only with `plain`. It pairs each
version with the existing exact-IP www.google.com certificate-verified control.

Supported physical TCP methods: `plain`, `split-1`, `split`,
`tlsrec-split`, `fake-3`, `fake-5`, `disorder`.
Supported QUIC methods: `plain`, `fake-3`, `fake-5`.
None is a claim of a successful API browse POST, thumbnail for every URL,
HTTP/3 GET, playable video or full censorship circumvention.

Bundled **editable scripts**: eight presets including API IPv4 H1/H2,
original seven-method scan, same-IP SNI, TLS1.2/1.3, public thumbnail,
homepage, QUIC handshake and Google baseline. The UI keeps the last edited
script as private local preferences (no results or IPs). Complete logs are
automatically copied to the clipboard, matching the existing test UX.

## Independent security gates

- Kotlin compiles the entire text **before** any probe; unknown statements,
  keys, TLS protocols, methods and parameters fail closed.
- Go independently checks fixed canonical target identifiers, public DNS
  names, public IPv4 filter, method/transport compatibility, 1..3 attempts,
  bounded TTL and valid index 0..7. Failures are not recorded as AUTO
  evidence: `siteSearchMayRecord` only accepts original trusted `http/quic`.
- Script budget is at most 64 protected diagnostic connections, 240 seconds
  **worst-case declared socket deadlines**, 1..8 public addresses and 1..3
  repeats per cell; native dial timeout is 1..15 sec.
- DNS cache is generation-bound to the same Xray instance and expires after
  five minutes. Android stops (and never labels partial results complete)
  when underlying network or serverless VPN profile changes.
- No script can call `site_apply`, modify routing/DNS, access files,
  read user traffic, spawn a shell, modify subscription servers or install
  models. System root, network namespaces, raw packets and NFQUEUE are
  not exposed through the Android UI.
- Only fixed public thumbnail/API paths from the built-in native target
  catalog are used; arbitrary GET/POST contents and private account data
  are **not** part of v1.

## Neural learning integration: intentionally staged

The existing live adaptive neural model only learns from its own
runtime downstream-flow evidence and has a separate protected weight
snapshot. **DPTS `learn observe` does not update weights**:
an isolated TLS handshake, HTTP 301/404 or bounded 256-byte JPEG prefix
is insufficient to teach the model that a strategy makes an authenticated
feed or video work. The report makes this explicit.

The next release will introduce a *shared* vetted evidence schema with
unique network/host/transport context, repeated independent 3/3 matched
controls and real downstream content validation, before an opt-in
`learn verified` can commit any sample. Script authors must not be able
to falsify outcome labels or turn one-off probes into neural rewards.
All changes to model weights require model-version checks and rollback.

## Strategy compatibility roadmap (not claimed implemented)

Relevant upstream source references:
- zapret2 `nfqws2` Lua hooks, fake, multisplit/multidisorder, TCP
  sequence overlap, md5sig, raw IPv4/IPv6 TTL and payload selectors;
- zapret classic: fake, fakedsplit, multisplit, disorder, seq overlap;
- ByeDPI: split offsets, disorder, fake and out-of-band options, TCP
  fast open, UDP fake count, fake offsets;
- ByeByeDPI: Android VpnService forwarding, selected proxy methods.

These are **not functionally identical** to the seven currently installed
Xray test outbounds. The following require native implementations, isolated
capability negotiation, integration tests, license review and Android
VpnService feasibility checks: arbitrary TCP sequence overlays, badseq,
md5sig, packet injection/NFQUEUE, HTTP out-of-band, TLS ClientHello
extension order/fingerprint mutation, synthetic QUIC Initial transformations,
TLS padding and customizable fakes. Missing capabilities must fail closed,
never silently be emulated or marked successful.

## Remaining gates

1. CI: Go native grammar, JVM parser, Android debug and optimized ARM64
   release, APK signature and versionCode.
2. On-device: paste a script, load each preset, verify correct DoH IP
   selection and automatic clipboard logs; cancel and network-switch
   while a run is executing; confirm no AUTO or model-weight changes.
3. Follow-up: migrate the legacy single-purpose diagnostic buttons
   *after* corresponding script presets show matching real-world results.
4. Implement the broader native strategy catalog and strictly controlled
   neural training in separate reviewed increments.

**This is an alpha foundation, not completion of the full upstream method
catalog or a guarantee that YouTube feed playback has been restored.**


## 0.8.1-dev: unified scripting user interface

The Settings menu is now **"Script Testing" / "Тестирование скриптами"**.
The screen contains only DPTS script controls: preset selector, Load,
script name/editor, Save, Run, Train neural, Stop, progress/status and the
selectable automatically copied report. No old one-off test buttons are
shown. Up to 30 named drafts are saved privately on-device and can be
loaded/edited again. No remote script fetching, arbitrary code execution
or user-submitted URL access is allowed.

Every former single-purpose diagnostics button was exposed as a **finite,
strictly allowlisted DPTS suite**:

```text
dpts 1
name Full original site search
host www.youtube.com
suite site_https
```

Accepted suites (one per script, cannot mix with a matrix):
`google_youtube`, `dns_compare`, `ip_matrix`, `h3_api`,
`site_https`, `site_quic`, `api_ipv4_sweep`,
`sni_control`, `tls_versions`. The corresponding original
procedures and auto-copied reports are preserved rather than silently
truncated to the smaller DPTS generic matrix. In addition to the
existing eight generic presets, nine migrated routine presets are
provided, totalling **17 built-in editable presets**. Suite commands
are intentionally fixed/bounded existing implementations: unlike the
generic `https` matrix, they cannot yet be arbitrarily recombined
with other steps in a single script.

### Opt-in neural training

The **Train neural model from completed script** action uses the local
STRATEGY model. Automatic initialization requires a confirmed absent
file. A damaged or unreadable file requires separate recovery.

- The five-minute eligibility window starts before DNS preparation.
  The editor source must still compile to the executed plan. A changed
  tunnel revision, network handle, native generation, clock rollback or
  expired window permanently retires the captured evidence. A new run
  is required even if the previous network returns. The report remains
  available for review.
- The user must have executed a complete generic DPTS/1 script with
  `learn observe`, with the same current network and no partial
  execution, and must explicitly press Train once.
- A stable training pair must be on the exact HTTPS
  `www.youtube.com` fixed public homepage, HTTP/1.1 or HTTP/2, with
  independently certificate-verified HTTP 200–299 and at least
  128 bounded response bytes, **3/3 attempts on each of two public IP
  indices** for one implemented TCP candidate. Baseline `plain` must
  time out after ClientHello without a reply in all three attempts per
  IP. Repeats must use the same HTTP protocol and matching timeouts.
  A control timeout must last at least the declared timeout and less
  than the five-minute lifetime of the prepared DNS set. Native timing
  includes setup and scheduling. A successful candidate must finish
  within the declared timeout. Inconsistent timing excludes the pair
  from training and increments `elapsed_invalid_pairs` in the report.
  The candidate must have one applied action with zero skips, and the
  control must have neither applied nor skipped actions.
  Both candidate and baseline must have an exactly matching, complete,
  unique step per attempt; duplicated/missing/misaligned observations
  invalidate learning.
- A genuine 3/3 success only proves the tested bounded HTML content,
  not YouTube API authenticated POST, live feed, CDN media or playback.
  No unsuccessful method is given a negative neural reward, since
  `clienthello_sent` + timeout does not determine cause.
- Kotlin independently checks the evidence. Native Go validates the
  finite strategy method set, network generation context and installed
  modern MLP, then applies a small positive logistic gradient
  (at most 0.02 per qualified method) only to the corresponding
  MOBILE/WIFI TCP contextual output head. It does **not** pin AUTO,
  override protective circuit breakers or modify routes.
- Weights are exported through the existing native dirty snapshot
  path and saved atomically with the model-seed guard; the native
  snapshot is acknowledged only after durable storage.
- A `0/32` transport-failure report for `youtubei.googleapis.com`,
  QUIC-only proofs, 301/404, content-invalid replies and one-off
  TLS successes are **ineligible**. The app informs the user instead
  of silently "training" on zero useful data.

**Device acceptance:** verify script loading/saving, screen transitions,
legacy suite reports, editor persistence, clipboard after full results,
Stop midway, network switch/reconnect, no AUTO changes, learning refusal
on the current API `0/32` report, and controlled training on a real
2-IP 3/3 matched HTML result. Keep PR draft until physical tests.

## 0.8.2 — additional native diagnostic profiles

DPTS accepts `split-2` (actual TCP split after two TLS bytes), `fake-2`, `fake-4`, `fake-8` (existing native decoy mechanism with distinct TTLs). The fake profiles also accept QUIC. These are Zapret2/ByeDPI-style local techniques, not imports of either upstream executable. Private protected test outbounds are generated for these explicit profiles, and the native DPTS validator independently accepts them. Legacy matrices, AUTO candidate dimensions and verified neural training allowlist remain unchanged. The new bounded preset compares the additional TCP profiles against plain; results do not promote AUTO. Full upstream integration is not yet implemented.

## Local HTTP self-test

`host example.com` and `suite local_http_hostcase` (with `learn off` or omitted) select the fixed local self-test. The host is a fixture label, never resolved. A plain and an HTTP Host field-name case request are checked over loopback for exact bytes, HTTP semantics and request-owned counters. No remote connections or TLS; the result is not learning evidence. `http-hostcase` is not a valid HTTPS/TLS/QUIC method in script matrices.

## Per-method matrix results

Generic DPTS reports now include an ordered summary grouped by phase, protocol and method. Each row uses the original planned denominator, and counts only observations matching the exact probe and prepared DNS set. TLS verification, transport reachability, bounded HTTP success and fixed-target content verification remain distinct. The median elapsed time (integer milliseconds, rounded down for an even sample) uses only verified transport replies; no reply is shown as `-`. This is elapsed probe time, not throughput or a recommendation to change AUTO. Cancelled and mismatched observations cannot inflate the verified counts. The plan validator also rebinds host, phase, protocol, index and attempt to the canonical native target before reporting or learning. Existing DPTS grammar, methods, and training thresholds are unchanged.

The same local HTTP suite also checks `http-hostows`: a same-length rewrite of existing optional whitespace immediately after the Host colon to horizontal tabs. The Host name, value, request framing and body remain unchanged. The suite now runs three fixed loopback cases (plain, field name case, leading OWS); neither rewrite is available in generic HTTPS or QUIC matrices, AUTO or learning.

## Local certificate-verified TLS self-test

`host example.com`, `suite local_tls` and `learn off` (or omitted) select a six-case loopback matrix: TLS 1.2 and TLS 1.3, each with plain, multisplit and tlsrec-split. Every case creates an ephemeral ECDSA certificate, trusts it only in the local client, verifies the fixed name and exact TLS version/ALPN, and exchanges fixed application bytes in both directions. The actual TCP adapter and currently selected planner are exercised for the two non-baseline methods. Only request-owned application counters are reported. No external DNS, sockets, global certificate changes, AUTO changes or training. The host is a fixture label. A successful result proves local TLS/application integrity, not actual TCP segmentation or remote reachability.

## Interrupted matrix reports

A matrix that stops after DNS preparation retains only the previously admitted rows, with planned denominators, missing-row counts and an explicit `RUN: interrupted; reason=...` marker. Supported reasons: user_stop, session_changed, budget_expired, execution_error, dns_preparation_failed. Every interrupted report is export-only, declares complete_evidence=false and cannot create a trainable completed run even if all rows arrived. Same-session interruption or explicit Stop automatically copies the partial report; stale-session results do not replace the clipboard. Leaving the screen or automatic cancellation does not export late results. If preparation never returned, the existing incomplete message is shown. Fixed suite presets retain their existing behavior.

The fixed local HTTP and TLS suites also retain partial reports, with explicit interruption reason, executed/planned count and missing count. They use one executor and one verifier, with no training eligibility in either complete or partial reports. Both suites use a bounded 5-second-per-case execution budget plus 5 seconds total overhead, never resolve external hosts, and do not copy stale-session results. The HTTP/TLS case lists and native endpoints are unchanged.

`host example.com`, `learn off`, `suite local_acceptance` runs twelve distinct local HTTP/TLS checks in one report: four HTTP cases (including composed Host), four TLS 1.2 and four TLS 1.3 cases (including the three-record chain). Each group has one plain control. The compiler and local runner declare 60 seconds of socket budget, with five seconds of scheduling margin in the runner. Per-group counts and overall ACCEPTANCE: PASS require complete successful results; missing, extra, interrupted or failed checks are NOT_VERIFIED. This is loopback integrity only, not physical network acceptance.

Android and the offline verifier check the elapsed times of sequential local probes. Each probe must start before the declared budget expires. The final probe must finish before the end of the additional five-second margin. The sum of reported probe times gives a lower bound on wall time. Android also checks the monotonic clock to include scheduling and JNI overhead. When supplying both a text report and a CSV, use the same run. The two sets of case durations must agree. Agreement alone cannot authenticate an archive.

Local HTTP/TLS acceptance reports include a BUILD line with the installed base APK SHA-256, split count, APK-contained ARM64 JNI SHA-256 (if unique), and version. Compare `base_apk_sha256` with `apk_sha256` and `apk_arm64_jni_sha256` with `jni_sha256` in NATIVE_CANDIDATE.txt for a single-APK installation. A split installation is explicitly labelled and its base digest is not a digest of the complete split set. Missing/ambiguous artifacts report unavailable, not a fabricated match. Hashing is streamed, cancellable between chunks and performed off the UI thread before starting the local probe budget. No paths or device identifiers are exported. A local PASS still verifies only the local fixtures; build identity and physical network acceptance are separate.

### Offline comparison of a device report with CI

Save the copied combined HTTP/TLS acceptance report as UTF-8 text and download NATIVE_CANDIDATE.txt from the trusted matching CI artifact. Run (Python 3.9+ on Linux or Windows):

```sh
python tools/localdpi/verify_acceptance_report.py NATIVE_CANDIDATE.txt device-report.txt
```

Exit 0 means the report's base APK and packaged ARM64 JNI hashes match the manifest, the single-APK installation is declared, and all twelve ordered local cases, counters and totals are consistent with a completed PASS. A legacy nine-row report is no longer sufficient for current candidate acceptance. Exit 1 means no verified match; exit 2 means invalid input or I/O failure. The tool does not authenticate a text report, prove actual device execution or certify remote network access. Obtain the manifest directly from trusted CI and retain the original device report. No uploaded data, network calls, subprocesses, or private device paths are required.


### Copy a preset (Android workspace)

Files and sharing offers an explicit copy of the selected built-in or personal preset into a new personal name. The stored source is copied, not unsaved editor text. The destination must be unoccupied (including malformed entries), the source must still match the catalog, and the 30-preset limit applies. The editor and its diagnostic evidence are untouched; load the copy separately to edit it. A delayed import confirmation cannot replace a changed draft; importing identical text retains its name. No script is executed or used for learning by these actions. Android UI acceptance remains pending.

### Start or load a draft

Files and sharing includes New script, which opens an empty name and editor without deleting any saved preset. Loading a preset or creating a new draft requires confirmation if the existing name or source is not an exact stored catalog entry and is not empty. Confirming rechecks the editor snapshot and the selected preset's actual storage identity; a deleted or changed preset cannot replace the draft. Re-loading an unchanged script does not discard its report. The visual builder's delayed append also checks both name and source. No network request, model change or deletion of saved scripts is triggered. Android UI acceptance remains pending.

### Find, inspect or export a stored preset

Files and sharing includes a searchable preset catalog with all, built-in and personal categories. Search matches every space-separated term in the preset name case-insensitively; script contents are not searched. Results retain catalog order and distinguish built-in and personal entries sharing the same name. Selecting a result changes only the preset selector; loading it into the editor remains a separate action. A saved preset can also be viewed or exported directly from the menu without replacing the editor, discarding the diagnostic report or saving unsaved text. The stored source identity is checked again before each action. Nothing is executed or used as training evidence. Android UI acceptance remains pending.

### File picker lifecycle

An import is bound to the exact live editor and its name/source snapshot when the file picker opens. The request is checked before reading the file and after asynchronous I/O. A changed draft, different screen, busy diagnostic, cancelled selection or recreated Activity cannot receive the stale import. Identical source still preserves its name; a different source requires confirmation even when the previous draft only has an unsaved name. No file-picker state or script text is put into an Activity instance-state bundle.

### Open an exported DPTS archive on Android

Choose **Files and sharing → Open exported archive** and pick a DPpass
DPTS archive export v1. The list shows the number of reports and the
number of entries omitted at export. Select a record to view the report
and its CSV when present, copy or share the report, or export either field.
Use **Save a copy to local archive** to keep the selected record with its
original timestamp and a new local ID. The local limit is 20 reports and
128 KiB per UTF-8 field.

DPpass checks the entire file before showing it, including UTF-8 byte
lengths and record IDs. Archived snapshots are for review and transfer.
Opening the file leaves the editor and current diagnostic session intact.

### Compare two saved runs on Android

Open a report in a local or exported archive and choose **Compare DPTS
runs**. The first report is the reference. Choose a repeat from the same
archive. To compare reports from different files, first save both as
local copies.

The view shows recorded observations against the planned count for each
phase, protocol and method. Deltas require two completed `dpts1` runs with
matching ordered probes, host, network category and DNS context. For
incomplete runs or different conditions, the view shows the available
counts and the reason it cannot calculate a delta. Use **Export
comparison** to save the aggregate as text. Use a separate device
observation to verify playback.


## RC14: comparable public media service transport matrices

Three editable presets compare the public web endpoints `www.youtube.com`,
`music.youtube.com` and `youtubei.googleapis.com`, separately, using the
same 32-case plan: 16 HTTPS H1/H2 probes and 16 TLS-version probes, two
public IPv4 indices, two repeats, plain and tlsrec-split, 5-second deadline
per probe (160-second declared budget). Explicit `learn off`; no AUTO
application or model updates. Use the same physical network and record
which executor is active. These are protected Zapret2 diagnostic probes,
not probes through the external ByeDPI executor. Different hosts do not
necessarily share DNS addresses. A public web response, redirect, TLS or
HTTP status is not a verified authenticated feed, audio stream or video.
No CDN media URL, cookie or account information is requested or logged.

The read-only DPTS workspace CI now triggers on compiler, learning, target
catalog and engine test changes and executes the corresponding engine JVM
suite as well as Android workspace tests. Text reports explicitly limit
content verification to fixed HTML/JPEG resources, never audio/video.

### Compare saved network matrices offline

List record UUIDs with `python3 tools/device/read_dpts_archive.py archive.txt`.
Pass the baseline UUID first, followed by any repeats from the same or
another archive.

```sh
python3 tools/device/summarize_dpts_csv.py \
  --archive archive.txt BASELINE_UUID \
  --archive archive.txt REPEAT_UUID > comparison.md
```

Use up to eight archived `dpts1` network matrices per invocation. Separate
CSV files remain supported in the positional form. Each run gets a summary
with the observed TLS/QUIC stages and HTTP status classes for matched rows.
HTTP responses remain separate from the verified content count.
Deltas require complete runs with matching ordered plans, network categories,
hosts, DNS fingerprints and DNS answer counts. Read the three media endpoint
summaries individually because their hosts differ. The summary omits
archive paths, UUIDs, hostnames, DNS fingerprints and saved report text.

### Record an Android media field session

Create one field log per device and physical network. Its three mode entries
cover DPpass disconnected, Zapret2 VpnService and ByeDPI VpnService. Keep the
same device, installed version, physical network, Android Private DNS setting
and test content across the entries. Preserve the order in which you tried
the modes. Use a new log if you change the Zapret2 QUIC to TCP setting.

On Android, open **Settings → Media field journal**. Choose the network
and settings, then select the tested mode and mark each result. The app
saves a local draft as you go. The order follows the first recorded
observation in each mode. If an already confirmed context changes, confirm
its stability again before comparing the runs. Use **Export journal as
JSON** to create the file for the summary tool. **Start a new journal**
clears the draft after confirmation.

You can also create the same journal off-device with a blank JSON template.

```sh
python3 tools/device/summarize_media_field.py template > media-field.json
python3 tools/device/summarize_media_field.py report media-field.json > media-field.md
```

In the JSON context, choose `wifi`, `mobile`, `ethernet`, `other` or
`unknown` for `network`, and `off`, `automatic`, `provider` or `unknown`
for `private_dns`. Use `yes`, `no` or `unknown` for `stable` and
`on`, `off` or `unknown` for `zapret2_quic_to_tcp`. Set `stable` to
`yes` after confirming the conditions stayed the same across the runs.
Record only these settings and the outcome values.

Mark checks `pass`, `fail`, `inconclusive` or `not_run`. Use the same
waiting limit for the same check in each mode. Record the Google page,
YouTube feed refresh and thumbnails separately. For a new video, record
start, 30 seconds of continuous playback and whether playback resumes
after a seek. For YouTube Music, record thumbnails, audible start and
30 seconds of continuous audio. A decisive playback follow-up requires
a recorded start. Leave checks you did not attempt at `not_run`.

To include the protected Zapret2 transport evidence, select up to three
exact records from a DPTS archive. Each selected record must match the
ordered 32-probe plan and the declared network category. Use one record
per public endpoint.

```sh
python3 tools/device/summarize_media_field.py report media-field.json \
  --archive archive.txt --matrix YOUTUBE_UUID --matrix MUSIC_UUID --matrix API_UUID > media-field.md
```

The report keeps the operator observations and archived transport results in
separate sections. Paired counts use only decisive results in a confirmed
context. A pair involving Zapret2 also requires a known QUIC to TCP setting.

### Compare Android network modes

Open **Compare network modes** from the DPTS screen while DPpass is
disconnected. The run temporarily starts VpnService AUTO, optionally ROOT
Socket AUTO, and a configured subscription VPN. It starts with the direct
route and keeps the selected connection method. Tests require the same
physical network and the expected Android route for the app UID. Each
mode must stop cleanly before the next one starts.

The report identifies DNS, TCP, TLS, HTTP and content outcomes for fixed
Google Search and YouTube requests. A response without recognizable search
results, feed entries or comment evidence remains inconclusive. A separate
test of the embedded YouTube player records startup, 30 seconds of playback
and seeking. The player runs muted on fixed public content. Results apply to
the Android app route and this web player. They do not assess signed-in
content, the native YouTube app or QUIC. The completed report is copied to
the clipboard and remains visible on screen.
The transport section reports the planned denominator even for an interrupted
matrix. The tool uses local files. A valid partial report exits with status 0;
invalid input exits with status 2. Verify the installed candidate separately
with `tools/device/verify_installed_candidate.py`.
