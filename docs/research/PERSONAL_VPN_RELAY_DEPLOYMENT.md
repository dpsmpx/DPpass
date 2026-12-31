# Personal VPN relay: remote-host candidate (B5.30)

The relay is an opaque datagram mailbox for explicitly approved
WireGuard pairs, not a VPN exit or a general HTTP proxy. Default
listener remains 127.0.0.1. The experimental CLI can select an
exact owned IPv4 on a remote host only with an interactive YES
confirmation. No server has been deployed by this change.

## Operator checklist

- Use a dedicated unprivileged account and an isolated host.
- Obtain a trusted TLS certificate for the exact HTTPS hostname
  clients will use; keep the private key in a restricted PKCS12
  file. Do not disable hostname or certificate validation.
- Select an IPv4 actually assigned to an active interface. A host
  behind NAT must separately configure its own inbound routing.
  Do not bind a wildcard address. Restrict access at the host
  firewall wherever practical.
- Build the verified CLI distribution via the repository's existing
  Gradle tooling. Run the existing CLI relay serve command with
  the TLS file and port; optional --bind selects the exact address.
  Use an interactive terminal, not a logfile or unattended service.
- Create a recoverable pair locally using the two approved public
  keys, a bounded lifetime, and separate confidential delivery of
  CLIENT and SERVER tokens. Do not place secrets in shell history,
  command-line arguments, logs, screenshots or URLs.
- Check list and revoke locally. There are no HTTP issue/list/revoke
  endpoints. Closing the process invalidates every pair.
- Use matching trusted HTTPS origin in both Android developer
  candidates. Start with relay-only mode; record payload results,
  then test DIRECT/AUTO with the confirmed dual server if applicable.
- Test revocation, expired tokens, incorrect TLS hostname,
  connection capacity and network changes before considering release.

## Admission and remaining work

Eight active TLS connections globally, four from any one source IP,
32 requests per connection, bounded headers/body/deadline. Per-source
entries exist only while admitted sockets are open. This is not a
distributed DDoS defense; shared NAT addresses can compete for slots.
Use firewall/hosting controls. No remote management, certificate
automation, persistence, system service, public endpoint, or real
CGNAT acceptance is supplied by this commit. No production readiness
claim; external interface tests are local-host tests.

## Encrypted client transfer

The interactive issue-bundle command takes an existing confirmed
client assignment JSON, relay HTTPS origin and a strong password.
It issues a recoverable pair and prints distinct encrypted client and
server texts, with separate passwords. Failed sealing revokes the new pair.
Deliver the encrypted text and password through separate trusted
channels. On Android load the confirmed saved pairing, independently
verify its fingerprint, then import the bundle. Import requires the
exact assignment and client key; it only prefills the relay connect
dialog. Transport preferences remain an explicit client choice.
The envelope authenticates ciphertext, not the identity of its sender.
The server import requires the existing single-peer roster to match,
including its slot. It pins the assignment port and DNS but leaves
egress and LAN exposure to explicit local approval. The worker
rechecks the roster under the exclusive lease. No QR scanner or
automatic provisioning is included yet.

## QR transfer

Use the offline CLI relay qr command with a new PNG filename,
then enter only the previously issued encrypted bundle. Existing
files are not overwritten. Single QR limit is 2048 characters;
longer envelopes use the text path. On the Android developer
candidate, the existing Add > QR camera or QR image import
recognizes the role and opens its dedicated password dialog after
loading the existing local pairing or single-peer roster. Unknown
versions are refused rather than imported as subscriptions.
QR is ciphertext, not proof of sender identity; keep it private
and send the password separately. No camera device acceptance yet.

## Non-consuming preflight

Before attaching either role, use Check RELAY in its Android
connection/start dialog, or the interactive relay probe CLI command
with the trusted HTTPS origin and that role's connection token.
Never enter a recovery credential. The TLS-protected nonce-bound
response reports whether that role and its paired role have attached.
One diagnostic per role per second, no activation, no token rotation,
no dequeue, no retry. A failure is deliberately ambiguous (including
old server, rate limit, network, TLS, expiry or revoked token).
The elapsed time is one HTTPS request; attachment is registration,
not proof of a currently live worker, WireGuard handshake, or payload.

## Synthetic host acceptance report

Storage regression publishes personal-vpn-host-acceptance.json
from actual JVM test XML and selected Go JSON events, with a fixed
schema and required checks. A skipped native fixture, missing test,
duplicate result or failed test cannot be reported as a PASS.
Measures actual native HTTPS and persistent TCP/UDP/DNS payloads
and DIRECT/local bridge/return UDP on a separate fixture. These
measurements are not equivalent WAN benchmarks. No raw logs,
credentials or addresses in artifact. Host PASS is not a release
gate override: physical Android, camera, WAN/CGNAT and soak remain
unverified. Report intentionally leaves release_ready false.

## Physical field acceptance journal (B5.35)

Generate an offline template:

    python3 tools/device/summarize_personal_vpn_field.py --template > b5-field.json

Fill the SHA-256 of both actual APKs and the relay distribution, and
the two Android SDK levels. Use only pass, fail or not_tested for each
named observation. A missing test is not a success. Use a standard
client where supported and DPpass, with separately approved test
endpoints, and record actual TCP/UDP/DNS and expected egress, not only
attachment or handshake. Test isolation, IPv6 leakage, wrong TLS
hostname, expired/revoked access, both QR roles and cleanup separately.
Do not place keys, addresses, tokens, logs or free-form notes in this
journal. Test remote direct only on explicitly owned infrastructure.
For each successful roaming case, record elapsed milliseconds from
the observed interruption until verified payload recovery with the
same keys; otherwise leave its timing null. Record actual completed
soak minutes; the journal does not decide what duration is sufficient.

    python3 tools/device/summarize_personal_vpn_field.py --journal b5-field.json

Exit 0 means every named observation was reported PASS, 1 means a
failure or incomplete matrix, 2 means invalid input. The report is
self-reported, not cryptographic or independent network evidence.
Neither an ALL_REPORTED_PASS result nor the host artifact authorizes
release; full hostcheck and independent review remain required.

## Artifact-bound field preparation (B5.36)

When the actual candidate files are available, prepare the same v1 journal
without copying hashes manually. Supply the client APK, server APK and
relay distribution file in that order (the same APK may be used for both
roles). SDK values describe the actual test devices.

    python3 tools/device/summarize_personal_vpn_field.py --template --artifacts client.apk server.apk relay.zip --client-sdk 35 --server-sdk 31 > b5-field.json

All observations still begin as not_tested. After the field checks:

    python3 tools/device/summarize_personal_vpn_field.py --journal b5-field.json --artifacts client.apk server.apk relay.zip

A mismatch is exit 2, no report. MATCH means only the supplied local file
bytes match the recorded SHA-256 identities. NOT_CHECKED means no file
comparison was requested. Neither verifies signatures, installed bytes,
the deployed relay, provenance, network observations or release readiness.
Files must be nonempty regular files (up to 4 GiB each); read in bounded
blocks, with metadata checked across the read. No archive extraction,
execution, network access or paths in the output. The original manual
template and journal commands remain supported.

## Client connection state (B5.37)

The developer client screen displays the service's current connection
state even before loading a local pair. DIRECT and RELAY are runtime
labels, not field-acceptance evidence. Verify status during recovery
and explicit stop, including blocked failure; connect/import controls
are disabled outside Idle without recreating the draft fields.

## Personal client consent lifetime (B5.38)

The confirmed client start remains valid for 30 seconds from opening
the Android VPN consent flow, including service dispatch. If the
dialog expires or the tunnel changes, repeat the explicit Connect
action. Stop cancels pending consent; a delayed result is not reused
for another request. On-device consent, stop and foreground lifecycle
still require physical acceptance.

## Matching CI candidate distribution

The trusted integration PR to main now runs the existing Android
candidate job. Download personal-vpn-arm64-debug-apk and
personal-vpn-relay-cli from the same successful Actions run.
Verify SHA256SUMS and matching BUILD_SOURCE.txt (merge checkout SHA,
PR head SHA and run URL); unpack the CLI only on the owned test host.
The CLI ZIP includes the existing JVM launchers and libraries, not a
configured TLS identity, running service, or issued pair. Use the actual
ZIP file as the relay_distribution artifact in the B5 field journal.
These short-retention debug/test artifacts do not authorize deployment
or release.
