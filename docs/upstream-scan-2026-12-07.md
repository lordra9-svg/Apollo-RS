# Upstream scan — 2026-12-07

Repositories requested: **SunshineStream/Sunshine**, **AlkaidLab/foundation-sunshine**,
**moonlight-stream/moonlight-qt**, **finaltwinsen/VipleStream**,
**RamazanKara/Rubylight**.

Collected with `gh api` on 2026-12-07: open issues (100), open PRs (100), PRs
merged since 2026-06-01, last 5 releases, last 100 commits since 2026-06-01.
PR sizes are `additions/deletions` from the API. Open/merged state is a snapshot.

## Snapshot

| Repo | Stars | Open issues | Open PRs | Merged since Jun | Latest release |
|---|---:|---:|---:|---:|---|
| SunshineStream/Sunshine | 44,522 | 48 | 78 | 80 | v2026.1207.201122 |
| AlkaidLab/foundation-sunshine | 8,906 | 61 | 38 | 92 | v2026.1207.131241 |
| moonlight-stream/moonlight-qt | 20,055 | 70 | 69 | 13 | v6.2.0 (2026-10-04) |
| finaltwinsen/VipleStream | 5 | 0 | 0 | 0 | v2.0.490 |
| RamazanKara/Rubylight | 445 | 17 | 0 | 11 | v7.5.1 |

## Bottom line

- **Sunshine** is the healthiest host upstream; most of its recent work is
  platform capture (KMS/PipeWire, macOS, NvFBC) plus dependency churn. The
  Windows/Linux items worth carrying into Apollo are small and mostly isolated.
- **foundation-sunshine** carries the ambitious host features (virtual display,
  HDR, remote connect, dynamic resolution, file transfer). Take its **security
  fixes** now; treat the big features as paired host+client work.
- **moonlight-qt** has the cheapest client wins (audio clock drift, fill-and-pan,
  native resolution, clipboard, keycodes). Its VSR PR is a 58k-line vendoring
  event — investigate, do not merge blind.
- **Rubylight** is the closest prior art for a Rust host. Its commit log is
  effectively a requirements list for Apollo-RS.
- **VipleStream** is low-signal R&D (5 stars, no issues/PRs). Watch NAT traversal
  and frame interpolation; do not integrate.
- While sourcing a Rust base we also found **starfire** (Apache-2.0, not in the
  requested list): a complete Rust GameStream client with protocol docs. It is
  the base for the Artemis-RS client fork.

## Host (Apollo) — recommended order

### Take now (small, isolated, or security)

| Source | Item | Size | Why |
|---|---|---|---|
| Sunshine #6232 | track and release the X2 mouse button | +61/-1, 3 files | trivial input correctness |
| foundation-sunshine #1535 | bind the DSU motion service to localhost | +919/-656, 6 files | **security**; keep only the address/bind change |
| foundation-sunshine #1532/#1533 | narrow installer firewall rules by function/source | medium | Windows packaging security |
| Sunshine #6200 | configure cursor capture per application | +183/-3, 15 files | small per-app config win |
| foundation-sunshine #1623/#1624 | remote-connect IPv6 + IPv4 fallback | medium | only if WAN/NAT play matters |

### Linux host branch (Bazzite / AMD)

| Source | Item | Size | Why |
|---|---|---|---|
| Sunshine #6237 | pace KMS capture on the captured display's vblank | +747/-2, 10 files | fixes pacing/jitter |
| Sunshine #6238 | KMS vblank mode that sends only new frames | +980/-2, 10 files | bandwidth + latency |
| Sunshine #6228 | PipeWire explicit sync for DMA-BUF capture | medium | AMD/RADV correctness |
| Sunshine #6234 | rotate the stream upright when the compositor rotates | medium | multi-monitor |
| Sunshine #6241 | map KMS absolute input across the compositor desktop | medium | input correctness |
| foundation-sunshine #1587 | endpoint-refresh initial ping timeout (issue) | — | remote-connect bug |

### Defer / needs a client counterpart

| Source | Item | Size | Note |
|---|---|---|---|
| foundation-sunshine #729 | client-driven dynamic resolution (0x5506) | +699/-25, 11 files | pairs with Artemis virtual display |
| foundation-sunshine #1193 | EDID native resolution from advertised modes | +1350/-67, 59 files | VDD-specific |
| foundation-sunshine #737 | host file offers | +679/-1, 13 files | needs client support |
| Sunshine #6236 | keep_default_sink audio routing | +1897/-301, 25 files | large, risky |
| Sunshine #6104 | input-only streaming mode | +1939/-176, 28 files | useful headless, large |
| foundation-sunshine #1635 | Zako Direct capture recommendation | small | investigate backend |
| foundation-sunshine #1098 / #1575 | AMD VCN/AMF large-frame and LTR/RFI bugs | — | **prioritise on RDNA3** |

## Client (Artemis-Qt) — recommended order

| Source | Item | Size | Recommendation |
|---|---|---|---|
| moonlight-qt #2101 | compensate host/client audio clock drift (SDL) | +532/-1, 2 files | **take first**, fully isolated |
| moonlight-qt #2112 | fill-and-pan viewer mode | +373/-11, 13 files | take |
| moonlight-qt #2052 | resolve native resolution per stream | +95/-9, 8 files | take |
| moonlight-qt #2122 | clipboard sync over the GameStream endpoint | +680/-3, 13 files | Artemis-Qt already claims clipboard; port only missing pieces |
| moonlight-qt #1995 | Undo/Cut/Copy/Paste keycodes | small | take |
| moonlight-qt #2109 | Hankaku/Zenkaku on Japanese layouts | small | take |
| moonlight-qt #2105 | try manual address first when away from LAN | small | take |
| moonlight-qt #2115 | lower frame rate on battery | small | optional |
| moonlight-qt #1557 | Video Super Resolution | +57,932/-41, 151 files | investigate only; vendor/dep risk |
| moonlight-qt #2035 | inputs stuck after 6.2.0 (issue) | — | triage first |
| moonlight-qt #1618 / #1245 / #1126 | auto bitrate / mic streaming / hotkeys | — | feature requests |

## Rust port inputs

**Rubylight** — priorities lifted from its merged work and commit log:

- control QoS tagging, 8 Hz ENet pings, WAN/VPN pacing, GSO fallback
- adaptive FEC and LTR recovery
- input latency, gyro, NumLock, right-hold and queue-overflow fixes
- surround channel mapping; RTSP/launch/pairing hardening
- phase-lock capture to the client's display latch (#14)
- UMDF2 VHF virtual gamepad (#143)
- second screen under one pairing (#75)
- HDR10 metadata/range in AMF streams (#2)
- structured stream-failure reporting and packet-loss survival (#3)
- audio drop accounting (#10)

**starfire** — Apache-2.0 Rust client base: pairing ladder, mTLS, RTSP, ENet
control, video reassembly, audio, and the decode/render seams. It is the
Artemis-RS fork's base.

**VipleStream** — watch only: NAT traversal, AI frame interpolation, Steam
library integration, VR/dual-GPU work. Low maturity; no issues/PRs to track.

## Suggested next actions

1. Apollo fork: cherry-pick **#6232** and the **#1535** bind check; run a Bazzite
   KMS branch with **#6237 + #6238**.
2. Artemis-Qt fork: cherry-pick **#2101**, **#2112**, **#2052**; verify clipboard
   against **#2122**.
3. Rust host: finish milestone 2 (RTSP + ENet + mTLS live pairing), then media
   (NVENC via `rusty_nvenc`, VAAPI on Linux, AMF on Windows, RTP/FEC).
4. Rust client: add a Linux decode backend (VAAPI or Vulkan Video) and a Linux
   input backend; the wgpu renderer and cpal audio already compile.

Caveat: PR numbers/sizes are a 2026-12-07 snapshot; re-check before merging, and
keep upstream behaviour changes behind default-off toggles.