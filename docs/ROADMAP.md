# Roadmap

## M1 — control plane (this commit)

- [x] Host identity: self-signed ECDSA P-256 cert/key, X.509 signature bytes
- [x] Server side of the four-phase `/pair` ladder (ECDSA + RSA client keys)
- [x] `/serverinfo`, `/applist`, `/launch`, `/resume`, `/cancel` over HTTP
- [x] mTLS HTTPS listener trusting exactly the paired client certs
- [x] Capture/encode trait seams + deterministic test pattern
- [x] Integration test: full pairing ladder against a generated client identity
- [x] Linux and Windows x64 builds verified

## M2 — authenticated session

- [ ] RTSP server (OPTIONS/DESCRIBE/SETUP/ANNOUNCE/PLAY) on 48010
- [ ] SDP generation matching Apollo's advertised modes
- [ ] ENet control stream + AES-GCM session keys from `/launch`
- [ ] Live pair + `/serverinfo?uniqueid=` over mTLS against a real client
- [ ] Persist host identity and trusted clients to disk

## M3 — media plane

- [ ] Windows capture: DXGI Desktop Duplication
- [ ] Linux capture: KMS/DRM (and PipeWire portal fallback)
- [ ] Encoders: NVENC (`rusty_nvenc`), AMF (Windows), VAAPI (Linux), null/test
- [ ] RTP packetization + Cauchy FEC (reuse `starfire-protocol::video` + `fec`)
- [ ] Audio capture + Opus encode
- [ ] Client decode: VAAPI / Vulkan Video (Linux), Media Foundation (Windows)
- [ ] End-to-end test pattern → decode → wgpu present

## M4 — input and polish

- [ ] Input injection (SendInput on Windows, uinput on Linux)
- [ ] Gamepad, relative mouse, clipboard
- [ ] Artemis-Qt cherry-picks: audio clock drift, fill-and-pan, native resolution
- [ ] Linux desktop packaging

## M5 — packaging

- [ ] CI artifacts for Linux + Windows x64
- [ ] systemd unit / Windows service
- [ ] Config file + web UI