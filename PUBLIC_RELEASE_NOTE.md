# Public release note (19 December 2026)

This repository is the public release of the receiver used in the pre-registered
examination of Harmonic, registered on OSF on 19 December 2026
(https://doi.org/10.17605/OSF.IO/XAD9G).

## What it was made from

The frozen receiver, preserved unchanged and kept private:

| Item | Value |
| --- | --- |
| Tag | prereg-freeze-2026-12-18 |
| Commit | 189939924e67783dd34bfae31b78bfe52d0a7a5f |
| Archive of the tagged tree | receiver_frozen_2026-12-18.zip |
| Archive SHA-256 (registered) | ec32e33bcbdb890e91f20ad0fa8f44b81e2a7c7836501a24cbf6a6eca07b14eb |
| Commit recorded inside the archive | 189939924e67783dd34bfae31b78bfe52d0a7a5f |

Every file here is byte-identical to the same file in that archive. SHA256SUMS
lists them, so anyone holding the archive can check.

## What is withheld, and why

At the request of Moral Clarity AI, LLC (19 December 2026), one file is not
published, because it is derived from MCAI's implementation material:

| File | SHA-256 | Size (bytes) |
| --- | --- | --- |
| mcai_packet.py | a57562728bc97decf1dc2622b99205681bcc233861b91fd61d1e51ab7e6ca0c1 | 15770 |

**Provenance.** A Python port of MCAI's positive-control request generator
(Andrew-Positive-Control.cjs, SHA-256
8917935e031798ec2cc4cc29c25dd7d95187fedd2da2fc5e7bb7df0997189088, received
13 December 2026), with the case-variant builder agreed with MCAI on
17 December 2026. Its output was checked byte for byte against MCAI's original.

**Role.** It builds every /api/evaluate request: the positive control, and the
Case A and Case B requests from the registry's records. Other modules import it,
so this release does not run on its own. The file is retained privately with the
frozen examination materials. The registered test conditions can be reproduced
with it, by arrangement.

This separation does not change the registered protocol, the frozen revision,
or the examination. It separates the independently examinable receiver from
MCAI-derived implementation material.
