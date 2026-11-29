# Security reviews of 21 and 22 November 2026

A record: two reviews of the source and of what the tests showed, kept as they were written (only the links were changed when they moved here). **They describe the code of their commit, not of today**: `5be95f2` (0.9.4 and two commits) and `dd3d873`.

- [SECURITY-REVIEW-2026-11-21.ru.md](SECURITY-REVIEW-2026-11-21.ru.md) (in Russian)
- [SECURITY-REVIEW-2026-11-22.en.md](SECURITY-REVIEW-2026-11-22.en.md)

## What became of the findings

The entries of [CHANGELOG.md](../../CHANGELOG.md) say what was changed.

| Review, finding | Closed in |
|---|---|
| 21, 1: the audience and subject of a JWT | 0.10.0; audiences are required |
| 21, 2: tokens survive a rotation of the credential | 0.10.0 |
| 21, 3: derived keys and the PIN in memory | 0.10.0. What cannot be zeroed is in the [threat model](../threat-model.md) |
| 21, 4: a full token table empties itself | 0.10.0 |
| 21, 5: a reload accepts changes of profiling and metrics and does nothing | 0.10.0; the reload is refused |
| 22, 1: an answer can outlive the directory entry of its audit file | 0.10.0 (`audit.sync`) |
| 22, 2: audiences optional; a change of them does not end tokens | 0.10.0 and 0.10.1 |
| 22, 3: the input of a client secret is not zeroed | 0.10.0 |
| 22, 4: a full table can end another client's token | By design (the client that holds the most loses its oldest); 0.10.1 counts it (`hsmgate_tokens_evicted_total`) |

The measurements that the reviews asked for are in [audit-log.md](../audit-log.md), [operations.md](../operations.md) and the [threat model](../threat-model.md). **Not tried**: a restore onto a second card, a physical pull of the card or of the reader's cable, a cut of the power of a physical machine, a log shipper after such a cut.
