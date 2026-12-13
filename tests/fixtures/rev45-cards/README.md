# REAL: finding cards as we fetched them, before and at revision 45

Exact, unedited copies of finding cards fetched by our pipeline. The SHA-256 and fetch time of each
equal the entry in that card's `MANIFEST.json`. The 2026-11-10 copy is on main. The 2026-12-13 copies
were fetched by the weekly run of 2026-12-13 (commit c431a89 on the review branch); they were copied
from that commit without changing it.

At revision 45 the cards no longer show the commitment hash, the committed date or the preimage.
ANT-2026-7DG11TPA's earlier card (the program's statement that the preimage is withheld) is the
frozen copy in `tests/fixtures/withheld-cards/`.

| File | Stored as | Fetched (UTC) | SHA-256 |
|---|---|---|---|
| `ANT-2026-87DJGDRB.2026-11-10.html` | `cards/ANT-2026-87DJGDRB/card.T210512Z.html` | 2026-11-10T21:05:12Z | `56ba2642c7338cec4b077cc2f5efa21447469fca084518b75fec9bec17ac3a27` |
| `ANT-2026-87DJGDRB.2026-12-13.html` | `cards/ANT-2026-87DJGDRB/card.T181729Z.html` | 2026-12-13T18:17:29Z | `1c7b3e8eec07db14aaafd4f990c744d9312e384b6aa92b20fe64f279bef4909c` |
| `ANT-2026-7DG11TPA.2026-12-13.html` | `cards/ANT-2026-7DG11TPA/card.T181725Z.html` | 2026-12-13T18:17:25Z | `be337ed21e811593a454940f01fba6a0bc64c80f8737558752302ca388dd2ff9` |

Not invented. Cases these cards do not contain are simulated inside the tests, on copies made in a
temporary folder, and say so (MODIFIED FOR THIS TEST).
