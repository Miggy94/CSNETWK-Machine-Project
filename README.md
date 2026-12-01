# 7WD peer (Java 17+)

Single-file implementation of RFC 7WD-1: `Peer7WD.java`. No external libraries (own JSON, ChaCha20 via JDK).

## Build / run
    javac Peer7WD.java
    java Peer7WD --name Alice --room cs-netwk-w3 --host <your LAN IP> -v
Other flags: `--port N` `--lobby-port 7777` `--bcast 255.255.255.255` `--cards cards.csv` `--boards boards.csv`
`--auto` (random legal moves) `--both-sides` `--turn-timeout SECS` `--lobby-timeout SECS`.
`-v` = verbose (every datagram sent/received, incl. bare ACKs); `/verbose` toggles at runtime.
Same-machine testing on Linux: use `--bcast 127.255.255.255 --host 127.0.0.1` for every instance.
Console: `b|w|d <n>` build / wonder stage / discard; `/dm <peer_id> <txt>`, `/gm <txt>`, `/hand`, `/quit`.

## Data files (YOU must supply the real ones)
The PDFs contain only the legend, not the data. Export the Card Database sheets to CSV
(see headers in the sample files; samples are format examples only).
Effect grammar: `res:R[:n]` `rc:R1/R2` `shield:n` `vp:n` `vp_per:COLOR:SCOPE:n` `coins:n`
`coins_per:COLOR:SCOPE:n` `sci:TABLET|COMPASS|GEAR|ANY` `disc:RAW|MANU:L|R|LR`.
SCOPE letters S/L/R (self/left/right); COLOR may also be STAGE or DEFEAT. Cost tokens: resource names and `coins=N`.

## Deviations / limitations (list these in your README PDF)
- LOBBY_START_ACK carries an extra `lobby_peer_id` (needed to count distinct ackers); participants_hash = SHA256 of sorted ids joined by ",".
- WONDER_STAGE ACTION_ANNOUNCE carries an extra `cost_paid` so every peer can reconstruct coins; `cost_paid.coins` = total coins paid out (card coins + trades).
- DISCONNECT carries an extra `peer_id` naming the consensus target.
- Commitments hash the UTF-8 concatenation card_id+action+nonce_hex; SEED commit hashes the raw 32 nonce bytes.
- A zero-cost BUILD is only chain-checked when the card has a printed cost.
- Hidden (WONDER/DISCARD) reveals are verified by brute-forcing all card names.
- Wonder special powers (Olympia free build, Halikarnassos, Babylon, COPY_GUILD) and OUT_OF_PHASE detection are minimal/unimplemented.
- Not compiled/tested by the author of this file: compile, then test with 3+ instances before the demo.
- Document your AI usage (this code was AI-generated) in the README PDF and be ready to explain every part.
