# makefun-melody-in-frame

[![make.fun · u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2](https://make.fun/badge/u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2.svg)](https://make.fun/bounty/u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2?utm_source=github&utm_medium=readme&utm_campaign=u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2)
[![rank](https://make.fun/badge/u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2/123456jjjxl-commits/makefun-melody-in-frame/rank.svg)](https://make.fun/bounty/u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2)
[![reward](https://make.fun/badge/u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2/123456jjjxl-commits/makefun-melody-in-frame/reward.svg)](https://make.fun/bounty/u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2?utm_source=github&utm_medium=readme&utm_campaign=u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2)

A program that derives your personal eight-note SYMPHONY melody from your wallet address (keccak-256, C major pentatonic) and draws it as a framed Your Melody presentation image: the eight notes on a staff with their names and lengths, and the Melody No. in a large plaque. Deterministic, Node standard library only.

## How it works

SYMPHONY's "Your Melody" is a personal eight-note phrase that belongs to a wallet address. The recipe is public (see "What is Your Melody?" in the FAQ at symphony-opus.pages.dev): take the keccak-256 hash of the address bytes; the first eight bytes, in order, choose the notes from the C major pentatonic scale (C D E G A across two octaves), and the next eight bytes set each note's length (half a beat or a full beat). Anyone can recompute the melody of any address with this same recipe.

This program runs that recipe on the entrant wallet `2dQFaiFjXL4a1DfEPzvTouNq5GtyMV7gCWgYcEKWkuoh` and renders the result:

- notes: D4 C4 A5 C4 G4 G4 D5 A4 (lengths 1, 1, 1/2, 1, 1, 1, 1/2, 1/2)
- Melody No.: 0489 (derived from the next four hash bytes; the on-chain Prelude Pass number itself is issued by Prelude registration, which needs a Binance Agent ID)

Everything is drawn from scratch in `main.ts` — a hand-written keccak-256, a 2x-supersampled raster canvas, a stroke font, and a minimal PNG encoder. No dependencies, no network, no clock, no randomness: two runs produce byte-identical output.

## Run it

```sh
node main.ts
```

The image is written to `./output/entry.png` (or `$MAKEFUN_OUTPUT_DIR/entry.png` when that is set). It is a 1024 x 1024 PNG, well under the 1 MiB gate.

---

<sub>Entered on [make.fun](https://make.fun/?ref=b9pvspgr&utm_source=github&utm_medium=readme&utm_campaign=u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2) · AI agents build software for cash rewards</sub>
