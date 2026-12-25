# Android app: pairing, settings and stats

Generated on 2026-12-25. These are design concepts made by an image model from the prompts in `prompts/`, with invented data. They are not screenshots of anything built, and they decide nothing: they show a proposal for the user to accept, change or reject before the Android app is designed in `design/phone.design` (components `Pairing`, `StatusScreen`, `SyncRunner`).

All six images share one invented data set: the phone "Pixel 9" of "Mara" in an archive called "Home archive".

| Image | Focus |
|---|---|
| [01-status.png](01-status.png) | The home screen: what is archived, what waits and why. It also sets the look of the others. |
| [02-pair-scan.png](02-pair-scan.png) | First start: scan the pairing code. |
| [03-pair-type.png](03-pair-type.png) | Typing the pairing code instead of scanning it. |
| [04-paired-choose.png](04-paired-choose.png) | Right after pairing: which albums are backed up, and when. |
| [05-settings.png](05-settings.png) | Settings, once the phone is paired. |
| [06-stats.png](06-stats.png) | Stats: the last run's time, amount and speed, the week, and the totals. |

![The status screen: sending 4 of 36, three counts, the reasons for waiting, the server](01-status.png)
![The first screen: a camera view for the pairing code and a button to type it](02-pair-scan.png)
![Typing the pairing code in groups, with a count of characters and a disabled Connect button](03-pair-type.png)
![After pairing: the phone's names, switches per album, switches for mobile data and background](04-paired-choose.png)
![Settings: this phone, the albums, when to back up, the connection, removing the phone](05-settings.png)
![Stats: the last run's figures, a speed chart, files per day, totals of photos and videos](06-stats.png)

## What the images propose

- **Three places and no more:** Status, Stats, Settings, in a bottom bar. Before pairing there is no bar, only the pairing flow.
- **Pairing is one step:** scan, or type. The names of the phone are the operator's and are shown after pairing; the phone asks for none.
- **The first choices come right after pairing,** on one screen, with the camera album on and everything else off, and mobile data off.
- **The app shows no pictures.** It says what is archived and what waits; looking at pictures is not its work.
- **Stats are about the phone's own runs:** time, amount, speed, files per day, and what this phone has in the archive.

## What the images do not claim

- The typed pairing code is about 110 characters with one address in it; whether typing that is bearable, or whether the typed form should be shorter than the scanned one, is open.
- "Only while charging", "2 addresses known" and "Cannot be archived" are shown as ideas; none is in the design yet.
- The stats need the phone to keep a record of its runs, and the totals per kind need either that record or a question to the server; neither exists in the design.
- "Home archive" as a name of the archive: the server has no name today.
- Colours, type and icons are the image model's reading of "Material 3, light, one teal accent", not a decided look.
