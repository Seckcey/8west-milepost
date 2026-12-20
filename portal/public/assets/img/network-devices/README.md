# Milepost network-map device pictures

Device pictures for the Milepost network map, one per device type (18 types), each 256x256 WebP on a white background.

- Tool: Nano Banana through the Antigravity CLI (`agy`) image generator, asked for as Nano Banana 3 (the tool does not report a version). CLI model gemini-4-neon, effort xhigh.
- Date: 2026-12-20
- Processing: trimmed to the device, about 6% margin, padded to a square on white, resized to 256x256, WebP at the highest quality that keeps the file at or under 40,000 bytes.
- Style: a custom illustrated set in the 8 West IT palette (navy #0A1A3C to #122A5A, blue #1463E0, sky blue #4DB4EC, white and #EAF0F8), replacing the earlier photo-style set.

## Shared prompt template

`Use your image generation tool to make one image: a custom illustration of <device>, drawn as a clean modern soft-matte 3D illustration (not a photograph), isometric three-quarter front view. One consistent brand palette only: the device body in deep navy blue (#0A1A3C to #122A5A), accents and trim in bright blue (#1463E0), small indicator lights and thin highlight edges in sky blue (#4DB4EC), secondary surfaces in white and very light grey-blue (#EAF0F8). No other colours: no red, orange, yellow, green or black. Simple bold rounded shapes with very little small detail, so it still reads clearly when shown at 48 pixels. Soft even light, one very soft small contact shadow, plain pure white background (#FFFFFF). No text, no letters, no numbers, no logos, no brand marks. The device fills most of the frame, centred, square. Do nothing else. Reply with only the full path of the generated image file.`

| Type | Device text | Size (bytes) | SHA-256 |
|---|---|---|---|
| gateway | a wireless router with four upright antennas | 13170 | 9819763f3a293241c80a8c6017ee7984b162c5045f1fa0681a6a75292f6886bb |
| firewall | a compact desktop network firewall appliance with a plain shield shape embossed on its top and a short row of network ports | 11038 | fbeb9703635de0043e5e94b3b79cc617533257f338df1b7acc3822e9ac4f4233 |
| switch | a wide flat rack-mount network switch with one long row of network ports | 9332 | eff07fc1fbbaf72943b3bb04e3cc87590998f45e5daad558e3b367369465a25e |
| access_point | a round ceiling-mount wireless access point with a thin light ring | 12226 | 8c5918c66f3b6a718b8788a99a22ed96b004dfb0ee33d6ca52fb0dd0818e8c2a |
| server | a tower server with a stack of front drive bays | 12688 | bb4ffdb11f98f36d44c2248ce4361454b025e6938b605b37bea94e6fd9680b52 |
| printer | an office laser printer with a paper tray | 15074 | f6725ca053295084f375bbb3277bd6128747b790861c85c2bcda99728f620e6b |
| computer | a desktop PC tower beside a monitor, the screen dark navy and blank | 10294 | df9d81141a37103d9ab1f02814a6109a30d76359d83b2e7372442b526f25d684 |
| phone_tablet | a smartphone and a tablet standing side by side, screens dark navy and blank | 8352 | 8f6bfc608135ce91335843a5ec68f476d49ff0deff3c209dffdbec632354295b |
| unknown | a plain unmarked box with a single network port on its front | 10272 | 14ddae914521681ad9b39f78c85a9171c950fe6ce3c76489619d3ccce62d33f0 |
| internet | a globe of the Earth with a few fine glowing network lines around it | 19610 | efadd80437e61f87d5970881b5d29b2f6a0ce6c5361cfa8a2b065b3fbfe88708 |
| modem | a small upright cable modem with one column of indicator lights | 6930 | 25128c66821622fc4e04b6f2564ac4c675966f1b5cf9a32e747bc8ece0557150 |
| nas | a four-bay network attached storage unit | 13352 | 527641f7bc67d551155c6ad7bcc0529bb3dfc681aee655d4f612c7531b0c165f |
| laptop | an open laptop computer, the screen dark navy and blank | 16506 | ec7de8c12807fd2ab20d072024ece9e37e1251c4dcf68fc02c09ed8c0464a445 |
| camera | a dome security camera | 15016 | 31902693fce90893135f118d63438a43b7325152121ed0d2c0c6d87fdd32f776 |
| voip_phone | an office desk IP phone with a handset, the display blank | 18500 | 2fb9bb3cdff7328b78507655b7534852e84700d4a7a5b914bf407327a56c2f92 |
| ups | a tower uninterruptible power supply with a small blank display | 10278 | b69683c190b44491f7a6966e94dd975a6bafd57c413f58e72510a1cb9f0f1612 |
| tv_display | a wall-mount flat-screen TV, the screen dark navy and blank | 8772 | 56defc9307380042fd2b8edeea7c51469946c88216bac348f349a462e9cdede6 |
| iot | a smart plug next to a small smart-home sensor | 10150 | 3df49cc0215e6b751a61b999b24ada2918e207f6c3ca58b76e50c8cdb5616475 |
