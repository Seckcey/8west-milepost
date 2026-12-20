# Milepost network-map device pictures

Device pictures for the Milepost network map, one per device type (18 types), each 256x256 WebP on a white background.

- Tool: Nano Banana through the Antigravity CLI image generator (the tool does not report a version). CLI model gemini-4-neon, effort xhigh.
- Date: 2026-12-20
- Processing: trimmed to the device, about 6% margin, padded to a square on white, resized to 256x256, WebP at the highest quality that keeps the file at or under 40,000 bytes.

## Shared prompt template

`Use your image generation tool to make one image: studio product photo of <DEVICE>, three-quarter front view, the device fills most of the frame, soft even light, plain pure white background, no text, no logos, no brand marks, centred, square. Do nothing else. Reply with only the full path of the generated image file.`

| Type | Device text | Size (bytes) | SHA-256 |
|---|---|---|---|
| gateway | a small business network router | 7608 | 1ecf4a9a5d0d2516c15167a3b33baff77b3823fc7f3f64a2380399dcd2537dd7 |
| firewall | a compact desktop network firewall appliance in a dark red metal case | 9874 | b40a813746420bc77e0ad37ba0a02051b15f0e4a744ba1ba169809b9840a2037 |
| switch | a rack-mount network switch with many ports | 6212 | a13ec7e5110602ca2438520b3ae8e819db9e84c1b73eddf481b71638699365f5 |
| access_point | a round white ceiling-mount wireless access point | 6010 | 735fa447c47bd69f9179a62f5bcb639acf73606603e62f1aa38e9127cd33b7ce |
| server | a black tower server with front drive bays | 11872 | cc7aea7d9006f5226f0fcb35db395aea786e701d7667675f1ef70bef34f7460f |
| printer | an office laser printer | 9198 | 28f04d7e33ed3d71b78a364b498fbac75108c58ccb81295ebaab06a5021e7ff7 |
| computer | a desktop PC tower with a monitor, screen dark | 5264 | c5dd09fb8181cec684bfe59de97a86fce014eb391e594878d1a6d24b370b9dc8 |
| phone_tablet | a smartphone and a tablet side by side, screens dark | 4230 | 42566356274502426681777028c001881fbd35328af8c34df0252bfde8688143 |
| unknown | a plain grey unmarked electronics box with one network port | 4792 | 3aca863400bda154491931520f0a83e1aa32e6b8baa44aed82a8778a49d279bb |
| internet | a blue glass globe of the Earth with fine glowing network lines | 25692 | c038042064f64810c2c4e8812a30727aa4736b33bf4df2d8b11c7aab60669af3 |
| modem | a small upright black cable modem with a row of indicator lights | 5484 | 9f5195c54ca92305462e0dfa3a0615a41b2ef93ca9f018aada66cef64d93b0af |
| nas | a four-bay network attached storage unit | 10336 | 148243061ea61bcc3cd27aaeb7332c1238c106fe1dbf6244ffde0909f9daa7a5 |
| laptop | an open laptop computer, screen dark | 7986 | 9d8e8c19b6f8fed7666adaa8679803fc9073ca56c909aa027e046395c0676ea0 |
| camera | a white dome security camera | 11730 | 8cc03724efe03065f3956aa831ca6f8279a0eab599825b3c6c3d08e26cf99331 |
| voip_phone | an office desk IP phone with handset, display blank | 14082 | 4d2226fea49f5927277c17c243b2c597bb77fa49f410da47081090243c89e30e |
| ups | a black tower uninterruptible power supply with a small blank display | 6504 | 1c1a40704c5fb1b8bddc4a68b8b9fc0f941f9f1d77113adac0ba8e19ee4181a1 |
| tv_display | a wall-mount flat-screen TV, screen dark | 4246 | b37e43eead54a355d72857bde65fd68c70c6df8dc7c2eb1feb58e39f5c351947 |
| iot | a white smart plug next to a small white smart-home sensor | 4964 | a1db4c77aecdb66d5d720a8f98ca0a48bc2fb1a5eb0f8734a7769886f452c870 |
