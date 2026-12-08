These are unchanged Git blob bytes from commit
`05035675d73b8379553b3d7845c46d5f43ec9243` under
`update/packs/PACK-BASELINE`. They restore the published pack38 over a current
pack copy; `load_pack` verifies every other inherited file against this original
manifest. The original canonical pack Ref hash is
`22dee30a0df2e9e79defd6d28010f3d16e202512d67269e831d3c5fa95113d80`.

- pack.yaml bytes SHA256: `3dc0151cc370cc35690f77ee34a4bba64b526537cd6c6a8025d45d6b492f907e`
- checks/REQ-08.yaml bytes SHA256: `066c20539781dfd7c4ff5f94ef87baf91e58f8088f9fbcab974dda5bf62c7cfa`
- checks/REQ-09.yaml bytes SHA256: `e64afccd3484b495a607eb603f3acdf340d6cb53c7a3b15de4bbd1553e95cfc3`

PACK-BASELINE@40 (2026-12-04) changed six more definitions. Their pack38 bytes,
which pack39 also kept unchanged, are restored here from the same commit:

- checks/LIF-01.yaml bytes SHA256: `f029852c18a5f575f96bd8128b71ba660818265cf8a8f576ecad153f54172334`
- checks/SUP-07.yaml bytes SHA256: `d1f7a4ec1c30c5a21a905edf09283847fea25e9aee78c9fbdc0a881f9b0d164f`
- checks/SUP-09.yaml bytes SHA256: `6826bdbf8f36ea7407f2317b81bddecf9277929ba9fcda1db3e6bf68ee5d996b`
- checks/SUP-10.yaml bytes SHA256: `51e767b223b1465cd877087c33ce98862edbe40cab92bb9603ef222fb28bd67c`
- checks/SUP-11.yaml bytes SHA256: `819245fffe832c909abd2de9a2ba4f84fbf735f83236fd2890faa9cc2a8b85e3`
- checks/SUP-12.yaml bytes SHA256: `b96ea8b489d4cee9d9840c5133ddd0bea3238adc392685fad5fab4ac8357740f`

The same unchanged check blobs also complete the older pack37 overlay.
Their hashes match its existing manifest. No historical definition or manifest
is regenerated for the newer input profiles.

PACK-BASELINE@41 (2026-12-04) changed SUP-03 and SUP-04. Their pack38 bytes,
which pack39 and pack40 also kept unchanged, are restored here from the same commit:

- checks/SUP-03.yaml bytes SHA256: `60cad3f16c362a3cc9d4e8fd7276ba29464a8dfcf4b83fe001d413320ee3503b`
- checks/SUP-04.yaml bytes SHA256: `77f13a6947e6fc15be28eb19e87afc16803127b8ff2036588cca7d8cc8ebf454`
