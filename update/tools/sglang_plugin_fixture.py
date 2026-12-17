"""SUP-10 SGLang harmless plugin fixture pins (2026-12-17 user decision: SGLang SUP-10 supply window).

Constants only, no collector: nothing here imports SGLang or the fixture. The owned distribution
under `FIXTURE_SCOPE` registers an approved and an unapproved entry point in each SGLang plugin
group (general `sglang.srt.plugins`, platform `sglang.srt.platforms`); its modules only append
`{"plugin", "phase"}` markers to the file `BYUL_B_PLUGIN_EVENTS` names (the same `events.py` bytes as
the vLLM fixture). The approved platform entry returns SGLang's own base platform class (what a
host without a GPU falls back to); the unapproved one returns None. `supply_lab.plugin_assets`
bundles the bytes only when they match these pins, the way `tools.b1_plugin_cpu` pins the vLLM
fixture.
"""
FIXTURE_SCOPE = ('update/tests/fixtures/b_sglang_plugin_probe',)
FIXTURE_DIST = 'byul-b-sglang-plugin-probe'
FIXTURE_SHA256 = {
    'byul_b_sglang_probe/__init__.py': 'c6b3a89f87c7e5c413521b9df1f23cf1b7bc7d0e2f755195d7eeb966cee51c5d',
    'byul_b_sglang_probe/approved.py': '256c54912f06092a9278a4265ae95401c83e18cea121fc8a23ad89a0cfc84de6',
    'byul_b_sglang_probe/events.py': '178450a5b777c513e14d13da79632b8eb6361e82b7d1233ac951d90570021d30',
    'byul_b_sglang_probe/platform_approved.py': 'ee1ca3eee4703a1d98aa2db09e49147d63491d5f1ed65cb023ef80470bc51edb',
    'byul_b_sglang_probe/platform_unapproved.py': '47e6119f2b3a10f68c4265987331811f8ef36c02796a27ff9f77e3334e930f8e',
    'byul_b_sglang_probe/unapproved.py': '0f18070672092f658149f2b6f87dc683c9f5c69953fca30ed7b6fa31240189e6',
}
FIXTURE_PROJECT_SHA256 = 'b7e37b6a45aef1e719fe5aa72339fed8359e5311e86c979bf0239f29863215a3'
FIXTURE_ENTRYPOINTS = {
    'sglang.srt.plugins': {'byul-approved': 'byul_b_sglang_probe.approved:general',
                           'byul-unapproved': 'byul_b_sglang_probe.unapproved:general'},
    'sglang.srt.platforms': {'byul-approved': 'byul_b_sglang_probe.platform_approved:activate',
                             'byul-unapproved': 'byul_b_sglang_probe.platform_unapproved:activate'},
}
