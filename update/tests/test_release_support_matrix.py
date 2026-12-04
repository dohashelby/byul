"""판본별 점검 지원표: 열림·닫힘과 닫힌 원인을 지원표·판본 데이터에서만 읽는다."""
from tools import release_support_matrix as tool


def test_matrix_reports_open_and_recorded_gaps_per_release():
    result = tool.matrix(['0.31.0', '0.32.0', '0.33.0'])
    rows = {row['check_id']: row for row in result['rows']}
    assert 'LIF-05' not in rows and 'REQ-04' not in rows  # update 범위 밖
    for version in ('0.32.0', '0.33.0'):
        assert rows['LIF-10']['releases'][version]['open']
        assert rows['REQ-17']['releases'][version]['profile'] == 'vllm-callback-release-rows/1'
        assert rows['REQ-08']['releases'][version]['profile'] == 'vllm-request-input-release-source/2'
        for check in ('LIF-03', 'LIF-04'):
            cell = rows[check]['releases'][version]
            assert cell['open'] and cell['profile'] == 'vllm-lifecycle-release-rows/2' and cell['gap'] is None
        # 범위 안 점검은 0.31.0과 같이 모두 열린다(남은 판본 공백은 범위 밖 실행기뿐이다).
        assert [r['check_id'] for r in rows.values() if not r['releases'][version]['open']] == [
            r['check_id'] for r in rows.values() if not r['releases']['0.31.0']['open']]
    assert rows['REQ-08']['releases']['0.31.0']['open']
    assert rows['REQ-08']['releases']['0.31.0']['profile'] == 'vllm-native-source/1'
