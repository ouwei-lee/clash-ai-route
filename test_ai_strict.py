import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from ai_strict import (build_profile, collect_nodes, eligible, interpret_checks,
                       node_id, provider_payload, publish_result, run_once, SourceUpdated)

GOOD = [(200, ',2,1,200,"USA"'), (200, '{"cookies":[]}'), (200, 'loc=US\n')]


class StrictTest(unittest.TestCase):
    def test_all_three_service_checks_required(self):
        self.assertTrue(eligible(interpret_checks(GOOD)))
        self.assertFalse(eligible(interpret_checks([GOOD[0], (200, '{"error":{"code":"unsupported_country"}}'), GOOD[2]])))
        self.assertFalse(eligible(interpret_checks([GOOD[0], GOOD[1], (200, 'loc=HK\n')])))
        self.assertFalse(eligible(interpret_checks([(200, 'sign in'), *GOOD[1:]])))

    def test_each_source_is_distinct_and_changed_endpoint_invalidates_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            left, right = root/'one.yaml', root/'two.yaml'
            left.write_text('proxies: [{name: SAME, type: socks5, server: one.test, port: 1080}]')
            right.write_text('proxies: [{name: SAME, type: socks5, server: two.test, port: 1080}]')
            sources = [{'label': 'One', 'file': str(left)}, {'label': 'Two', 'file': str(right)}]
            nodes, _ = collect_nodes(sources, root)
            self.assertEqual(len({node['name'] for node in nodes}), 2)
            approved = {node_id(nodes[0])}
            self.assertEqual(provider_payload(approved, nodes)['proxies'], [nodes[0]])
            left.write_text('proxies: [{name: SAME, type: socks5, server: changed.test, port: 1080}]')
            changed, _ = collect_nodes(sources, root)
            self.assertNotEqual(nodes[0]['name'], changed[0]['name'])
            self.assertNotIn(changed[0]['name'], [p['name'] for p in provider_payload(approved, changed)['proxies']])

    def test_profile_never_defaults_to_a_different_real_node(self):
        config = build_profile({'id': '1234abcd', 'ports': []})
        group = config['proxy-groups'][0]
        self.assertEqual(group['type'], 'select')
        self.assertEqual(group['proxies'], ['REJECT'])
        self.assertEqual(group['default-selected'], 'REJECT')
        self.assertEqual(len(config['proxy-providers']), 1)
        self.assertTrue(any(line == 'DOMAIN-SUFFIX,cn,DIRECT' for line in config['rules']))
        self.assertFalse(any('url-test' == x['type'] for x in config['proxy-groups']))

    def test_missing_source_does_not_drop_other_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            missing, present = directory/'missing.yaml', directory/'present.yaml'
            present.write_text('proxy-providers: {bad: null}\nproxies: [{name: Works, type: http, server: proxy.test, port: 8080}]\n')
            nodes, observed = collect_nodes([
                {'label': 'Gone', 'file': str(missing)}, {'label': 'Still here', 'file': str(present)},
            ], directory)
            self.assertEqual(len(nodes), 1)
            self.assertTrue(nodes[0]['name'].startswith('Still here | Works'))
            self.assertIsNone(observed[missing])

    def test_export_waits_for_a_result_and_names_a_completed_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            source = directory / 'one.yaml'
            source.write_text('proxies: []')
            settings = {'id': 'abc1234', 'ports': [], 'clash_dir': str(directory),
                        'sources': [{'label': '良心云', 'file': str(source)}]}
            (directory/'settings.json').write_text(json.dumps(settings))
            self.assertFalse((directory/'可导入配置').exists())
            path = publish_result(directory, settings, [], set(), time.time())
            self.assertEqual(path.name, '良心云 AI（可用 0 条）.yaml')
            self.assertEqual(json.loads((directory/'results.json').read_text())['profile_file'], path.name)
            self.assertEqual(len(json.loads(path.read_text())['proxy-providers']), 1)

    def test_new_result_replaces_the_previous_counted_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            source = directory / 'one.yaml'
            source.write_text('proxies: []')
            settings = {'id': 'abc1234', 'ports': [], 'clash_dir': str(directory),
                        'sources': [{'label': 'Demo / West', 'file': str(source)}]}
            (directory/'settings.json').write_text(json.dumps(settings))
            first = publish_result(directory, settings, [], set(), time.time())
            node = {'name': 'Verified'}
            second = publish_result(directory, settings, [node], {node_id(node)}, time.time())
            self.assertEqual(second.name, 'Demo _ West AI（可用 1 条）.yaml')
            self.assertEqual(json.loads((directory/'results.json').read_text())['profile_file'], second.name)
            self.assertFalse(first.exists())

    def test_export_points_to_last_verified_file_without_a_running_worker(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            settings = {'id': 'abc1234', 'ports': [], 'clash_dir': str(directory),
                        'sources': [{'label': 'Sample', 'file': str(directory/'source.yaml')}]}
            node = {'name': 'Verified', 'server': 'localhost', 'port': 8080, 'type': 'http'}
            path = publish_result(directory, settings, [node], {node_id(node)}, time.time())
            config = json.loads(path.read_text())
            provider = next(iter(config['proxy-providers'].values()))
            self.assertEqual(provider['type'], 'file')
            self.assertNotIn('url', provider)
            provider_path = directory/provider['path']
            self.assertEqual(json.loads(provider_path.read_text())['proxies'], [node])

            publish_result(directory, settings, [node], set(), time.time())
            self.assertEqual(json.loads(provider_path.read_text())['proxies'], [
                {'name': '暂无三项通过节点', 'type': 'reject'},
            ])

    def test_one_run_scans_once_and_returns_a_ready_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            source = directory/'source.yaml'
            source.write_text('proxies: [{name: A, type: http, server: proxy.test, port: 8080}]')
            settings = {'id': 'abc1234', 'ports': [], 'engine': '/fixture-engine',
                        'clash_dir': str(directory), 'sources': [{'label': 'Sample', 'file': str(source)}]}
            with patch('ai_strict.probe_batch', return_value=[True]) as probe:
                path = run_once(directory, settings)
            probe.assert_called_once()
            self.assertEqual(path.name, 'Sample AI（可用 1 条）.yaml')
            self.assertEqual(json.loads((directory/'results.json').read_text())['checked'], 1)

    def test_source_change_does_not_publish_partial_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            source = directory/'source.yaml'
            source.write_text('proxies: [{name: A, type: http, server: proxy.test, port: 8080}]')
            settings = {'id': 'abc1234', 'ports': [], 'engine': '/fixture-engine',
                        'clash_dir': str(directory), 'sources': [{'label': 'Sample', 'file': str(source)}]}

            def changed_source(*_):
                source.write_text('proxies: []')
                return [True]

            with patch('ai_strict.probe_batch', side_effect=changed_source):
                with self.assertRaises(SourceUpdated):
                    run_once(directory, settings)
            self.assertFalse((directory/'results.json').exists())


if __name__ == '__main__':
    unittest.main()
