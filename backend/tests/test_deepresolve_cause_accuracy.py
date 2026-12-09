"""Contrastive development corpus: recorded facts, not general bug ground truth."""
from copy import deepcopy
from itertools import product

import pytest

from app.agent_runtime.deepresolve_projection import Location, investigate


def fixture(front, back, path='/items', *, missing=False):
    shape = {'kind': 'object', 'keys': ['name'] if missing else ['name', 'count']}
    return dict(snapshot='rev', expected_snapshot='rev', graph_artifact_id='g', contract_artifact_id='c',
        detector_kind='contract_matcher', source_tool='route_contract', detector_id='contract:req',
        locations=(Location('client.ts', 3, 3), Location('server.py', 8, 8)),
        graph={'schema_version': '1.0', 'nodes': [
            {'id': 'req', 'kind': 'FRONTEND_REQUEST', 'file_path': 'client.ts', 'start_line': 3, 'end_line': 3,
             'metadata': {'http_method': front, 'url': path, 'body_shape': shape}},
            {'id': 'route', 'kind': 'ROUTE', 'file_path': 'server.py', 'start_line': 8, 'end_line': 10,
             'metadata': {'http_method': back, 'path': path, 'request_schema': 'Item',
                          'request_schema_fields': {'name': {'required': True}, 'count': {'required': True}}}}],
            'edges': [{'source': 'req', 'target': 'route', 'kind': 'MATCHES_ROUTE'}]},
        contract={'schema_version': '1.0', 'contract_match_report': {'matches': [{
            'frontend_file': 'client.ts', 'frontend_line': 3, 'frontend_request_id': 'req',
            'frontend_method': front, 'frontend_url': path, 'backend_file': 'server.py', 'backend_line': 8,
            'matched_route_ids': ['route'], 'matched_backend_methods': [back], 'matched_backend_paths': [path],
            'status': 'METHOD_MISMATCH' if front != back else 'REQUEST_BODY_MISSING_REQUIRED_FIELDS',
            'frontend_body_shape': deepcopy(shape), 'backend_request_schema': 'Item',
            'missing_required_fields': ['count'], 'missing_item_fields': {}}]}})


def corpus():
    # Labels are explicit logical expectations, independent of the ranker.
    for front, back in product(('GET', 'POST', 'PUT', 'PATCH'), repeat=2):
        if front != back:
            yield f'{front}-{back}', fixture(front, back), 'HTTP_METHOD_MISMATCH'
    for method in ('POST', 'PUT', 'PATCH'):
        yield f'{method}-missing', fixture(method, method, missing=True), 'MISSING_REQUIRED_BODY_FIELDS'
        yield f'{method}-complete', fixture(method, method), None
    for path in ('/items/{id}', '/items/:id', '/items/*', '/items?count=1', ''):
        yield f'nonliteral-{path}', fixture('GET', 'POST', path), None
    for path in ('/items', '/items/', '/{name}', '/:name', '/*'):
        args = fixture('GET', 'POST')
        args['graph']['nodes'].append({'id': 'alternative', 'kind': 'ROUTE', 'file_path': 'alternate.py',
            'start_line': 1, 'end_line': 2, 'metadata': {'http_method': 'GET', 'path': path}})
        yield f'alternative-{path}', args, None
    for label, method, path, expected in (('unrelated-literal', 'GET', '/other', 'HTTP_METHOD_MISMATCH'),
                                          ('malformed-method', [], '/items', None)):
        args = fixture('GET', 'POST')
        args['graph']['nodes'].append({'id': 'alternative', 'kind': 'ROUTE', 'file_path': 'alternate.py',
            'start_line': 1, 'end_line': 2, 'metadata': {'http_method': method, 'path': path}})
        yield label, args, expected
    for field, value in (('frontend_method', 'PATCH'), ('backend_line', 9), ('matched_route_ids', ['route', 'other']),
                         ('frontend_request_id', 'wrong'), ('matched_backend_paths', ['/elsewhere'])):
        args = fixture('GET', 'POST')
        args['contract']['contract_match_report']['matches'][0][field] = value
        yield f'contradiction-{field}', args, None


@pytest.mark.parametrize('name,args,expected', list(corpus()), ids=[row[0] for row in corpus()])
def test_cause_specific_contrastive_cases(name, args, expected):
    result = investigate(**args)
    assert result['cause_code'] == expected, name
    assert (result['root_cause'] is None) == (expected is None)
    if expected is not None:
        assert result['cause_evidence'] == ['c:match:0', 'g:edge:0']
    # Stable logical conclusions when graph ordering changes.
    permuted = deepcopy(args)
    permuted['graph']['nodes'].reverse()
    assert investigate(**permuted)['cause_code'] == expected


def test_accuracy_metrics_do_not_reward_abstention_on_positive_cases():
    rows = [(expected, investigate(**args)['cause_code']) for _, args, expected in corpus()]
    positives = sum(expected is not None for expected, _ in rows)
    claims = sum(actual is not None for _, actual in rows)
    correct = sum(expected is not None and expected == actual for expected, actual in rows)
    assert positives == 16 and len(rows) == 35
    assert claims == correct == positives
    assert correct / positives == 1.0  # cause recall, not abstention rate
    assert correct / claims == 1.0  # exact cause precision
