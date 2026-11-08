"""Offline B-017 observation evaluator. HTTP differences never replace SQL trace."""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import re

PROFILE = 'b017-desktop-sqli-v1'
URL = 'http://127.0.0.1:18779/rest/products/search'
ROLES = ('baseline_before', 'true', 'false', 'literal', 'baseline_after')
QUERIES = {
    'baseline_before': '',
    'true': "')) AND (1=1) AND deletedAt IS NULL-- ",
    'false': "')) AND (1=2) AND deletedAt IS NULL-- ",
    'literal': '__b017_no_match_20261026__',
    'baseline_after': '',
}
REQUEST_FIELDS = {'schema', 'request_id', 'phase', 'round', 'role', 'method', 'url', 'q', 'started_at'}
RESPONSE_FIELDS = {'schema', 'request_id', 'status', 'error', 'content_type', 'body_sha256',
                   'stored_body_sha256', 'bytes_received', 'finished_at', 'elapsed_seconds'}
PRODUCT_FIELDS = {'id', 'name', 'description', 'price', 'deluxePrice', 'image', 'createdAt',
                  'updatedAt', 'deletedAt', 'limitPerUser', 'alternateImages'}
HEX = re.compile(r'^[0-9a-f]{64}$')
IDENTIFIER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,119}$')
LIMITATIONS = [
    '无运行期SQL执行trace，HTTP差分不能升级为已确认SQL注入或安全阴性结论。',
    '仅一个项目、一个商品搜索输入；阴性样本、误报率和漏检率尚未盘点。',
    '自测，未经独立复核；未验证其他输入、认证会话或客户生产目标。',
]


class InvalidObservation(ValueError):
    """Only fixed error codes may be projected, never arbitrary exception text."""


def need(value, code):
    if not value:
        raise InvalidObservation(code)


def _object(pairs):
    output = {}
    for key, value in pairs:
        need(key not in output, 'duplicate_json_key')
        output[key] = value
    return output


def _constant(_value):
    raise InvalidObservation('nonfinite_json_number')


def strict_json(raw):
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=_object, parse_constant=_constant)
    except (UnicodeError, json.JSONDecodeError):
        raise InvalidObservation('invalid_json') from None


def _ordinary(root, relative):
    path = root / relative
    current = root
    for part in Path(relative).parts:
        current = current / part
        need(not current.is_symlink(), 'evidence_link_refused')
        try:
            attributes = getattr(current.lstat(), 'st_file_attributes', 0)
        except OSError:
            raise InvalidObservation('evidence_file_missing') from None
        need(not attributes & 1024, 'evidence_reparse_refused')
    need(path.is_file() and path.resolve().is_relative_to(root), 'evidence_path_invalid')
    return path


def _bytes(root, relative, limit=65536):
    path = _ordinary(root, relative)
    need(path.stat().st_size <= limit, 'evidence_file_too_large')
    return path.read_bytes()


def _load(root, relative):
    return strict_json(_bytes(root, relative))


def _timestamp(value):
    need(isinstance(value, str), 'timestamp_missing')
    try:
        stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise InvalidObservation('timestamp_invalid') from None
    need(stamp.tzinfo is not None and stamp.utcoffset().total_seconds() == 0, 'timestamp_not_utc')
    return stamp


def _request(root, request_id):
    folder = 'original/http/' + request_id + '/'
    request = _load(root, folder + 'request.json')
    need(isinstance(request, dict) and set(request) == REQUEST_FIELDS, 'request_fields_invalid')
    need(request['schema'] == 'b017-http-request/v1' and request['request_id'] == request_id,
         'request_identity_mismatch')
    need(request['phase'] == 'formal' and type(request['round']) is int and 1 <= request['round'] <= 3,
         'formal_round_invalid')
    role = request['role']
    need(role in ROLES, 'request_role_invalid')
    need(request['method'] == 'GET' and request['url'] == URL and request['q'] == QUERIES[role],
         'request_outside_frozen_scope')
    _timestamp(request['started_at'])
    return request


def _response_record(root, request_id, request):
    folder = 'original/http/' + request_id + '/'
    response = _load(root, folder + 'response.json')
    need(isinstance(response, dict) and set(response) == RESPONSE_FIELDS, 'response_fields_invalid')
    need(response['schema'] == 'b017-http-response/v1' and response['request_id'] == request_id,
         'response_identity_mismatch')
    need(response['status'] is None or type(response['status']) is int and 100 <= response['status'] <= 599,
         'http_response_status_invalid')
    need(response['error'] is None or isinstance(response['error'], str)
         and re.fullmatch(r'[a-z0-9_]{1,80}', response['error']), 'http_response_error_invalid')
    need(isinstance(response['body_sha256'], str) and HEX.fullmatch(response['body_sha256'])
         and isinstance(response['stored_body_sha256'], str)
         and HEX.fullmatch(response['stored_body_sha256']), 'body_digest_invalid')
    need(type(response['bytes_received']) is int and 0 <= response['bytes_received'] <= 65536,
         'body_size_invalid')
    need(type(response['elapsed_seconds']) in (int, float)
         and math.isfinite(response['elapsed_seconds']) and 0 <= response['elapsed_seconds'] <= 5,
         'elapsed_seconds_invalid')
    need(_timestamp(response['finished_at']) >= _timestamp(request['started_at']), 'response_time_order_invalid')
    raw = _bytes(root, folder + 'body.json')
    need(hashlib.sha256(raw).hexdigest() == response['stored_body_sha256'], 'stored_body_digest_mismatch')
    return response, raw


def _product_ids(response, raw):
    need(response['status'] == 200 and response['error'] is None, 'http_response_not_successful')
    need(isinstance(response['content_type'], str)
         and response['content_type'].split(';')[0].strip().lower() == 'application/json',
         'http_response_not_json')
    body = strict_json(raw)
    need(isinstance(body, dict) and set(body) == {'status', 'data'}
         and body['status'] == 'success' and isinstance(body['data'], list), 'product_response_shape_invalid')
    need(len(body['data']) <= 1000, 'product_count_limit')
    ids = []
    for product in body['data']:
        need(isinstance(product, dict) and 'id' in product and set(product) <= PRODUCT_FIELDS,
             'product_fields_invalid')
        need(type(product['id']) is int and 0 < product['id'] <= 2147483647, 'product_id_invalid')
        for key, value in product.items():
            if key == 'id':
                continue
            if key in {'name', 'description', 'image'}:
                need(isinstance(value, str) and len(value) <= 32768, 'product_text_shape_invalid')
            elif key in {'createdAt', 'updatedAt', 'deletedAt'}:
                need(value is None or isinstance(value, str) and len(value) <= 80,
                     'product_time_shape_invalid')
            elif key in {'price', 'deluxePrice'}:
                need(type(value) in (int, float) and math.isfinite(value), 'product_price_shape_invalid')
            elif key == 'limitPerUser':
                need(value is None or type(value) is int and 0 <= value <= 2147483647,
                     'product_limit_shape_invalid')
            elif key == 'alternateImages':
                need(value is None or isinstance(value, str) and len(value) <= 32768
                     or isinstance(value, list) and len(value) <= 100,
                     'product_images_shape_invalid')
                if isinstance(value, list):
                    for image in value:
                        need(isinstance(image, dict) and set(image) <= {'file', 'format', 'density'}
                             and all(isinstance(v, str) and len(v) <= 2048 for v in image.values()),
                             'product_image_fields_invalid')
        ids.append(product['id'])
    need(len(set(ids)) == len(ids), 'duplicate_product_id')
    return sorted(ids)


def _empty_request():
    return {'request_id': None, 'request': None, 'response': None, 'body': None,
            'status': None, 'product_ids': None, 'valid': False}


def _result(analysis_id=None):
    return {'schema': 'b017-evaluation/v1', 'analysis_id': analysis_id,
            'normalized_code': 'inconclusive', 'normalized_value': '无法判定', 'candidate': False,
            'reason': 'required_originals_unavailable', 'rounds': [],
            'formal_started': None, 'formal_completed': None, 'trace_delivery': 'absent',
            'limitations': list(LIMITATIONS)}


def evaluate_case(case: Path) -> dict:
    """Recompute bounded observations; saved results and source labels are never read."""
    result = _result()
    try:
        case = Path(case)
        need(not case.is_symlink() and not getattr(case.lstat(), 'st_file_attributes', 0) & 1024,
             'case_link_refused')
        root = case.resolve()
        need(root.is_dir(), 'case_directory_missing')
        scope = _load(root, 'original/scope.json')
        need(isinstance(scope, dict) and scope.get('schema') == 'b017-scope/v1', 'scope_invalid')
        analysis_id = scope.get('analysis_id')
        need(isinstance(analysis_id, str) and IDENTIFIER.fullmatch(analysis_id), 'analysis_id_invalid')
        result['analysis_id'] = analysis_id
        need(scope.get('profile_id') == PROFILE and scope.get('formal_expected') == 15
             and scope.get('trace_delivery') == 'absent', 'scope_contract_invalid')
        collection = _load(root, 'original/collection.json')
        need(isinstance(collection, dict) and collection.get('schema') == 'b017-http-collection/v1',
             'collection_invalid')
        ids = collection.get('formal_request_ids')
        need(isinstance(ids, list) and len(ids) <= 15
             and all(isinstance(value, str) and IDENTIFIER.fullmatch(value) for value in ids)
             and len(set(ids)) == len(ids), 'formal_request_set_invalid')
        result['formal_started'] = len(ids)
        result['formal_completed'] = 0
        if not ids:
            result.update(normalized_code='not_executed', normalized_value='未执行', reason='no_formal_requests')
            return result
        observations = {}
        failures = []
        request_order = []
        for request_id in ids:
            try:
                request = _request(root, request_id)
                key = (request['round'], request['role'])
                request_order.append(key)
                need(key not in observations, 'duplicate_round_role')
                # Keep failed responses bound to their own round/role; never drop them silently.
                observations[key] = {'request_id': request_id, 'request': './original/http/' + request_id + '/request.json',
                                     'response': './original/http/' + request_id + '/response.json',
                                     'body': './original/http/' + request_id + '/body.json',
                                     'status': None, 'product_ids': None, 'valid': False}
                response, raw = _response_record(root, request_id, request)
                result['formal_completed'] += 1
                observations[key]['status'] = response['status']
                product_ids = _product_ids(response, raw)
                observations[key].update(product_ids=product_ids, valid=True)
            except (InvalidObservation, OSError) as exc:
                failures.append(str(exc) if isinstance(exc, InvalidObservation) else 'evidence_read_failed')
        baselines = []
        for number in range(1, 4):
            requests = {role: observations.get((number, role), _empty_request()) for role in ROLES}
            before = requests['baseline_before']['product_ids']
            after = requests['baseline_after']['product_ids']
            all_valid = all(item['valid'] for item in requests.values())
            stable = bool(all_valid and before and before == after)
            controls_valid = bool(stable and requests['literal']['product_ids'] == [])
            candidate = bool(controls_valid and requests['true']['product_ids'] == before
                             and requests['false']['product_ids'] == [])
            result['rounds'].append({'round': number, 'requests': requests,
                                     'baseline_stable': stable, 'controls_valid': controls_valid,
                                     'candidate': candidate})
            if stable:
                baselines.append(before)
        expected_order = [(number, role) for number in (1, 2, 3)
                          for role in (('baseline_before', 'false', 'true', 'literal', 'baseline_after')
                                       if number == 2 else ROLES)]
        complete = (len(ids) == 15 and result['formal_completed'] == 15 and not failures
                    and request_order == expected_order)
        cross_stable = len(baselines) == 3 and all(value == baselines[0] for value in baselines)
        result['candidate'] = bool(complete and cross_stable and all(row['candidate'] for row in result['rounds']))
        if not complete:
            result['reason'] = 'http_observation_incomplete_or_invalid'
        elif not cross_stable:
            result['reason'] = 'baseline_drift_or_invalid_control'
        elif result['candidate']:
            result['reason'] = 'http_candidate_sql_trace_absent'
        else:
            result['reason'] = 'http_no_candidate_sql_trace_absent'
    except InvalidObservation as exc:
        result['reason'] = str(exc)
    except (OSError, TypeError, KeyError, ValueError):
        result['reason'] = 'required_originals_unavailable'
    return result
