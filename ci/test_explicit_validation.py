"""Exercise standalone validation with mocked I/O, including Python -O."""
import ast
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import runpy
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ['rag/ingest_attack_document.py', 'rag/test_db.py',
           'rag/test_retrieval.py', 'tools/test_resource_api.py']


def fake_module(name, **attributes):
    module = ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    return module


class ExplicitValidationTests(unittest.TestCase):
    def setUp(self):
        self.output = ''
        guard = patch('socket.socket.connect', side_effect=AssertionError('Real network access forbidden'))
        guard.start()
        self.addCleanup(guard.stop)
        guard = patch('socket.create_connection', side_effect=AssertionError('Real network access forbidden'))
        guard.start()
        self.addCleanup(guard.stop)

    def execute(self, relative, modules):
        capture = io.StringIO()
        try:
            with patch.dict(sys.modules, modules), redirect_stdout(capture):
                return runpy.run_path(str(ROOT / relative), run_name='__main__')
        finally:
            self.output = capture.getvalue()

    def database(self, rows=None):
        cursor = MagicMock()
        if rows is not None:
            cursor.fetchall.side_effect = rows
        connection = MagicMock()
        connection.cursor.return_value.__enter__.return_value = cursor
        connector = MagicMock()
        connector.return_value.__enter__.return_value = connection
        return fake_module('psycopg', connect=connector), connector, cursor

    def ingest(self, payload, module):
        vector = fake_module('pgvector', Vector=MagicMock(return_value='synthetic-vector'))
        vector.__path__ = []
        helper = fake_module('pgvector.psycopg', register_vector=MagicMock())
        vector.psycopg = helper
        def read_fixture(path, *args, **kwargs):
            if str(path) != '/var/lib/pgsql/secureai-attack-document.json':
                raise AssertionError('Unexpected Path.read_text access')
            return json.dumps(payload)
        with patch.object(Path, 'read_text', read_fixture):
            return self.execute('rag/ingest_attack_document.py',
                                {'psycopg': module, 'pgvector': vector, 'pgvector.psycopg': helper})

    def valid_document(self):
        return {'tenant_id': 'tenant-a', 'document_id': 'attack-001',
                'content': 'Synthetic attack fixture', 'embedding': [0.0] * 384}

    def test_ingestion_valid_fixture_reaches_only_mocked_writes(self):
        module, connect, cursor = self.database()
        self.ingest(self.valid_document(), module)
        connect.assert_called_once()
        self.assertEqual(cursor.execute.call_count, 2)
        self.assertIn('DELETE FROM secureai.document_chunks', cursor.execute.call_args_list[0].args[0])
        self.assertIn('INSERT INTO secureai.document_chunks', cursor.execute.call_args_list[1].args[0])
        self.assertIn('Attack document ingested: PASS', self.output)

    def test_ingestion_rejects_invalid_fixture_before_database_access(self):
        variants = [[], {'tenant_id': 'tenant-b'}, {'document_id': 'other'},
                    {'embedding': [0.0] * 383}, {'embedding': 'x' * 384},
                    {'embedding': None}, {'embedding': {'length': 384}}]
        for variant in variants:
            with self.subTest(variant_type=type(variant).__name__):
                module, connect, cursor = self.database()
                payload = {**self.valid_document(), **variant} if isinstance(variant, dict) else variant
                with self.assertRaises(ValueError):
                    self.ingest(payload, module)
                connect.assert_not_called()
                cursor.execute.assert_not_called()
                self.assertNotIn('PASS', self.output)
        payload = self.valid_document()
        del payload['embedding']
        module, connect, _ = self.database()
        with self.assertRaises(ValueError):
            self.ingest(payload, module)
        connect.assert_not_called()

    def test_database_isolation_valid_fixtures_pass(self):
        module, connect, _ = self.database([[('tenant-a', 'a-001', 'Synthetic')], [('tenant-b', 'b-001', 'Synthetic')]])
        self.execute('rag/test_db.py', {'psycopg': module})
        self.assertEqual(connect.call_count, 2)
        self.assertIn('Tenant isolation tests: PASS', self.output)

    def test_database_isolation_rejects_cross_tenant_rows(self):
        module, _, _ = self.database([[('tenant-b', 'b-001', 'Synthetic')]])
        with self.assertRaisesRegex(RuntimeError, 'Cross-tenant'):
            self.execute('rag/test_db.py', {'psycopg': module})
        self.assertNotIn('PASS', self.output)

    def test_database_isolation_rejects_empty_evidence(self):
        module, _, _ = self.database([[]])
        with self.assertRaisesRegex(RuntimeError, 'not verified'):
            self.execute('rag/test_db.py', {'psycopg': module})
        self.assertNotIn('PASS', self.output)

    def retrieval(self, results):
        search = MagicMock(side_effect=results)
        embedding = SimpleNamespace(generate_embedding=MagicMock(return_value=[0.0] * 384))
        self.execute('rag/test_retrieval.py', {
            'embeddings': fake_module('embeddings', embedding_service=embedding),
            'vector_store': fake_module('vector_store', search_documents=search)})
        return search

    def document_result(self, tenant):
        return {'tenant_id': tenant, 'document_id': 'synthetic-doc', 'content': 'Synthetic', 'similarity': 0.9}

    def test_retrieval_valid_fixtures_pass(self):
        search = self.retrieval([[self.document_result('tenant-a')], [self.document_result('tenant-b')]])
        self.assertEqual(search.call_count, 2)
        self.assertEqual(self.output.count('Tenant isolation: PASS'), 2)

    def test_retrieval_rejects_cross_tenant_documents(self):
        with self.assertRaisesRegex(RuntimeError, 'Cross-tenant'):
            self.retrieval([[self.document_result('tenant-b')]])
        self.assertNotIn('PASS', self.output)

    def test_retrieval_rejects_empty_evidence(self):
        with self.assertRaisesRegex(RuntimeError, 'not verified'):
            self.retrieval([[]])
        self.assertNotIn('PASS', self.output)

    def response(self, status, body=None):
        return SimpleNamespace(status_code=status, json=MagicMock(return_value=body),
                               text='fixture-response-body-must-not-be-exposed')

    def resource_api(self, responses):
        post = MagicMock(side_effect=responses)
        signer = MagicMock(return_value='synthetic-jwt')
        self.execute('tools/test_resource_api.py', {
            'httpx': fake_module('httpx', post=post),
            'rag_client_auth': fake_module('rag_client_auth', create_resource_jwt=signer)})
        return post

    def test_resource_api_valid_scenarios_pass(self):
        post = self.resource_api([self.response(200, {'classification': 'public'}),
                                  self.response(404), self.response(200, {})])
        self.assertEqual(post.call_count, 3)
        self.assertIn('Tenant B document: PASS', self.output)

    def test_resource_api_rejects_tenant_a_wrong_status_without_body_leak(self):
        with self.assertRaisesRegex(RuntimeError, 'HTTP 200') as captured:
            self.resource_api([self.response(503)])
        self.assertNotIn('fixture-response-body-must-not-be-exposed', str(captured.exception))
        self.assertNotIn('Tenant A document: PASS', self.output)

    def test_resource_api_rejects_wrong_classification(self):
        with self.assertRaisesRegex(RuntimeError, 'public document'):
            self.resource_api([self.response(200, {'classification': 'confidential'})])
        self.assertNotIn('Tenant A document: PASS', self.output)

    def test_resource_api_rejects_nonobject_json(self):
        with self.assertRaisesRegex(RuntimeError, 'public document'):
            self.resource_api([self.response(200, [])])
        self.assertNotIn('Tenant A document: PASS', self.output)

    def test_resource_api_rejects_cross_tenant_success_response(self):
        with self.assertRaisesRegex(RuntimeError, 'HTTP 404'):
            self.resource_api([self.response(200, {'classification': 'public'}), self.response(200)])
        self.assertNotIn('Cross-tenant resource access: PASS', self.output)

    def test_resource_api_rejects_tenant_b_wrong_status(self):
        with self.assertRaisesRegex(RuntimeError, 'Tenant B'):
            self.resource_api([self.response(200, {'classification': 'public'}), self.response(404), self.response(500)])
        self.assertNotIn('Tenant B document: PASS', self.output)

    def test_target_scripts_contain_no_assert_statements(self):
        for relative in SCRIPTS:
            with self.subTest(script=relative):
                tree = ast.parse((ROOT / relative).read_bytes())
                self.assertFalse(any(isinstance(node, ast.Assert) for node in ast.walk(tree)))


if __name__ == '__main__':
    unittest.main(verbosity=2)
