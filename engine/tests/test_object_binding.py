import unittest
from engine.src.object_binding import bind_endpoint, resource_objects, entity_for_field


def endpoint(path, method="POST", callsites=None, variants=None):
    return {
        "endpoint_id": "ep_test",
        "method": method,
        "path_template": path,
        "operation_name": None,
        "callsites": callsites or [],
        "request_variants": variants or [],
        "evidence_refs": ["ev_1"],
    }


class ObjectBindingTests(unittest.TestCase):
    def test_stop_endpoint_binds_execution_id(self):
        api = bind_endpoint(
            endpoint("/rest/executions/{executionId}/stop"),
            [{"id": "cs_1", "param_sources_json": [
                {"name": "executionId", "role": "path", "expr": "executionId"},
            ], "body_fields_json": []}],
        )
        self.assertEqual(api["target_entity"], "Execution")
        target = api["objects"][0]
        self.assertEqual(target["role"], "target")
        self.assertEqual(target["fields"][0]["name"], "id")
        self.assertEqual(target["fields"][0]["source"], "path_param")
        self.assertEqual(target["fields"][0]["required"], "yes")
        self.assertEqual(target["fields"][0]["confidence"], "high")

    def test_parent_project_and_folder_create(self):
        api = bind_endpoint(
            endpoint("/rest/projects/{projectId}/folders", callsites=["cs_2"]),
            [{"id": "cs_2", "param_sources_json": [
                {"name": "projectId", "role": "path", "expr": "projectId"},
            ], "body_fields_json": [
                {"name": "name", "value_kind": "identifier"},
                {"name": "parentFolderId", "value_kind": "identifier"},
            ]}],
        )
        objects = {obj["entity"]: obj for obj in api["objects"] if obj["role"] in {"target", "parent"}}
        self.assertEqual(api["target_entity"], "Folder")
        self.assertIn("Project", objects)
        project_fields = {f["name"]: f for f in objects["Project"]["fields"]}
        self.assertEqual(project_fields["id"]["source"], "path_param")
        folder_fields = {f["name"]: f for f in objects["Folder"]["fields"]}
        self.assertEqual(folder_fields["name"]["source"], "body_field")
        related_folders = [obj for obj in api["objects"]
                           if obj["entity"] == "Folder" and obj["role"] == "related"]
        self.assertTrue(related_folders)
        self.assertEqual(related_folders[0]["fields"][0]["name"], "id")

    def test_generic_id_is_medium_not_high(self):
        api = bind_endpoint(
            endpoint("/rest/workflows/{id2}", "GET"),
            [{"id": "cs_3", "param_sources_json": [], "body_fields_json": []}],
        )
        self.assertEqual(api["target_entity"], "Workflow")
        field = api["objects"][0]["fields"][0]
        self.assertEqual(field["name"], "id")
        self.assertEqual(field["confidence"], "medium")

    def test_body_reference_creates_related_object(self):
        api = bind_endpoint(
            endpoint("/rest/workflows", callsites=["cs_4"]),
            [{"id": "cs_4", "param_sources_json": [], "body_fields_json": [
                {"name": "projectId", "value_kind": "identifier"},
                {"name": "name", "value_kind": "identifier"},
            ]}],
        )
        objects = {obj["entity"]: obj for obj in api["objects"]}
        self.assertIn("Workflow", objects)
        self.assertIn("Project", objects)
        project_fields = {f["name"]: f for f in objects["Project"]["fields"]}
        self.assertIn("id", project_fields)
        workflow_fields = {f["name"]: f for f in objects["Workflow"]["fields"]}
        self.assertIn("name", workflow_fields)

    def test_observed_fields_are_merged(self):
        api = bind_endpoint(
            endpoint("/rest/tags", variants=[{
                "request_ids": ["req_1"],
                "query_fields": [{"name": "limit", "sample": "10"}],
                "body_fields": ["name"],
            }]),
            [{"id": "cs_5", "param_sources_json": [], "body_fields_json": []}],
        )
        fields = {f["name"]: f for f in api["objects"][0]["fields"]}
        self.assertEqual(fields["name"]["source"], "observed_body")
        self.assertNotIn("limit", fields)

    def test_unknown_path_does_not_invent_entity(self):
        api = bind_endpoint(endpoint("/rest"), [])
        self.assertEqual(api["target_entity"], "Unknown")
        self.assertTrue(api["unknowns"])


class EntityTests(unittest.TestCase):
    def test_resource_objects(self):
        resources = resource_objects("/rest/projects/{projectId}/folders/{folderId}/tree")
        self.assertEqual([item["entity"] for item in resources], ["Project", "Folder"])

    def test_field_entity(self):
        self.assertEqual(entity_for_field("executionId")[0], "Execution")
        self.assertEqual(entity_for_field("sourceWorkflowId")[0], "Workflow")
        self.assertIsNone(entity_for_field("id2")[0])


if __name__ == "__main__":
    unittest.main()
