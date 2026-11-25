import unittest
from types import SimpleNamespace

from engine.src.explorer import Explorer


def element(**values):
    base = {
        "tag": "button", "role": "button", "name": "按钮", "type": "",
        "href": "", "label": "", "placeholder": "", "input_name": "",
        "disabled": False, "required": False, "maxlength": None,
        "form_id": "", "form_method": "get", "form_has_submit": False,
        "in_dialog": "", "aria_haspopup": None, "aria_selected": None,
        "options": [], "selected_value": "", "checked": False,
        "selector": "css=button",
    }
    base.update(values)
    return base


def explorer():
    instance = Explorer.__new__(Explorer)
    instance.config = SimpleNamespace(
        target=SimpleNamespace(
            start_url="http://demo.test/",
            allowed_origins=["http://demo.test"],
        ),
        exploration=SimpleNamespace(
            allow_form_submit=False,
            allow_business_mutations=False,
            max_depth=10,
            search_seed="demo",
        ),
    )
    instance.visited_urls = {"http://demo.test/"}
    instance.state_paths = {}
    instance.attempted = set()
    instance.known_ids = []
    instance.global_tab_history = set()
    instance.global_click_history = set()
    instance.start_url = "http://demo.test/"
    instance.storage = SimpleNamespace(list_responses=lambda: [])
    return instance


class ActionEnumerationTests(unittest.TestCase):
    def setUp(self):
        self.explorer = explorer()
        self.state = {"id": "st_0001", "fingerprint": "f1",
                      "url": "http://demo.test/"}

    def test_navigation_and_self_link(self):
        action = self.explorer._build_action(
            self.state, element(tag="a", role="link", name="仪表盘",
                                href="http://demo.test/dashboard")
        )
        self.assertEqual(action["type"], "navigate")
        self.assertEqual(action["priority"], 10)
        self.assertIsNone(self.explorer._build_action(
            {"id": "st_2", "fingerprint": "f2", "url": "http://demo.test/dashboard"},
            element(tag="a", role="link", name="仪表盘",
                    href="http://demo.test/dashboard"),
        ))

    def test_selected_tab_is_skipped(self):
        self.assertIsNone(self.explorer._build_action(
            self.state, element(role="tab", name="销售", aria_selected="true")
        ))
        action = self.explorer._build_action(
            self.state, element(role="tab", name="用户", aria_selected="false")
        )
        self.assertEqual(action["group"], "tab")

    def test_search_fill_and_password(self):
        action = self.explorer._build_action(
            self.state,
            element(tag="input", role="textbox", name="关键词", type="search"),
        )
        self.assertEqual(action["type"], "fill")
        self.assertEqual(action["value"], "demo")
        password = self.explorer._build_action(
            self.state,
            element(tag="input", role="textbox", name="密码", type="password"),
        )
        self.assertIsNone(password["value"])

    def test_business_write_classification(self):
        action = self.explorer._build_action(
            self.state,
            element(tag="button", role="button", name="创建", type="submit",
                    form_id="create-form", form_method="post"),
        )
        self.assertEqual(action["risk"], "business_write")
        self.assertFalse(action["replayable"])


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.explorer = explorer()
        self.state = {"id": "st_0001", "fingerprint": "f1",
                      "url": "http://demo.test/"}
        self.explorer.state_paths = {"st_0001": []}

    def actions(self):
        return [
            {"action_key": "nav", "type": "navigate", "group": "navigation",
             "name": "页面", "risk": "read", "priority": 10},
            {"action_key": "write", "type": "click", "group": "submit",
             "name": "创建", "risk": "business_write", "priority": 70},
            {"action_key": "submit", "type": "click", "group": "search",
             "name": "搜索", "risk": "form_submit", "priority": 36,
             "form_method": "get"},
            {"action_key": "disabled", "type": "click", "group": "other",
             "name": "不可用", "risk": "read", "priority": 50, "disabled": True},
            {"action_key": "external", "type": "navigate", "group": "navigation",
             "name": "外站", "risk": "external_navigation", "priority": 10},
        ]

    def test_default_policy_blocks_writes_and_submits(self):
        allowed, blocked = self.explorer.filter_actions(self.state, self.actions())
        self.assertEqual([item["action_key"] for item in allowed], ["nav"])
        reasons = {item["action_key"]: item["blocked_reason"] for item in blocked}
        self.assertIn("business mutation", reasons["write"])
        self.assertIn("form submission", reasons["submit"])
        self.assertIn("disabled", reasons["disabled"])
        self.assertIn("outside allowed origins", reasons["external"])

    def test_authorization_flags_allow_writes(self):
        self.explorer.config.exploration.allow_form_submit = True
        self.explorer.config.exploration.allow_business_mutations = True
        allowed, blocked = self.explorer.filter_actions(self.state, self.actions())
        keys = {item["action_key"] for item in allowed}
        self.assertIn("write", keys)
        self.assertIn("submit", keys)

    def test_open_dialog_blocks_page_behind(self):
        action = {"action_key": "nav", "type": "click", "group": "navigation",
                  "name": "页面", "risk": "read", "priority": 10, "in_dialog": ""}
        close = {"action_key": "close", "type": "click", "group": "dialog",
                 "name": "关闭", "risk": "read", "priority": 30, "in_dialog": "通知"}
        allowed, blocked = self.explorer.filter_actions(
            self.state, [action, close], {"active_dialog": True}
        )
        self.assertEqual([item["action_key"] for item in allowed], ["close"])
        self.assertIn("dialog is open", blocked[0]["blocked_reason"])

    def test_policy_runs_only_once_per_state_and_action(self):
        self.explorer.attempted.add(("f1", "nav"))
        allowed, _ = self.explorer.filter_actions(self.state, self.actions())
        self.assertNotIn("nav", {item["action_key"] for item in allowed})


if __name__ == "__main__":
    unittest.main()
