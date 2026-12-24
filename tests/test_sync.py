import unittest

from intelkeeper.feeds import Indicator
from intelkeeper.sync import RETIRED, attribute_uuid, event_uuid, make_plan


def urls(n):
    return [Indicator("url", f"https://bad{i}.example/", "Phishing page", True) for i in range(n)]


def held(indicators, **changes):
    return {attribute_uuid("f", i): {"to_ids": i.detect, "comment": i.comment, **changes} for i in indicators}


class Plan(unittest.TestCase):
    def test_first_run_adds_everything(self):
        self.assertEqual(len(make_plan("f", urls(3), {}).add), 3)

    def test_second_run_changes_nothing(self):
        plan = make_plan("f", urls(3), held(urls(3)))
        self.assertEqual((plan.add, plan.update, plan.retired), ([], [], 0))

    def test_missing_indicator_is_retired_not_deleted(self):
        plan = make_plan("f", urls(9), held(urls(10)))
        self.assertEqual(plan.retired, 1)
        self.assertEqual(plan.update[0][1], {"to_ids": False, "comment": RETIRED + "Phishing page"})

    def test_retired_indicator_is_not_retired_twice(self):
        old = held(urls(1), to_ids=False, comment=RETIRED + "Phishing page")
        self.assertEqual(make_plan("f", [], old).update, [])

    def test_returning_indicator_is_reactivated(self):
        old = held(urls(1), to_ids=False, comment=RETIRED + "Phishing page")
        self.assertEqual(make_plan("f", urls(1), old).update[0][1], {"to_ids": True, "comment": "Phishing page"})

    def test_collapsed_feed_does_not_switch_off_detection(self):
        plan = make_plan("f", urls(5), held(urls(100)))
        self.assertEqual((plan.held, plan.retired, plan.update), (95, 0, []))

    def test_changed_comment_is_updated(self):
        plan = make_plan("f", urls(1), held(urls(1), comment="old"))
        self.assertEqual(plan.update[0][1]["comment"], "Phishing page")

    def test_analyst_decision_survives(self):
        self.assertEqual(make_plan("f", urls(1), held(urls(1), to_ids=False)).update, [])
        plan = make_plan("f", urls(1), held(urls(1), to_ids=False, comment="old"))
        self.assertFalse(plan.update[0][1]["to_ids"])

    def test_ids_are_stable_and_separate_per_feed(self):
        i = urls(1)[0]
        self.assertEqual(event_uuid("f"), event_uuid("f"))
        self.assertNotEqual(attribute_uuid("f", i), attribute_uuid("g", i))
