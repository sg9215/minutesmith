"""Deadline parsing: deterministic date expressions, guards, ambiguity notes."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(
    __file__))))

import importlib.util
spec = importlib.util.spec_from_file_location(
    "ms", os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "minutesmith.py"))
ms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ms)

from datetime import date
from util import Case

BASE = date(2026, 12, 10)   # a Thursday


def parse(phrase, base=BASE):
    return ms.try_parse_date_expr(phrase, base)


class TestIsoAndAbsolute(Case):

    def test_iso(self):
        assert parse("2027-02-14") == (date(2027, 2, 14), [])

    def test_iso_past_flagged(self):
        d, notes = parse("2026-01-01")
        assert d == date(2026, 1, 1)
        assert "deadline-past" in notes

    def test_iso_impossible_date(self):
        d, notes = parse("2026-02-29")
        assert d is None
        assert "deadline-invalid" in notes

    def test_iso_out_of_range(self):
        d, notes = parse("2040-01-01")
        assert d is None
        assert "deadline-out-of-range" in notes

    def test_mmdd(self):
        d, notes = parse("12/18")
        assert d == date(2026, 12, 18)
        assert "deadline-inferred-year" in notes

    def test_mmdd_rolls_to_next_year_when_past(self):
        d, _ = parse("01/05")
        assert d == date(2027, 1, 5)

    def test_mmdd_invalid_month(self):
        d, notes = parse("13/05")
        assert d is None
        assert "deadline-invalid" in notes

    def test_month_day_year(self):
        d, notes = parse("March 3, 2027")
        assert d == date(2027, 3, 3)
        assert notes == []

    def test_month_day_without_year_infers(self):
        d, notes = parse("January 5")
        assert d == date(2027, 1, 5)
        assert "deadline-inferred-year" in notes

    def test_day_month_form(self):
        d, notes = parse("22 December")
        assert d == date(2026, 12, 22)
        assert notes == []


class TestRelative(Case):

    def test_today_tonight_tomorrow(self):
        assert parse("today")[0] == BASE
        assert parse("tonight")[0] == BASE
        assert parse("tomorrow")[0] == date(2026, 12, 11)

    def test_weekday_strictly_after_base(self):
        assert parse("friday")[0] == date(2026, 12, 11)
        assert parse("Wednesday")[0] == date(2026, 12, 16)

    def test_weekday_on_that_day_advances(self):
        # 2026-12-10 is a Thursday; "thursday" means next week.
        assert parse("thursday", date(2026, 12, 10))[0] == date(2026, 12, 17)

    def test_next_weekday(self):
        assert parse("next friday")[0] == date(2026, 12, 11)

    def test_end_of_week_from_thursday(self):
        assert parse("end of week")[0] == date(2026, 12, 11)

    def test_end_of_week_from_saturday_rolls_forward(self):
        assert parse("end of week", date(2026, 12, 12))[0] == date(2026, 12, 18)

    def test_eow_and_eom(self):
        assert parse("EOW")[0] == date(2026, 12, 11)
        assert parse("EOM")[0] == date(2026, 12, 31)

    def test_end_of_quarter(self):
        assert parse("end of quarter")[0] == date(2026, 12, 31)
        assert parse("EOQ", date(2026, 5, 2))[0] == date(2026, 6, 30)

    def test_end_of_month(self):
        assert parse("end of month")[0] == date(2026, 12, 31)

    def test_end_of_day(self):
        assert parse("end of day")[0] == BASE

    def test_in_n_days(self):
        assert parse("in 3 days")[0] == date(2026, 12, 13)

    def test_within_n_days(self):
        assert parse("within 2 days")[0] == date(2026, 12, 12)

    def test_in_n_weeks(self):
        assert parse("in 2 weeks")[0] == date(2026, 12, 24)

    def test_in_400_days_out_of_range(self):
        d, notes = parse("in 400 days")
        assert d is None
        assert "deadline-out-of-range" in notes

    def test_next_week(self):
        assert parse("next week")[0] == date(2026, 12, 17)

    def test_next_month_same_day(self):
        assert parse("next month", date(2026, 1, 15))[0] == date(2026, 2, 15)

    def test_next_month_clamped(self):
        assert parse("next month", date(2026, 1, 31))[0] == date(2026, 2, 28)

    def test_the_ordinal_day(self):
        assert parse("the 14th", BASE)[0] == date(2026, 12, 14)

    def test_the_ordinal_day_rolls_month(self):
        assert parse("the 3rd", BASE)[0] == date(2027, 1, 3)

    def test_the_ordinal_invalid_day(self):
        assert parse("the 32nd")[0] is None


class TestMarkerPhrases(Case):

    def test_by_marker(self):
        iso, notes = ms.parse_deadline("I'll send it by Friday.", BASE)
        assert iso == "2026-12-11"

    def test_before_marker(self):
        iso, _ = ms.parse_deadline("We need it before 12/20.", BASE)
        assert iso == "2026-12-20"

    def test_due_on_marker(self):
        iso, _ = ms.parse_deadline("due on the 18th.", BASE)
        assert iso == "2026-12-18"

    def test_no_later_than(self):
        iso, _ = ms.parse_deadline("no later than tomorrow.", BASE)
        assert iso == "2026-12-11"

    def test_marker_with_unparseable_phrase(self):
        iso, notes = ms.parse_deadline("by whenever you get to it.", BASE)
        assert iso is None

    def test_bare_date_in_sentence(self):
        iso, _ = ms.parse_deadline("The review happens next Friday.", BASE)
        assert iso == "2026-12-11"

    def test_deterministic_repeats(self):
        a = ms.parse_deadline("Ship it by end of month.", BASE)
        b = ms.parse_deadline("Ship it by end of month.", BASE)
        assert a == b
