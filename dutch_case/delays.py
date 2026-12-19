"""Task E: which questions can still be answered when a challenge arrives after a delay.

By construction this is trivial: content may be erased from the retention floor onward, so a
question that needs the content layer is answerable only for delays under the floor. The
table is fed by a PARAMETER (a list of (label, delay_days)); nothing here is measured or
invented. Use real delays from the source you are modelling."""
from .retention import FLOOR_DAYS

# Which questions need what. From the Task B results: after erasure Q1, Q5, Q6 and Q8 need the
# content layer; Q2, Q3, Q4, Q7 are answered from chained fields. The aggregate record
# (aggregate.py) restores Q5 and Q6 and Q8 P1 only when its cohort cells are not suppressed.
NEEDS_CONTENT = ("Q1", "Q5", "Q6", "Q8")
CHAIN_ONLY = ("Q2", "Q3", "Q4", "Q7")

# PLACEHOLDER, NOT REAL DATA: invented delays to show the table's shape.
PLACEHOLDER_DELAYS = [
    ("placeholder A (not real data)", 30),
    ("placeholder B (not real data)", 150),
    ("placeholder C (not real data)", 184),
    ("placeholder D (not real data)", 400),
]


def answerable(delays, floor=FLOOR_DAYS):
    """[(label, delay_days, content_questions_answerable, chain_questions_answerable)].
    Content is treated as erased from the floor day onward (the worst case: erasure is
    allowed then, not forced), so delay_days >= floor means the content questions are lost."""
    return [(label, d, d < floor, True) for label, d in delays]


def print_answerable(delays, floor=FLOOR_DAYS, out=print):
    out(f"retention floor {floor} days; content treated as erased from day {floor} on")
    out(f"{'challenge arrives':<34}{'delay (days)':>13}  {'content questions':<20}{'chain questions'}")
    for label, d, content_ok, chain_ok in answerable(delays, floor):
        out(f"{label:<34}{d:>13}  {'answerable' if content_ok else 'NOT answerable':<20}"
            f"{'answerable' if chain_ok else 'NOT answerable'}")
    out(f"content questions: {', '.join(NEEDS_CONTENT)}; chain questions: {', '.join(CHAIN_ONLY)}")
