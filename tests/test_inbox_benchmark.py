import numpy as np

from ml.inbox_benchmark import Case, budget_offset, measure, prepare_cases


def test_a_benign_link_cannot_get_credit_for_detecting_phishing():
    cases = [Case("public_benign_link", ["https://example.test/receipt"]),
             Case("public_phishing_link", ["https://example.test/receipt", "https://example.invalid/fixture"], "https://example.invalid/fixture")]
    rows = np.array([[0.7, -np.inf, -np.inf, -np.inf],
                     [0.8, 0.3, -np.inf, 0.3]])
    result = measure(cases, rows, (0.6, 0.5))
    assert result["false_alerts"] == 1
    assert result["phishing_caught"] == 0
    assert result["phishing_email_alerted_only_by_benign_link"] == 1
    assert measure(cases, rows, (0.6, 0.3))["phishing_caught"] == 1


def test_budget_does_not_split_tied_scores():
    margins = np.array([0.75, 0.5, 0.5, *([-np.inf] * 997)])
    assert np.count_nonzero(margins >= budget_offset(margins, 2)) == 1
    assert np.count_nonzero(margins >= budget_offset(margins, 3)) == 3


def test_email_parser_keeps_the_label_on_the_right_url():
    positive = "https://example.invalid/fixture?x=1&y=2"
    cases = [Case("public_phishing_link", ["https://example.test/receipt", positive], positive)]
    targets, index, coverage = prepare_cases(cases)
    assert coverage["phishing_not_extracted"] == 0
    assert len(targets) == 2
    assert [(target.canonical, flagged) for target, (_, _, flagged) in zip(targets, index, strict=True)] == [
        ("https://example.test/receipt", False), (positive, True),
    ]
