def test_total():
    total = sum([2, 3])
    assert total == 5
    matches = total == 5
    assert matches
    (total == 5) and record_success()
    record_result(total == 5)
    (record_result if total == 5 else record_failure)(total)
    total < 10
    return total == 5
