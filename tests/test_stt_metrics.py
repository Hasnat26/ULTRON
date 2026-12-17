from ultron.stt.metrics import cer, normalize, wer


def test_normalize_strips_punct_case_danda():
    assert normalize("  Hello,  World!  ") == "hello world"
    assert normalize("আমি ভালো আছি।") == "আমি ভালো আছি"


def test_wer_cer_known_values():
    assert wer("a b c d", "a b c d") == 0.0
    assert wer("a b c d", "a x c") == 0.5          # 1 substitution + 1 deletion over 4 words
    assert wer("", "") == 0.0 and wer("", "x") == 1.0
    assert cer("abcd", "abxd") == 0.25
    assert cer("আমি", "আমি") == 0.0
