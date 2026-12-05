import main


def run_reset(tmp_path, monkeypatch, answer=None, extra=(), running=()):
    log, known = tmp_path / "c.log", tmp_path / "k.txt"
    log.write_text("x\n")
    known.write_text("/usr/bin/curl\n")
    (tmp_path / "snapshots").mkdir()
    monkeypatch.setattr(main, "LOG_PATH", str(log))
    monkeypatch.setattr(main, "KNOWN_PATH", str(known))
    monkeypatch.setattr(main, "_other_monitors", lambda: list(running))
    if answer is not None:
        monkeypatch.setattr("builtins.input", lambda prompt: answer)
    code = main.main(["--reset", *extra])
    return code, log.exists(), known.exists(), (tmp_path / "snapshots").exists()


def test_reset_deletes_log_and_known_but_keeps_snapshots(tmp_path, monkeypatch):
    assert run_reset(tmp_path, monkeypatch, answer="y") == (0, False, False, True)


def test_reset_needs_confirmation(tmp_path, monkeypatch):
    assert run_reset(tmp_path, monkeypatch, answer="")[:3] == (1, True, True)


def test_reset_yes_skips_question(tmp_path, monkeypatch):
    assert run_reset(tmp_path, monkeypatch, extra=["--yes"])[:3] == (0, False, False)


def test_reset_refused_while_monitor_runs(tmp_path, monkeypatch):
    assert run_reset(tmp_path, monkeypatch, extra=["--yes"], running=[123])[:3] == (1, True, True)
