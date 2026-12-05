import os

from spy_vs_spy.programs import KnownPrograms, report
from spy_vs_spy.tracker import Conn, Event, Tracker

ME = "192.168.1.10"


def conn(exe, pid=42, rport=443):
    return Conn("TCP", "OUT", ME, 50000, "93.184.216.34", rport, "", pid, "curl", 0, 0, exe)


def test_new_program_reported_once_and_remembered(tmp_path):
    path = tmp_path / "known.txt"
    known = KnownPrograms(str(path))
    (line,) = known.check(conn("/usr/bin/curl"), 0)
    assert "NEW" in line and "/usr/bin/curl" in line and "first: TCP OUT" in line
    assert known.check(conn("/usr/bin/curl", rport=80), 1) == []

    reloaded = KnownPrograms(str(path))
    assert "/usr/bin/curl" in reloaded and len(reloaded) == 1
    assert reloaded.check(conn("/usr/bin/curl"), 2) == []
    assert reloaded.check(conn("/tmp/curl"), 3) != []  # same name, other path


def test_unidentified_program_is_flagged_but_not_learned(tmp_path):
    known = KnownPrograms(str(tmp_path / "known.txt"))
    (line,) = known.check(conn(""), 0)
    assert "UNKNOWN" in line
    assert len(known) == 0 and known.check(conn(""), 1) != []


def test_comments_and_blank_lines_ignored(tmp_path):
    path = tmp_path / "known.txt"
    path.write_text("# header\n\n/usr/bin/ssh\n")
    assert len(KnownPrograms(str(path))) == 1


def test_report_parses_new_lines_from_log(tmp_path):
    known = KnownPrograms(str(tmp_path / "known.txt"))
    new = known.check(conn("/opt/My App/app"), 0)
    unknown = known.check(conn(""), 0)
    log = ["# spy_vs_spy started", "2026-01-01 00:00:00  OPEN   TCP OUT ...", *new, *unknown]
    found, n_unknown = report(log)
    assert len(found) == 1 and n_unknown == 1
    when, exe, first = found[0]
    assert exe == "/opt/My App/app" and first.startswith("TCP OUT") and "93.184.216.34:443" in first


def test_tracker_calls_on_open_and_logs_its_lines(tmp_path):
    known = KnownPrograms(str(tmp_path / "known.txt"))
    t = Tracker(set(), lambda pid: None, on_open=known.check)
    lines = t.handle(Event("open", "TCP", ME, 1, "8.8.8.8", 443, "OUT", 7, exe="/usr/bin/curl"))
    assert [l.split()[2] for l in lines] == ["OPEN", "NEW"]
    assert "curl (pid 7)" in lines[0]  # name derived from path when process is gone
    assert len(t.handle(Event("open", "TCP", ME, 2, "8.8.8.8", 443, "OUT", 7, exe="/usr/bin/curl"))) == 1


def test_late_pid_identifies_program(tmp_path):
    known = KnownPrograms(str(tmp_path / "known.txt"))
    t = Tracker(set(), lambda pid: None, process_exe=lambda pid: "/usr/sbin/sshd", on_open=known.check)
    first = t.handle(Event("open", "TCP", ME, 22, "10.0.0.7", 6000, "IN"))
    assert "UNKNOWN" in first[1]
    later = t.handle(Event("data", "TCP", ME, 22, "10.0.0.7", 6000, pid=5))
    assert len(later) == 1 and "NEW" in later[0] and "/usr/sbin/sshd" in later[0]


def test_windows_path_basename():
    t = Tracker(set(), lambda pid: None)
    t.handle(Event("open", "TCP", ME, 1, "8.8.8.8", 443, pid=3, exe=r"C:\Program Files\App\app.exe"))
    assert next(iter(t.flows.values())).process == "app.exe"


def test_unknown_summary_reports_at_most_once_a_minute():
    from spy_vs_spy.programs import UnknownSummary

    s = UnknownSummary(start=0.0)
    assert s.due(100.0) == ""          # nothing to report
    s.add(); s.add(2)
    line = s.due(130.0)
    assert "3 connection(s)" in line and "unidentified" in line
    s.add()
    assert s.due(150.0) == ""          # too soon after the last one
    assert "1 connection(s)" in s.due(150.0, force=True)  # e.g. on exit
    assert s.due(400.0) == ""


def test_programs_listed_in_order_seen(tmp_path):
    path = tmp_path / "known.txt"
    known = KnownPrograms(str(path))
    for exe in ("/usr/bin/ssh", "/usr/bin/curl", "/usr/bin/ssh"):
        known.add(exe)
    assert KnownPrograms(str(path)).programs() == ["/usr/bin/ssh", "/usr/bin/curl"]


def test_unknowns_listed_from_log(tmp_path):
    from spy_vs_spy.programs import unknowns

    known = KnownPrograms(str(tmp_path / "known.txt"))
    log = [*known.check(conn("/usr/bin/curl"), 0), "2026-01-01 00:00:00  OPEN   TCP OUT ...",
           *known.check(conn(""), 0)]
    ((when, desc),) = unknowns(line + "\n" for line in log)
    assert desc.startswith("TCP OUT") and "93.184.216.34:443" in desc and "curl (pid 42)" in desc


def test_last_unknown_reads_newest_from_end(tmp_path):
    from spy_vs_spy.programs import last_unknown

    known = KnownPrograms(str(tmp_path / "known.txt"))
    path = tmp_path / "c.log"
    assert last_unknown(str(path)) is None
    old = known.check(conn("", rport=80), 0)[0]
    new = known.check(conn("", rport=8443), 100)[0]
    filler = "2026-01-01 00:00:00  OPEN   TCP OUT  x -> y  firefox\n" * 500
    path.write_text(old + "\n" + filler + new + "\n" + filler)
    when, desc = last_unknown(str(path), chunk=100)  # small chunks: lines span reads
    assert ":8443" in desc
    path.write_text(filler)
    assert last_unknown(str(path), chunk=100) is None


def test_snapshot_copies_existing_files_into_new_folder(tmp_path):
    import pytest
    from spy_vs_spy.programs import snapshot

    known, log = tmp_path / "known_programs.txt", tmp_path / "connections.log"
    known.write_text("/usr/bin/curl\n")
    folder, copied = snapshot([str(known), str(log)], str(tmp_path / "snaps"), now=0)
    assert copied == ["known_programs.txt"]  # log doesn't exist yet
    assert os.path.basename(folder).startswith("spy_vs_spy-snapshot-")

    log.write_text("2026-01-01 00:00:00  OPEN ...\n")
    folder2, copied2 = snapshot([str(known), str(log)], str(tmp_path / "snaps"), now=60)
    assert folder2 != folder and sorted(copied2) == ["connections.log", "known_programs.txt"]
    assert open(os.path.join(folder2, "connections.log")).read() == log.read_text()

    with pytest.raises(FileNotFoundError):
        snapshot([str(tmp_path / "nope")], str(tmp_path / "snaps"))
