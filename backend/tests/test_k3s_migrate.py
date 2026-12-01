from types import SimpleNamespace

from app.cli import k3s_migrate


def test_all_stages_run_in_order(monkeypatch, capsys):
    calls = []
    def fake_run(args, **kwargs):
        calls.append(args[2])
        assert kwargs["stdout"] == k3s_migrate.subprocess.DEVNULL
        assert kwargs["stderr"] == k3s_migrate.subprocess.DEVNULL
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(k3s_migrate.subprocess, "run", fake_run)
    assert k3s_migrate.main() == 0
    assert calls == ["app.cli.production_preflight", "alembic",
                     "app.agents.checkpointer_cli", "app.cli.provision_staging_runtime_role"]
    assert "runtime-role: complete" in capsys.readouterr().out


def test_migration_failure_blocks_later_stages(monkeypatch, capsys):
    calls = []
    def fake_run(args, **kwargs):
        calls.append(args[2])
        return SimpleNamespace(returncode=1 if args[2] == "alembic" else 0)
    monkeypatch.setattr(k3s_migrate.subprocess, "run", fake_run)
    assert k3s_migrate.main() == 1
    assert calls == ["app.cli.production_preflight", "alembic"]
    assert "alembic: failed" in capsys.readouterr().out


def test_checkpoint_failure_category_is_bounded(monkeypatch, capsys):
    def fake_run(args, **kwargs):
        return SimpleNamespace(returncode=14 if args[2] == "app.agents.checkpointer_cli" else 0)
    monkeypatch.setattr(k3s_migrate.subprocess, "run", fake_run)
    assert k3s_migrate.main() == 1
    output = capsys.readouterr().out
    assert "DATABASE_PERMISSION" in output
    assert "runtime-role: starting" not in output
