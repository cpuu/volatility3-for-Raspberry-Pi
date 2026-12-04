# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

from types import SimpleNamespace

from volatility3.framework import exceptions
from volatility3.plugins.linux import bash as bash_plugin


def _task(pid, comm):
    return SimpleNamespace(
        pid=pid,
        comm=comm,
        add_process_layer=lambda: f"layer_{pid}",
    )


def test_unreadable_task_is_skipped_and_others_are_reported(monkeypatch, caplog):
    """A task whose memory structures cannot be read (e.g. smeared during
    live acquisition) must not abort recovery for the remaining tasks."""
    monkeypatch.setattr(bash_plugin.symbols, "symbol_table_is_64bit", lambda **_: True)
    monkeypatch.setattr(
        bash_plugin.bash.BashIntermedSymbols, "create", lambda *args: "bash_table"
    )
    monkeypatch.setattr(bash_plugin.utility, "array_to_string", lambda comm: comm)

    plugin = object.__new__(bash_plugin.Bash)
    hist_type = SimpleNamespace(relative_child_offset=lambda name: 0)
    plugin._context = SimpleNamespace(
        modules={"kernel": SimpleNamespace(symbol_table_name="vmlinux")},
        symbol_space=SimpleNamespace(get_type=lambda name: hist_type),
    )
    plugin._config = {"kernel": "kernel"}
    monkeypatch.setattr(
        bash_plugin.Bash, "context", property(lambda self: self._context)
    )
    monkeypatch.setattr(bash_plugin.Bash, "config", property(lambda self: self._config))
    monkeypatch.setattr(bash_plugin.Bash, "config_path", "plugins.Bash", raising=False)

    def task_history(self, task, task_name, *args):
        if task.pid == 6085:
            raise exceptions.InvalidAddressException("layer_6085", 0x0)
        return [(0, (task.pid, task_name, None, f"cmd-{task.pid}"))]

    monkeypatch.setattr(bash_plugin.Bash, "_task_history", task_history)

    tasks = [
        _task(1, "systemd"),
        _task(6085, "bash"),
        _task(6090, "bash"),
        _task(6091, "sh"),
    ]
    rows = list(plugin._generator(tasks))

    assert [row[1][0] for row in rows] == [6090, 6091]
    assert "Skipping PID 6085 (bash)" in caplog.text
