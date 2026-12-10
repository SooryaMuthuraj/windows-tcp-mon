from __future__ import annotations

import socket
import sys
from collections import Counter

from dynatrace_extension import Extension, Status, StatusValue

from windows_tcp_mon.tcp_collector import (
    get_process_map,
    get_process_name,
    get_tcp_connections,
    sanitize_dimension,
)


class ExtensionImpl(Extension):
    """Dynatrace Extension 2.0 for Windows TCP dynamic port and connection monitoring."""

    def initialize(self) -> None:
        self.dynamic_port_start = int(self.activation_config.get("dynamic_port_start", 49152))
        self.dynamic_port_end = int(self.activation_config.get("dynamic_port_end", 65535))
        configured_device = str(self.activation_config.get("device_name") or "").strip()
        raw_device = configured_device or socket.gethostname() or "windows-host"
        self.device_name = sanitize_dimension(raw_device)

    def query(self) -> None:
        """Collect Windows TCP connection metrics every minute."""
        self.logger.info("Starting Windows TCP connection collection.")

        connections = get_tcp_connections()
        process_cache: dict[int, str] = get_process_map()

        total_connections = len(connections)
        self.report_metric(
            "custom.win.tcp.connections.total",
            total_connections,
            dimensions={"device": self.device_name},
        )

        dynamic_counts: Counter[tuple[str, str, int, int]] = Counter()
        state_counts: Counter[tuple[str, str, int]] = Counter()
        process_counts: Counter[tuple[str, int]] = Counter()

        for conn in connections:
            proc_name = get_process_name(conn.owning_pid, process_cache)
            state = sanitize_dimension(conn.state)

            state_counts[(state, proc_name, conn.owning_pid)] += 1
            process_counts[(proc_name, conn.owning_pid)] += 1

            if self.dynamic_port_start <= conn.local_port <= self.dynamic_port_end:
                dynamic_counts[(state, proc_name, conn.owning_pid, conn.local_port)] += 1

        for (state, proc_name, pid, port), count in dynamic_counts.items():
            self.report_metric(
                "custom.win.tcp.dynamic_port.connections",
                count,
                dimensions={
                    "device": self.device_name,
                    "state": state,
                    "process": proc_name,
                    "pid": str(pid),
                    "port": str(port),
                },
            )

        for (state, proc_name, pid), count in state_counts.items():
            self.report_metric(
                "custom.win.tcp.connections.state",
                count,
                dimensions={
                    "device": self.device_name,
                    "state": state,
                    "process": proc_name,
                    "pid": str(pid),
                },
            )

        for (proc_name, pid), count in process_counts.items():
            self.report_metric(
                "custom.win.tcp.connections.by_process",
                count,
                dimensions={
                    "device": self.device_name,
                    "process": proc_name,
                    "pid": str(pid),
                },
            )

        self.logger.info(
            "Submitted Windows TCP metrics: total=%d, dynamic_groups=%d, state_groups=%d, process_groups=%d",
            total_connections,
            len(dynamic_counts),
            len(state_counts),
            len(process_counts),
        )

    def fastcheck(self) -> Status:
        """Verify that the extension is running on Windows."""
        if sys.platform != "win32":
            return Status(StatusValue.ERROR, "This extension only supports Windows hosts.")
        return Status(StatusValue.OK)


def main() -> None:
    ExtensionImpl(name="windows_tcp_mon").run()


if __name__ == "__main__":
    main()
