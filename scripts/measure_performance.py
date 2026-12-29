"""Measure one full scan: wall time, memory and processor time.

    python scripts/measure_performance.py scratch/perf-corpus [--jobs N] [--format html]

Run it several times (each run is a fresh process, so nothing is cached between runs). `--jobs` is
passed to `scan()`: 1 (the default here) parses in this process, 0 decides automatically as the
command line does, a larger number allows that many worker processes.

Two memory figures are printed. `peak_memory` is the peak working set of this process as Windows
reports it (`GetProcessMemoryInfo`); on other systems it is `ru_maxrss`. It includes the
interpreter and all imported modules, but not the worker processes. `all_processes` is the peak
committed memory of this process and its workers together, and `cpu` the processor time they used
together; both come from a Windows job object that this script puts itself into, and are printed
as `n/a` where that is not possible.
"""

from __future__ import annotations

import argparse
import ctypes
import sys
import time
from pathlib import Path
from typing import Any


def peak_memory_bytes() -> int:
    if sys.platform == "win32":
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        if not psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
            raise ctypes.WinError(ctypes.get_last_error())
        return int(counters.PeakWorkingSetSize)
    import resource

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(peak if sys.platform == "darwin" else peak * 1024)


class ProcessGroup:
    """This process and every process it starts, as one Windows job object."""

    _EXTENDED_LIMIT_INFORMATION = 9
    _BASIC_ACCOUNTING_INFORMATION = 1

    def __init__(self) -> None:
        self._job: Any = None
        self._kernel32: Any = None
        if sys.platform != "win32":
            return
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.QueryInformationJobObject.restype = wintypes.BOOL
        kernel32.QueryInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.LPVOID,
        ]
        job = kernel32.CreateJobObjectW(None, None)
        if job and kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess()):
            self._job = job
            self._kernel32 = kernel32

    def _query(self, information_class: int, structure: Any) -> bool:
        if self._job is None:
            return False
        return bool(
            self._kernel32.QueryInformationJobObject(
                self._job, information_class, ctypes.byref(structure), ctypes.sizeof(structure), None
            )
        )

    def peak_committed_bytes(self) -> int | None:
        """Largest amount of memory committed by all processes of the group at one moment."""
        from ctypes import wintypes

        class BasicLimit(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class IoCounters(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong),
            ]

        class ExtendedLimit(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimit),
                ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        information = ExtendedLimit()
        if not self._query(self._EXTENDED_LIMIT_INFORMATION, information):
            return None
        return int(information.PeakJobMemoryUsed)

    def cpu_seconds_and_processes(self) -> tuple[float, int] | None:
        """Processor time used by all processes of the group, and how many processes there were."""
        from ctypes import wintypes

        class BasicAccounting(ctypes.Structure):
            _fields_ = [
                ("TotalUserTime", ctypes.c_longlong),
                ("TotalKernelTime", ctypes.c_longlong),
                ("ThisPeriodTotalUserTime", ctypes.c_longlong),
                ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
                ("TotalPageFaultCount", wintypes.DWORD),
                ("TotalProcesses", wintypes.DWORD),
                ("ActiveProcesses", wintypes.DWORD),
                ("TotalTerminatedProcesses", wintypes.DWORD),
            ]

        information = BasicAccounting()
        if not self._query(self._BASIC_ACCOUNTING_INFORMATION, information):
            return None
        seconds = (information.TotalUserTime + information.TotalKernelTime) / 10_000_000
        return seconds, int(information.TotalProcesses)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("target", type=Path)
    parser.add_argument("--format", default="", help="also render this report format (json, sarif, junit, html, table)")
    parser.add_argument("--jobs", type=int, default=1, help="passed to scan(): 1 = this process, 0 = automatic")
    arguments = parser.parse_args()

    group = ProcessGroup()
    started = time.perf_counter()
    from configsentry import Config, scan
    from configsentry.output import render

    imported = time.perf_counter()
    config = Config()
    result = scan(arguments.target, config, jobs=arguments.jobs)
    scanned = time.perf_counter()
    rendered_bytes = 0
    if arguments.format:
        rendered_bytes = len(render(arguments.format, result, config))
    finished = time.perf_counter()

    committed = group.peak_committed_bytes()
    used = group.cpu_seconds_and_processes()
    together = "n/a" if committed is None else f"{committed / 1e6:.0f} MB"
    cpu = "n/a" if used is None else f"{used[0]:.2f}s in {used[1]} processes"
    slowest = sorted(result.stats["rule_timings"].items(), key=lambda item: -item[1])[:3]
    print(
        f"files={result.stats['files']} resources={result.stats['resources']} findings={len(result.findings)} "
        f"jobs={arguments.jobs} workers={result.stats['parse_workers']} "
        f"from_workers={result.stats['files_from_workers']} "
        f"import={imported - started:.2f}s scan={scanned - imported:.2f}s "
        f"render[{arguments.format or '-'}]={finished - scanned:.2f}s ({rendered_bytes / 1e6:.1f} MB) "
        f"total={finished - started:.2f}s peak_memory={peak_memory_bytes() / 1e6:.0f} MB "
        f"all_processes={together} cpu={cpu} "
        f"slowest_rules={[(rule, round(seconds, 2)) for rule, seconds in slowest]}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
