"""Resource records from one serial, dedicated native-evaluation worker process.

The historical evaluator and checkpoint restorer own their CUDA peak counters.
Their original receipts contain peaks for the respective inner intervals.
"""
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
import re
import resource
import sys
from time import perf_counter_ns


STAGES = ('load', 'transfer', 'load_and_transfer', 'checkpoint_restore', 'evaluate', 'update',
          'verify_parent', 'publish')
_NESTED_PEAK_OWNERS = {'evaluate': 'historical_evaluator', 'checkpoint_restore': 'historical_checkpoint_reload'}


def _host_rss():
    # getrusage is a process-lifetime high-water mark, including earlier stages.
    high = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak = high if sys.platform == 'darwin' else high * 1024 if sys.platform.startswith('linux') else None
    current = None
    if sys.platform.startswith('linux'):
        try:
            for line in Path('/proc/self/status').read_text('ascii').splitlines():
                if line.startswith('VmRSS:'):
                    fields = line.split()
                    if len(fields) == 3 and fields[1].isdigit() and fields[2] == 'kB':
                        current = int(fields[1]) * 1024
                    break
        except OSError:
            pass
    return {'resident_bytes': current, 'process_lifetime_peak_rss_bytes': peak}


class ResourceProfile:
    """Time fixed stages when they actually run. One instance covers one worker."""
    def __init__(self, device):
        self.device = str(device)
        self._cuda = None
        self._cuda_device = None
        self._sync = None
        if self.device == 'mps' or self.device == 'mps:0':
            import torch
            self._sync = torch.mps.synchronize
        elif re.fullmatch(r'cuda(:[0-9]+)?', self.device):
            import torch
            self._cuda = torch.cuda
            if self.device == 'cuda':
                self.device = f'cuda:{torch.cuda.current_device()}'
            try:
                props = self._cuda.get_device_properties(self.device)
            except (RuntimeError, OSError, AssertionError):
                # Device telemetry can fail independently of the numerical operation.
                self._cuda_device = {'status': 'unavailable'}
            else:
                self._cuda_device = {'status': 'observed', 'model_name': props.name,
                                     'total_memory_bytes': props.total_memory,
                                     'compute_capability': [props.major, props.minor]}
            self._sync = lambda: self._cuda.synchronize(self.device)
        elif self.device != 'cpu':
            raise ValueError('Expected a single CPU, CUDA or MPS device')
        self._rows = {}
        self._running = False
        self._first = None
        self._last = None

    def _cuda_current(self):
        return {'allocated_bytes': int(self._cuda.memory_allocated(self.device)),
                'reserved_bytes': int(self._cuda.memory_reserved(self.device))}

    @contextmanager
    def stage(self, name, *, historical_peak_owner=None):
        if name not in STAGES or self._running or name in self._rows:
            raise ValueError('Expected a fresh, non-overlapping representative workload stage')
        if historical_peak_owner is not None and (name, historical_peak_owner) != ('update', 'historical_training_segments'):
            raise ValueError('Unknown historical peak counter owner for this stage')
        if ((name == 'load_and_transfer' and ('load' in self._rows or 'transfer' in self._rows)) or
                (name in ('load', 'transfer') and 'load_and_transfer' in self._rows)):
            raise ValueError('Combined load and transfer cannot also be measured separately')
        self._running = True
        entered = perf_counter_ns()
        if self._first is None:
            self._first = entered
        peak_owner = historical_peak_owner or _NESTED_PEAK_OWNERS.get(name, 'outer_stage')
        row = {'status': 'baseline_failed', 'operation_wall_ns': None,
               'host': {'before': None, 'after': None}, 'cuda': None}
        self._rows[name] = row
        start = None
        device_stage = name != 'verify_parent'
        try:
            if device_stage and self._sync:
                self._sync()
            row['host']['before'] = _host_rss()
            if device_stage and self._cuda is not None:
                if peak_owner == 'outer_stage':
                    self._cuda.reset_peak_memory_stats(self.device)
                row['cuda'] = {'before': self._cuda_current(), 'after': None, 'peak_owner': peak_owner,
                               'peak_allocated_bytes': None, 'peak_reserved_bytes': None}
            start = perf_counter_ns()
            row['status'] = 'operation_failed'
            yield
            row['status'] = 'final_measurement_failed'
            # Queued device work belongs to this stage. An entry synchronization
            # and subsequent metric queries have their own overhead outside it.
            if device_stage and self._sync:
                self._sync()
            row['operation_wall_ns'] = perf_counter_ns() - start
            row['host']['after'] = _host_rss()
            if device_stage and self._cuda is not None:
                cuda = row['cuda']
                cuda['after'] = self._cuda_current()
                if peak_owner == 'outer_stage':
                    cuda['peak_allocated_bytes'] = int(self._cuda.max_memory_allocated(self.device))
                    cuda['peak_reserved_bytes'] = int(self._cuda.max_memory_reserved(self.device))
            row['status'] = 'completed'
        finally:
            end = perf_counter_ns()
            row['stage_wall_ns'] = end - entered
            row['host_wall_since_body_start_ns'] = end - start if start is not None else None
            self._last = end
            self._running = False

    def report(self):
        if self._running:
            raise ValueError('Cannot finalize a report during an active measurement')
        return {'schema': 'native-representative-resources/2', 'device': self.device,
                'cuda_device': deepcopy(self._cuda_device),
                'clock': 'monotonic_perf_counter_ns',
                'observed_phase_span_ns': None if self._first is None else self._last - self._first,
                'scope': {'span': 'First stage entry to last stage exit, including instrumentation and interstage work',
                          'operation': 'Operation wall time through final device synchronization; excludes baseline and final sampling',
                          'host': 'One worker process. Before/after RSS from Linux procfs when available. Peak is process-lifetime',
                          'cuda': 'PyTorch allocator on the selected device. Stage-owned peaks include baseline allocations. Historical evaluation, checkpoint reload and complete-evidence training segments own their inner peaks',
                          'missing': 'An unobserved stage or unavailable measurement is null'},
                'stages': {name: deepcopy(self._rows.get(name)) for name in STAGES}}
