"""Bounded private observer. Live execution requires a separate explicit GO."""
import argparse
import json
import queue
import threading
import time
from pathlib import Path

from process_identity import ProcessIdentity

HERE = Path(__file__).resolve().parent


def observe(a, frida, identity_factory=ProcessIdentity, window=45):
    raw = Path(a.output_dir)
    # A fresh directory is the ownership boundary: never reuse old captures.
    raw.mkdir(exist_ok=False)
    q = queue.Queue(maxsize=8)
    session = script = identity = ready = None
    result = {'status': 'ERROR', 'outcome': 'UNKNOWN', 'cleanup': {}, 'evidence_errors': []}

    def write(name, obj):
        try:
            (raw / name).write_text(json.dumps(obj, indent=2), encoding='utf-8')
            return True
        except BaseException:
            result['evidence_errors'].append(name)
            return False

    deadline = time.monotonic() + window

    def rpc(fn, *args, **kwargs):
        cancel = frida.Cancellable()
        timer = threading.Timer(max(.01, min(2, deadline - time.monotonic())), cancel.cancel)
        timer.start()
        try:
            return fn(*args, cancellable=cancel, **kwargs)
        finally:
            timer.cancel()
            timer.join()

    def message(m, data):
        event = m.get('payload') if m.get('type') == 'send' else {'kind': 'ERROR', 'raw': m}
        try:
            q.put_nowait(event)
        except queue.Full:
            pass  # Same bounded, first-event observation as the original driver.

    try:
        identity = identity_factory(a.pid, a.expected_creation_filetime)
        entry = identity.snapshot()
        if not write('identity-entry.json', entry):
            raise RuntimeError('PRIVATE_EVIDENCE_WRITE')
        if not entry['same_instance_alive']:
            raise RuntimeError('IDENTITY_BEFORE_ATTACH')
        session = rpc(frida.get_local_device().attach, a.pid)
        session.on('detached', lambda *args: message(
            {'payload': {'kind': 'ERROR', 'detached': args}, 'type': 'send'}, None))
        script = rpc(session.create_script, (HERE / 'observer.js').read_text(encoding='utf-8'), runtime='qjs')
        script.on('message', message)
        rpc(script.load)
        if not identity.snapshot()['same_instance_alive']:
            raise RuntimeError('IDENTITY_BEFORE_HOOK')
        ready = rpc(script.exports_sync.initialize, json.loads((HERE / 'guards.json').read_text(encoding='utf-8')))
        if ready is None:
            raise RuntimeError('INITIALIZATION_NOT_READY')
        if not write('installation.json', ready):
            raise RuntimeError('PRIVATE_EVIDENCE_WRITE')
        event = q.get(timeout=max(.001, deadline - time.monotonic()))
        if not write('event.json', event):
            raise RuntimeError('PRIVATE_EVIDENCE_WRITE')
        result['status'] = 'PAIR' if event.get('kind') == 'PAIR' else 'ERROR'
    except queue.Empty:
        result['status'] = 'NO_CAPTURE'
    except BaseException as error:
        write('error.json', {'type': type(error).__name__, 'message': str(error)})
    finally:
        deadline = time.monotonic() + 10

        def cleanup(name, fn):
            try:
                fn()
                result['cleanup'][name] = True
            except BaseException as error:
                result['cleanup'][name] = False
                write(name + '-error.json', {'type': type(error).__name__, 'error': str(error)})

        result['cleanup']['code_restored'] = None  # UNKNOWN without completed initialization/readback.
        if script is not None:
            def stop():
                stopped = rpc(script.exports_sync.stop)
                write('restoration-before-session-detach.json', stopped)
                if ready is not None:
                    result['cleanup']['code_restored'] = stopped['post'] == ready['pre']
                if result['status'] == 'NO_CAPTURE':
                    result['status'] = ('REQUEST_ONLY' if stopped.get('request') else
                                        'REPLY_ONLY' if stopped.get('reply') else 'NO_CAPTURE')
            cleanup('stopped', stop)
            cleanup('unloaded', lambda: rpc(script.unload))
        if session is not None:
            cleanup('detached', lambda: rpc(session.detach))
        if identity is not None:
            def alive():
                state = identity.snapshot()
                write('identity-exit.json', state)
                result['cleanup']['same_instance_alive'] = state['same_instance_alive']
            cleanup('identity_checked', alive)
            cleanup('handle_closed', identity.close)

        required = ('stopped', 'code_restored', 'unloaded', 'detached',
                    'identity_checked', 'handle_closed', 'same_instance_alive')
        for name in required:
            result['cleanup'].setdefault(name, None)  # Not acquired/checked is not a successful cleanup.
        result['initialized'] = ready is not None
        result['cleanup_ok'] = all(result['cleanup'][name] is True for name in required)
        if result['initialized'] and result['cleanup_ok'] and not result['evidence_errors']:
            if result['status'] == 'PAIR':
                result['outcome'], result['exit_code'] = 'PAIR_CAPTURED', 0
            elif result['status'] in ('NO_CAPTURE', 'REQUEST_ONLY', 'REPLY_ONLY'):
                result['outcome'], result['exit_code'] = result['status'], 2
        result.setdefault('exit_code', 1)
        if not write('result.json', result):
            result['outcome'], result['exit_code'] = 'UNKNOWN', 1
    # No exception text, process paths, event payloads, pointers or material on stdout.
    print(json.dumps({key: result[key] for key in
                      ('status', 'outcome', 'initialized', 'cleanup_ok', 'exit_code')}))
    return result


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pid', type=int, required=True)
    p.add_argument('--expected-creation-filetime', type=int, required=True)
    p.add_argument('--output-dir', type=Path, required=True,
                   help='new absolute private directory; parent must already exist')
    p.add_argument('--live-GO', action='store_true')
    a = p.parse_args(argv)
    if not a.live_GO or a.pid <= 0 or not 0 < a.expected_creation_filetime < 2**64:
        print(json.dumps({'outcome': 'NOT_STARTED', 'exit_code': 1}))
        return 1
    if not a.output_dir.is_absolute():
        print(json.dumps({'outcome': 'NOT_STARTED', 'exit_code': 1}))
        return 1
    try:
        import frida
        if frida.__version__ != '17.9.3':
            raise RuntimeError('FRIDA_VERSION')
        return observe(a, frida, identity_factory=ProcessIdentity)['exit_code']
    except BaseException:
        print(json.dumps({'outcome': 'UNKNOWN', 'exit_code': 1}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
