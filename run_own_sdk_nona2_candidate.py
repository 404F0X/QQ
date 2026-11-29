"""Maintained fresh nonA2 full-frame caller. --run requires separate actual GO.

Private JSON: business_uin(uint64, includes0), machine_id_hex(installed UTF8),
bridge_path/worker_bridge_path(absolute), loader_profile, task_root(existing
physical G directory), state_id(fresh), host/port(explicit), connection_index
(Own uint32 input), overall_timeout(0..120s), optional init_config:{appid:String}.
No AuthDTO/login profile/session ID/peer/OneBot token. Routing and ping UIN are0.
appid absent/null/empty/'0' uses Source0x20067C69, not observed current Native appid.
Feature4 M/W Boundary remains a real failure; this entry does not bypass it.
Programmatic run_live(config, business_data_sink=...) returns owning private data;
the caller owns durable writes. This CLI prints summaries only, never raw data.
"""
import argparse
import json


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, help='explicit private configuration JSON')
    parser.add_argument('--run', action='store_true', help='one actual attempt; separate GO required')
    args = parser.parse_args(argv)
    try:
        from own_sdk_nona2_bindings import read_live_config, run_live
        config = read_live_config(args.config)
        if not args.run:
            result = {'status': 'CONFIG_VALIDATED_NOT_EXECUTED', 'runtime': 'NOT_RUN'}
        else:
            actual, persistence = run_live(config)
            completion = actual.completion
            result = dict(status='COMPLETION_RETURNED', outcome=completion.outcome,
                stage=completion.stage, code=completion.code, cache_updated=completion.cache_updated,
                consumption=actual.data.consumption,
                persistence=persistence)
    except Exception as error:
        print(json.dumps({'status': 'FAILED' if args.run else 'BLOCKED',
                          'error_type': type(error).__name__}))
        return 1
    print(json.dumps(result))
    return 1 if result.get('outcome') == 'failed' else 0


if __name__ == '__main__':
    raise SystemExit(main())
