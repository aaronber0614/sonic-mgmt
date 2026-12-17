#!/usr/bin/python

from ansible.module_utils.basic import AnsibleModule
from telnetlib3 import Telnet
import logging
import re
import time
from ansible.module_utils.debug_utils import config_module_logging

config_module_logging('sonic_kickstart')


class EMatchNotFound(Exception):
    def __init__(self, phase, timeout, elapsed, startup_diagnostics=None):
        super(EMatchNotFound, self).__init__("Match for output isn't found")
        self.phase = phase
        self.timeout = timeout
        self.elapsed = elapsed
        self.startup_diagnostics = startup_diagnostics


def parse_startup_snapshot(output):
    units = {'swss.service', 'syncd.service', 'database.service', 'interfaces-config.service'}
    allowed_values = {
        'ActiveState': {'active', 'reloading', 'inactive', 'failed', 'activating',
                        'deactivating', 'maintenance', 'refreshing'},
        'Result': {'success', 'resources', 'timeout', 'exit-code', 'signal', 'core-dump',
                   'watchdog', 'start-limit-hit', 'oom-kill', 'protocol', 'exec-condition'},
    }
    result = {'status': 'partial_snapshot', 'units': {}, 'containers': {}}
    text = output.decode('ascii', errors='replace')
    for block in re.split(r'\r?\n\r?\n', text):
        fields = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
        unit = fields.get('Id')
        if unit in units:
            result['units'][unit] = {}
            for key, value in fields.items():
                if value in allowed_values.get(key, set()):
                    result['units'][unit][key] = value
                elif key == 'ExecMainStatus' and re.fullmatch(r'\d{1,3}', value) and int(value) <= 255:
                    result['units'][unit][key] = int(value)
    for line in text.splitlines():
        match = re.fullmatch(r'__SONIC_KICKSTART_(SYSTEMCTL|DOCKER)_RC__(\d{1,3})', line)
        if match and int(match[2]) <= 255:
            result[match[1].lower() + '_rc'] = int(match[2])
        match = re.fullmatch(
            r'__SONIC_KICKSTART_CONTAINER__/(swss|syncd|database) '
            r'(created|running|paused|restarting|removing|exited|dead) '
            r'(-?\d{1,10}) (\d{1,10}) (true|false)', line)
        if match:
            result['containers'][match[1]] = {
                'status': match[2], 'exit_code': int(match[3]),
                'restart_count': int(match[4]), 'oom_killed': match[5] == 'true',
            }
    if (set(result['units']) == units
            and all(len(properties) == 3 for properties in result['units'].values())
            and len(result['containers']) == 3
            and result.get('systemctl_rc') == 0 and result.get('docker_rc') == 0):
        result['status'] = 'complete'
    return result


class SerialSession(object):
    def __init__(self, port):
        logging.debug('Starting')
        self.tn = Telnet('127.0.0.1', port)  # nosemgrep: telnetlib
        self.tn.write(b"\r\n")

        return

    def __del__(self):
        self.cleanup()

        return

    def cleanup(self):
        if self.tn:
            self.tn.close()
            self.tn = None

        return

    def pair(self, action, wait_for, timeout=60, phase='command'):
        logging.debug('Console phase=%s timeout=%s', phase, timeout)
        self.tn.write(b"%s\n" % action.encode('ascii'))
        if wait_for is not None:
            started_at = time.monotonic()
            index, _, _ = self.tn.expect(
                [x.encode('ascii') for x in wait_for], timeout)
            logging.debug('Console phase=%s match_index=%s', phase, index)
            if index == -1:
                elapsed = round(time.monotonic() - started_at, 3)
                diagnostics = self.collect_startup_diagnostics() if phase == 'swss_readiness' else None
                raise EMatchNotFound(phase, timeout, elapsed, diagnostics)
        else:
            index = 0

        return index

    def collect_startup_diagnostics(self):
        # Interrupt only the already-failed readiness loop; never continue configuration.
        try:
            self.tn.write(b'\x03\n')
            index, _, _ = self.tn.expect([rb'(?m)^[^\r\n]*# ?$'], 5)
            if index == -1:
                return {'status': 'prompt_timeout'}
            self.tn.write(
                b'timeout 5s systemctl show --no-pager -p Id -p ActiveState -p Result -p ExecMainStatus '
                b'swss.service syncd.service database.service interfaces-config.service; '
                b'printf "\\n__SONIC_KICKSTART_SYSTEMCTL_RC__%s\\n" "$?"; '
                b'timeout 5s docker inspect --format '
                b"'__SONIC_KICKSTART_CONTAINER__{{.Name}} {{.State.Status}} {{.State.ExitCode}} "
                b"{{.RestartCount}} {{.State.OOMKilled}}' swss syncd database; "
                b'printf "\\n__SONIC_KICKSTART_DOCKER_RC__%s\\n" "$?"; '
                b'printf "\\n__SONIC_KICKSTART_END__\\n"\n')
            index, _, output = self.tn.expect([rb'(?m)^__SONIC_KICKSTART_END__\r?$'], 15)
            if index == -1:
                return {'status': 'snapshot_timeout'}
            return parse_startup_snapshot(output)
        except EOFError:
            return {'status': 'console_eof'}
        except OSError:
            return {'status': 'console_io_error'}

    def login(self, user, passwords):
        while True:
            index = self.pair('\r', [r'login:', r'assword:'], 300, phase='login_prompt')
            if index == 0:
                break

        for password in passwords:
            index = self.pair(user, [r'assword:', r'\$', r'\#'], phase='login_username')
            if index == 0:
                index = self.pair(password, [r'login:', r'\$', r'\#'], phase='login_password')
                if index == 1:
                    break

        return

    def configure(self, seq):
        self.pair('sudo bash', [r'#'], phase='privilege_escalation')
        for cmd in seq:
            if len(cmd) == 3:
                (phase, action, wait_for) = cmd
                self.pair(action, wait_for, phase=phase)
            else:
                (phase, action, wait_for, timeout) = cmd
                self.pair(action, wait_for, timeout, phase=phase)
        self.pair('exit', [r'\$', r'\#'], phase='leave_root_shell')

        return

    def logout(self):
        self.pair('exit', [r'login:'], phase='logout')

        return


def session(new_params):
    seq = [
        ('swss_readiness', 'while true; do if [ $(systemctl is-active swss) == "active" ]; then break; fi; '
         'echo $(systemctl is-active swss); sleep 1; done', [r'#'], 180),
    ]

    seq.extend([
        ('stop_dhcp', 'pkill dhclient', [r'#']),
        ('set_hostname', 'hostname %s' % str(new_params['hostname']), [r'#']),
        ('update_hosts', 'if grep -q "sonic" /etc/hosts; then sed -i s:sonic:%s: /etc/hosts; \
            else echo "127.0.0.1 %s" >> /etc/hosts; fi' %
            (str(new_params['hostname']), str(new_params['hostname'])), [r'#']),
        ('set_management_address', 'ifconfig eth0 %s' % str(new_params['mgmt_ip']), [r'#']),
        ('check_management_address', 'ifconfig eth0', [r'#']),
        ('set_management_route', 'ip route add 0.0.0.0/0 via %s table default' %
         str(new_params['mgmt_gw']), [r'#']),
        ('check_management_route', 'ip route', [r'#']),
        ('announce_management_address', 'arping -c 2 -U -P -I eth0 %s' %
         str(new_params['mgmt_ip']).split("/")[0], [r'#']),
        ('change_password', 'echo %s:%s | chpasswd' %
         (str(new_params['login']), str(new_params['new_password'])), [r'#']),
    ])
    # For multi-asic VS there is no default config generated.
    # interfaces-config service will not add eth0 IP address as there
    # no default config. Multiple SWSS service will not start until
    # topology service is loaded. Hence remove swss check and proceed
    # with eth0 IP address assignment.
    if int(new_params['num_asic']) > 1:
        seq.pop(0)

    ss = SerialSession(new_params['telnet_port'])
    ss.login(new_params['login'], new_params['passwords'])
    ss.configure(seq)
    ss.logout()
    ss.cleanup()

    return


def core(module):
    session(module.params)

    return {'kickstart_code': 0, 'changed': True, 'msg': 'Kickstart completed'}


def main():

    module = AnsibleModule(argument_spec=dict(
        telnet_port=dict(required=True),
        login=dict(required=True),
        passwords=dict(required=True, type='list', no_log=True),
        hostname=dict(required=True),
        mgmt_ip=dict(required=True),
        mgmt_gw=dict(required=True),
        new_password=dict(required=True, no_log=True),
        num_asic=dict(required=True),
    ))

    try:
        result = core(module)
    except EOFError:
        result = {'kickstart_code': -1, 'changed': False,
                  'msg': 'EOF during the chat'}
    except EMatchNotFound as e:
        result = {'kickstart_code': -1, 'changed': False,
                  'msg': "Match for output isn't found",
                  'kickstart_phase': e.phase,
                  'wait_timeout_seconds': e.timeout,
                  'wait_elapsed_seconds': e.elapsed}
        if e.startup_diagnostics is not None:
            result['startup_diagnostics'] = e.startup_diagnostics
    except Exception as e:
        module.fail_json(msg=str(e))

    module.exit_json(**result)

    return


main()
