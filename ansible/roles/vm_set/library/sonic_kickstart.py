#!/usr/bin/python

from ansible.module_utils.basic import AnsibleModule
from telnetlib3 import Telnet
import logging
import time
from ansible.module_utils.debug_utils import config_module_logging

config_module_logging('sonic_kickstart')


class EMatchNotFound(Exception):
    def __init__(self, phase, timeout, elapsed):
        super(EMatchNotFound, self).__init__("Match for output isn't found")
        self.phase = phase
        self.timeout = timeout
        self.elapsed = elapsed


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
                raise EMatchNotFound(phase, timeout, round(time.monotonic() - started_at, 3))
        else:
            index = 0

        return index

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
    except Exception as e:
        module.fail_json(msg=str(e))

    module.exit_json(**result)

    return


main()
