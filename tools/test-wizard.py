"""Exercise DSM scripts with fixture files only, without changing NAS settings."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1] / 'packaging'
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    cfg = d/'etc/config.json'
    cfg.parent.mkdir()
    (d/'group').write_text('root:x:0:\nusers:x:100:\n研发 团队:x:501:\nVPN:x:502:\n<bad>:x:503:\n')
    (d/'synoinfo.conf').write_text('admin_port_https="5443"\n')
    (d/'resolv.conf').write_text('nameserver 127.0.0.1\nnameserver 192.168.10.30\n')
    ip = d/'ip'
    ip.write_text("""#!/bin/sh
case "$1" in
-4) echo 'default via 192.168.10.1 dev bond0'
    echo '10.77.0.0/16 dev docker0' ;;
-o) echo '1: docker0 inet 10.77.1.1/16'
    echo '2: bond0 inet 192.168.10.10/23' ;;
esac
""")
    ip.chmod(0o755)
    env = dict(os.environ, SYNOPKG_TEMP_LOGFILE=str(d/'result'))
    def run(script, ok=True):
        source = (root/script).read_text().replace('/var/packages/SynoVPN',tmp)
        for name in ('group','resolv.conf','synoinfo.conf'):
            source = source.replace('/etc/'+name, str(d/name))
        source = source.replace('PATH=/usr/syno/bin:', 'PATH='+tmp+':/usr/syno/bin:')
        result = subprocess.run(['sh','-c',source], env=env)
        assert (result.returncode==0)==ok, script

    def wizard():
        run('WIZARD_UIFILES/install_uifile.sh')
        steps = json.loads((d/'result').read_text())
        return {v['key']: v for step in steps for item in step['items'] for v in item.get('subitems',[])}
    fields = wizard()
    assert fields['wizard_origin']['defaultValue']=='https://192.168.10.10:5443'
    assert fields['wizard_dns']['defaultValue']=='192.168.10.30'
    assert fields['wizard_routes']['defaultValue']=='192.168.10.0/23'
    assert fields['wizard_pool']['defaultValue']=='10.78.0.0/24'
    assert fields['wizard_gid_501']['desc']=='研发 团队'
    assert not fields['wizard_gid_100']['defaultValue']
    assert 'wizard_gid_503' not in fields and 'wizard_gid_0' not in fields
    binary = d/'target/bin/synovpn'
    binary.parent.mkdir(parents=True)
    binary.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "'+tmp+'/args"\n')
    binary.chmod(0o755)
    env.update({k:v['defaultValue'] for k,v in fields.items() if isinstance(v['defaultValue'],str)})
    env.update(wizard_domain='vpn.example.com',wizard_gid_100='false')
    run('scripts/postinst',False)
    env.update(wizard_gid_501='true', wizard_gid_502='on')
    run('scripts/postinst')
    assert '研发 团队,VPN' in (d/'args').read_text().splitlines()
    (d/'args').unlink()
    (d/'group').unlink()
    (d/'synoinfo.conf').unlink()
    ip.write_text('#!/bin/sh\nexit 1\n')
    fields=wizard()
    assert 'wizard_groups' in fields and not fields['wizard_origin']['defaultValue']
    cfg.write_text('preserve')
    assert wizard()=={}
    run('scripts/postinst')
    assert cfg.read_text()=='preserve' and not (d/'args').exists()
    print('DSM wizard and postinst checks passed')
