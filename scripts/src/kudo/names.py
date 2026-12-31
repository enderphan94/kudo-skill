"""What the names of services mean. They are the names of Nmap 7.993, and of the restricted build of Nerva.

A name without a rule in this file is an open question, never a clean result, also if Nmap knows it. Until version
0.2.7 that was not so: kudo had rules for 149 of the 2,727 names, and called the other ones harmless without a word.
names.txt holds every name that this version of Nmap can report. The image makes it from Nmap, and is not built if the
list has changed, so that somebody looks at the new names.
"""

from __future__ import annotations

import re
from functools import cache

# Services that send a login or the whole session as clear text, and that cannot switch to TLS
CLEAR = {
    "telnet": "Telnet", "telnet-proxy": "Telnet", "tn3270": "Telnet for mainframes", "login": "rlogin", "shell": "rsh",
    "exec": "rexec", "rexec": "rexec", "vnc": "VNC", "nuuo-vnc": "VNC", "pop2": "POP2", "pop3pw": "poppassd",
    "cvspserver": "The CVS server", "asterisk": "The Asterisk manager", "james-admin": "The administration of James",
    "irc": "IRC", "irc-proxy": "IRC", "uucp": "UUCP", "zftp-admin": "The administration of an FTP server",
}  # fmt: skip
# Services that can switch to TLS after the start. Whether this one does is a result of testssl.sh
UPGRADE = {
    "ftp": "FTP", "ftp-proxy": "FTP", "pop3": "POP3", "pop3-proxy": "POP3", "imap": "IMAP", "imap-proxy": "IMAP",
    "smtp": "SMTP", "smtp-proxy": "SMTP", "submission": "SMTP", "ldap": "LDAP", "nntp": "NNTP", "nntp-proxy": "NNTP",
    "sieve": "ManageSieve", "xmpp": "XMPP", "xmpp-client": "XMPP", "xmpp-server": "XMPP", "jabber": "XMPP",
}  # fmt: skip
# How testssl.sh calls the start of TLS for them
STARTTLS = {
    "smtp": "smtp", "smtp-proxy": "smtp", "submission": "smtp", "imap": "imap", "imap-proxy": "imap", "pop3": "pop3",
    "pop3-proxy": "pop3", "ftp": "ftp", "ftp-proxy": "ftp", "ldap": "ldap", "postgresql": "postgres",
    "greenplum": "postgres", "pgbouncer": "postgres", "mysql": "mysql", "nntp": "nntp", "nntp-proxy": "nntp",
    "sieve": "sieve", "xmpp": "xmpp", "xmpp-client": "xmpp", "jabber": "xmpp", "xmpp-server": "xmpp-server",
}  # fmt: skip
# Databases, caches and message queues
DATABASES = set(
    "4d-server activemq adabas adabas-d amqp apachemq ca-mq cassandra cassandra-native clickhouse couchbase-tap "
    "couchdb datamaxdb db2 drda elasticsearch fastobjects-db filemaker-xdbc firebird greenplum h2 hadoop-ipc "
    "hazelcast hbase ibm-db2 ibm-mqseries influxdb intersys-cache java-message-service jdbc kafka kdb "
    "kumo-server mapreduce maxdb memcache memcached minisql monetdb mongod mongodb mqtt ms-sql-m ms-sql-s mssql mysql "
    "mysqlx nats ndb_mgmd nutcracker oracle oracle-db-rmi oracle-tns oracledb pgbouncer pgpool postgresql progress "
    "psql psql-btrieve redis redissentinel rethinkdb-client rethinkdb-intracluster riak-pbc rtrdb sand-db saphdb "
    "sonicmq sphinx-search stomp sybase sybase-adaptive sybase-backup sybase-monitor sybaseanywhere tarantool "
    "teradata transbase valentinadb vertica zookeeper".split()
)
DATABASE_PRODUCTS = re.compile(
    r"CouchDB|Elasticsearch|OpenSearch|InfluxDB|ClickHouse|Neo4j|RethinkDB|ArangoDB|MarkLogic|Solr|Cassandra|RabbitMQ"
    r"|ActiveMQ|Hadoop|etcd|Consul|Kibana|phpMyAdmin|Prometheus",
    re.I,
)
# Somebody who connects gets a shell. Most of these are traces of an attack
SHELLS = set("BackOrifice arucer backdoor bind-shell bindshell darkcomet meterpreter mydoom netbus winshell".split())
# Remote control of a system or of its programs
MANAGEMENT = {
    "vnc": "VNC", "nuuo-vnc": "VNC", "docker": "The Docker control port", "docker-swarm": "The Docker control port",
    "snmp": "SNMP", "asf-rmcp": "IPMI", "adb": "The Android debug port", "jdwp": "The Java debug port",
    "radmin": "Radmin", "X11": "X11", "cisco-smartinstall": "Cisco Smart Install", "winbox": "WinBox",
    "vnc-http": "The web viewer of VNC",
    "consul": "Consul", "consul-rpc": "Consul", "rpcapd": "The remote packet capture",
    # desktops, keyboard and mouse
    "teamviewer": "TeamViewer", "damewaremr": "DameWare", "pcanywheredata": "pcAnywhere", "pc-anywhere": "pcAnywhere",
    "timbuktu": "Timbuktu", "remoteanything": "Remote-Anything", "access-remote-pc": "Access Remote PC",
    "netop": "NetOp Remote Control", "netsupport": "NetSupport Manager", "netsupport-dna": "NetSupport DNA",
    "landesk": "LANDesk", "landesk-rc": "LANDesk", "goverlan": "Goverlan", "splashtop": "Splashtop",
    "nomachine-nx": "NoMachine", "igel-remote": "The IGEL remote manager", "citrix-ica": "Citrix",
    "citrix-ima": "Citrix", "spice": "SPICE", "xdmcp": "XDMCP", "netassistant": "Apple Remote Desktop",
    "pc-duo": "PC-Duo", "pc-duo-gw": "PC-Duo", "synergy": "Synergy",
    **dict.fromkeys(
        "AirHID AndroMouse RemoteMouse anyremote mmouse mobilemouse remotemouse rowmote wifi-mouse".split(),
        "A remote control for mouse and keyboard",
    ),
    # consoles of the hardware, and virtual machines
    "ilo": "HP iLO", "ilo-console": "HP iLO", "ilo-vm": "HP iLO", "drac-console": "Dell DRAC", "ipmi-usb": "IPMI",
    "ipmi-advertiserd": "IPMI", "sun-alom": "Sun ALOM", "kvm": "A KVM console",
    "lantronix-config": "The Lantronix setup port", "vmware-auth": "The VMware control port", "libvirt-rpc": "libvirt",
    "parallels-server": "Parallels",
    # programs that take orders from other programs. Most of them ask nobody for a login
    "java-rmi": "Java RMI", "java-object": "A port for Java objects", "jboss-remoting": "JBoss Remoting",
    "ajp12": "The AJP port of an application server", "ajp13": "The AJP port of an application server",
    "fastcgi": "FastCGI", "fcgiwrap": "FastCGI", "jenkins-listener": "The Jenkins agent port",
    "weblogic-nm": "The node manager of WebLogic", "remoting": ".NET Remoting", "drb": "Ruby DRb", "pyro": "Pyro",
    "epmd": "Erlang", "erlang-node": "Erlang", "distccd": "distcc", "zmtp": "ZeroMQ", "giop": "CORBA",
    "wsman": "Windows Remote Management", "wbem": "WBEM", "hnap": "The administration of a router (HNAP)",
    "oem-agent": "The agent of Oracle Enterprise Manager", "oracle-nm": "The node manager of Oracle",
    "dbsnmp": "The agent of Oracle", "tuxedo-wsl": "Tuxedo", "spark": "Apache Spark",
    **dict.fromkeys("control-m lsf-mbd pbmasterd pbs pbs-maui slurm uc4".split(), "A job scheduler"),
    # administration of network devices, of security tools and of many computers at once
    "openvpn-management": "The control port of OpenVPN", "routeros-api": "The API of MikroTik",
    "junoscript": "JUNOScript", "linuxconf": "Linuxconf", "webmin": "Webmin", "airport-admin": "Apple AirPort",
    "jetadmin": "HP JetAdmin", "netasq-admin": "The administration of a Netasq firewall",
    "winagents-hyperconf": "WinAgents HyperConf", "tor-control": "The control port of Tor",
    **dict.fromkeys("fw1-log fw1-pslogon fw1-rlogin fw1-secureremote fw1-topology".split(), "Check Point FireWall-1"),
    **dict.fromkeys("metasploit metasploit-msgrpc metasploit-xmlrpc".split(), "Metasploit"),
    **dict.fromkeys("nessus openvas".split(), "A vulnerability scanner"),
    **dict.fromkeys(
        "altiris-agent bmc-perform-service bmc-tmart ca-unicenter caicci desktop-central elm-agent elm-manager "
        "hp-radia labtech-redirector lanrev-agent patrol tng-dts".split(),
        "A program that manages many computers",
    ),
}  # fmt: skip
# Nmap's table of port numbers has these names too. They are the services above inside of TLS
WITH_TLS = set("https https-alt imaps pop3s smtps submissions ldaps ftps ftps-data ircs telnets nntps sips".split())
SHARE_SERVICES = set("rsync nfs mountd iscsi nbd afp ncp".split())
FTP = ("ftp", "ftp-proxy", "ftps")
# Programs that answer like a website. Nmap uses such a list for its own scripts
WEBSITES = re.compile(
    r"http|(?:ipp|vnc-http|oem-agent|soap|caldav|carddav|webdav|hnap|wbem|wsman|xml-rpc|ntop-http|webcache"
    r"|websocket)$"
)

# Services that are a risk by themselves: why, and what each one is. SVC.EXPOSED reports them
PROXY = "whoever may use it reaches other systems in its name"
EXPOSED = {
    name: (label, why)
    for why, names, label in (
        (PROXY, "socks4 socks5 socks-proxy tor-socks wingate", "A SOCKS proxy"),
        ("strangers can use up the whole line with it", "bandwidth-test", "The bandwidth test of MikroTik"),
        ("its encryption is broken", "pptp", "A PPTP VPN"),
        ("it can flood others, and nobody needs it any more", "chargen echo qotd", "An old test service"),
        (
            "it tells strangers about the system, and nobody needs it any more",
            "daytime finger gopher gopher-proxy ident netstat rstatd rusersd systat talk tcpmux time",
            "An old service of Unix",
        ),
        (
            "it lists all RPC services of the system, and it can multiply an attack on others",
            "rpcbind",
            "The port mapper of Unix",
        ),
        (
            "such services have a long history of holes that give away the system or its passwords",
            "bootparam cachefsd cmsd dmispd kcms_server keyserv nisd pcnfsd rexd sadmind selection_svc sgi_fam "
            "snmpXdmid sprayd ttdbserverd walld ypbind yppasswdd ypserv ypupdated ypxfrd",
            "An old RPC service of Unix",
        ),
        (
            "it tells about the inside of the system, and some versions also run commands",
            "apcupsd check_mk ganglia gkrellm hddtemp ksystemguard munin nagios-nsca netsaint nrpep nsclient ntop-http "
            "nut perfd sysinfo uptime-agent zabbix",
            "A monitoring program",
        ),
        (
            "a backup program can read every file of the system",
            "afbackup amanda arcserve arcserve-gdd arkeia backupexec-remote bacula-fd bacula-sd bprd code42-messaging "
            "commvault ndmp netbackup netbackup-bpdbm novastor-backup omniback qnap-rtrr r1soft-cdp retrospect "
            "righteous-backup storagecraft-image tina unitrends-backup urbackup wcbackup",
            "A backup program",
        ),
        ("it can give out source code", "bitkeeper bzr codeforge cvsup git git-daemon p4d svnserve", "A code server"),
        (
            "such equipment knows no login, and a wrong message can stop a machine",
            "bacnet burk-autopilot crestron-control crestron-ctp crestron-xsig fhem hl7-mlp honeywell-confd "
            "honeywell-hscodbcn honeywell-ripsd hue-link icontrolav2 insteon-plm jtag keyence-pc mitsubishi-qj71e71 "
            "modbus niagara-fox openwebnet pcworx proconos siemens-logo siemens-xtrace slmp sma-solar softplc "
            "telemecanique traficon-flux tuya",
            "The control of a machine or a building",
        ),
        ("whoever connects can use the devices", "digi-usb netusb virtualhere", "USB over the network"),
        (
            "it is meant for the network of the storage systems",
            "ceph drobo-dsvc drobo-nasd emc-datadomain netapp-filer snapmirror",
            "A storage system",
        ),
        # The rest is normal inside of a network, see ONLY_OUTSIDE
        (
            "attackers and worms look for it, and nobody needs it from outside",
            "microsoft-ds netbios-ssn",
            "Windows file sharing",
        ),
        (
            "it belongs to the inside of a Windows network",
            "kerberos kerberos-sec mc-nmf ms-kms msdtc msrpc ncacn_http netbios-ns wins",
            "A service of Windows networks",
        ),
        ("it can tell strangers the names of users and computers", "ldap ldaps", "An LDAP directory"),
        (
            "strangers could print, and read or change the settings",
            "hp-pjl ipp jetdirect lexmark-objectstore print-monitor printer printer-admin printer-json printeron",
            "A printer",
        ),
        (
            "it is meant for the own network, and it can multiply an attack on others",
            "coap mdns nat-pmp srvloc ssdp svrloc ubiquiti-discovery upnp ws-discovery",
            "A service that finds devices in the own network",
        ),
        ("only the neighbours of a router need it", "bgp", "BGP"),
        (
            "it belongs to the inside of a network",
            "citrix-licensing flexlm hasp-lm lexlm rlm sentinel-lm",
            "A license server",
        ),
    )
    for name in names.split()
}
ONLY_OUTSIDE = frozenset(
    "microsoft-ds netbios-ssn kerberos kerberos-sec mc-nmf ms-kms msdtc msrpc ncacn_http netbios-ns wins ldap ldaps "
    "hp-pjl ipp jetdirect lexmark-objectstore print-monitor printer printer-admin printer-json printeron coap mdns "
    "nat-pmp srvloc ssdp svrloc ubiquiti-discovery upnp ws-discovery bgp citrix-licensing flexlm hasp-lm lexlm rlm "
    "sentinel-lm".split()
)
# For Nmap, a proxy that brings visitors to a website has the same name as one that brings users to the internet. One
# that is in neither list is an open question
FORWARD_PROXY = re.compile(
    r"Squid|Privoxy|Junkbuster|tiny ?proxy|CC ?Proxy|Polipo|3proxy|WinGate|MikroTik|ISA Server|Blue ?Coat|Ncat"
    r"|DeleGate|I2P|Freenet|FProxy|WWWOFFLE|WinRoute|Kerio|WebWasher|Web Gateway|Websense|WebMarshal|FreeProxy"
    r"|WinProxy|UserGate"
    r"|Traffic Inspector|NetCache|Lusca|ziproxy|HandyCache|Smoothwall|WatchGuard|Sophos|Burp|Zed Attack|mitmproxy"
    r"|Charles|LittleProxy|Hola|XX-Net|GoAgent|outbound|Netscape-proxy|BorderManager|ScanSafe|HAVP|VirusWall",
    re.I,
)
REVERSE_PROXY = re.compile(
    r"HAProxy|Varnish|BIG-IP|Pound|reverse|load balancer|LBaaS|Cloudflare|CloudProxy|NetScaler|Akamai|nginx|Tengine"
    r"|Oracle Web Cache|WebSphere Edge",
    re.I,
)
# Judged by a check of their own, or meant to be reachable, such as VPN and telephone servers
ORDINARY = frozenset(
    "domain isakmp microsoft-ds ms-wbt-server netbios-ssn nfs_acl nlockmgr ntp openvpn quic rquotad sip sip-proxy "
    "softether-rpc ssh sstp status tinc vtun whois".split()
)

# Over UDP, the number of a port says what it is: it has answered a question in the language of this service
MANAGEMENT_UDP = {
    161: "SNMP", 10161: "SNMP", 623: "IPMI", 177: "XDMCP", 3283: "Apple Remote Desktop",
    17185: "The debug port of VxWorks", 30718: "The Lantronix setup port",
}  # fmt: skip
SHARES_UDP = {69: "TFTP", 2049: "NFS"}
MULTIPLIES = "it is meant for the own network, and it can multiply an attack on others"
EXPOSED_UDP = {
    67: ("A DHCP server", "it is meant for the own network"),
    111: EXPOSED["rpcbind"],
    137: EXPOSED["netbios-ns"],
    138: EXPOSED["netbios-ns"],
    389: ("LDAP over UDP", "it tells about the directory, and it can multiply an attack on others"),
    427: ("SLP", MULTIPLIES),
    514: ("A log server", "strangers can fill it with false messages"),
    520: ("RIP", "strangers can read the routes, or change them"),
    1434: ("The SQL Server Browser", "it tells the names and the ports of the databases"),
    1604: ("The Citrix browser", "it lists the published programs"),
    1645: ("A RADIUS server", "it belongs to the inside of a network"),
    1812: ("A RADIUS server", "it belongs to the inside of a network"),
    1900: ("UPnP", MULTIPLIES),
    3702: ("WS-Discovery", MULTIPLIES),
    5093: ("The Sentinel license server", MULTIPLIES),
    5351: ("NAT-PMP", "strangers can open ports in this router"),
    5353: ("mDNS", MULTIPLIES),
    5683: ("CoAP", "such small devices rarely ask for a login"),
    10001: ("The device search of Ubiquiti", MULTIPLIES),
    47808: ("BACnet", EXPOSED["bacnet"][1]),
}
EXPOSED_INSIDE_UDP = {111, 47808}  # an issue from inside too. The others are normal there
# DNS and time servers get questions of their own. VPN, telephone, video and QUIC servers are meant to be reachable
ORDINARY_UDP = {53, 123, 443, 500, 1194, 1701, 3391, 3478, 4500, 5060, 11211, 51820}


@cache
def known() -> frozenset[str]:
    """Every name with a rule. For another one, a person has to say whether it may be there."""
    lists = (CLEAR, UPGRADE, STARTTLS, WITH_TLS, DATABASES, SHELLS, MANAGEMENT, SHARE_SERVICES, EXPOSED, ORDINARY)
    return frozenset().union(*lists)


def has_rule(name: str, product: str = "") -> bool:
    if name == "http-proxy":
        return bool(FORWARD_PROXY.search(product) or REVERSE_PROXY.search(product))
    return name in known() or is_website(name)


def is_website(name: str) -> bool:
    return bool(WEBSITES.match(name))
