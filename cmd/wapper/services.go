package main

import (
	"fmt"
	"sort"
	"strings"
)

type portName struct {
	port int
	name string
}

// Ordered roughly by how often the port is found open on the internet.
var commonPorts = []portName{
	{80, "http"}, {443, "https"}, {22, "ssh"}, {21, "ftp"}, {25, "smtp"},
	{53, "domain"}, {23, "telnet"}, {110, "pop3"}, {143, "imap"}, {445, "smb"},
	{139, "netbios"}, {3389, "rdp"}, {3306, "mysql"}, {8080, "http"}, {135, "msrpc"},
	{993, "imaps"}, {995, "pop3s"}, {587, "submission"}, {465, "smtps"}, {111, "rpcbind"},
	{5900, "vnc"}, {1433, "mssql"}, {5432, "postgresql"}, {6379, "redis"}, {27017, "mongodb"},
	{8443, "https"}, {8000, "http"}, {8888, "http"}, {389, "ldap"}, {636, "ldaps"},
	{2049, "nfs"}, {1521, "oracle"}, {5060, "sip"}, {179, "bgp"}, {88, "kerberos"},
	{9200, "elasticsearch"}, {11211, "memcached"}, {2375, "docker"}, {6443, "kubernetes"}, {5672, "amqp"},
	{9092, "kafka"}, {2181, "zookeeper"}, {1883, "mqtt"}, {3000, "http"}, {5000, "http"},
	{9000, "http"}, {9090, "http"}, {5985, "winrm"}, {5986, "winrm"}, {873, "rsync"},
	{2222, "ssh"}, {8081, "http"}, {8008, "http"}, {10000, "webmin"}, {3128, "squid"},
	{1080, "socks"}, {119, "nntp"}, {513, "login"}, {512, "exec"}, {79, "finger"},
	{113, "ident"}, {7, "echo"}, {554, "rtsp"}, {631, "ipp"}, {1723, "pptp"},
	{5901, "vnc"}, {6000, "x11"}, {2121, "ftp"}, {5601, "kibana"}, {15672, "rabbitmq"},
	{9100, "jetdirect"}, {5357, "wsdapi"}, {8009, "ajp13"}, {7001, "weblogic"}, {4443, "https"},
	{902, "vmware"}, {2000, "sccp"}, {548, "afp"}, {990, "ftps"}, {5222, "xmpp"},
	{6667, "irc"}, {43, "whois"}, {37, "time"}, {3690, "svn"}, {9418, "git"},
	{5984, "couchdb"}, {9042, "cassandra"}, {7474, "neo4j"}, {8086, "influxdb"}, {9300, "elasticsearch"},
	{4369, "epmd"}, {25565, "minecraft"}, {1194, "openvpn"}, {3268, "globalcatalog"}, {464, "kpasswd"},
	{593, "rpcproxy"}, {1099, "rmiregistry"}, {514, "shell"}, {2379, "etcd"}, {8883, "mqtts"},
}

var serviceNames = func() map[int]string {
	names := map[int]string{}
	for _, entry := range commonPorts {
		names[entry.port] = entry.name
	}
	return names
}()

func topPorts(count int) ([]int, error) {
	if count < 1 || count > len(commonPorts) {
		return nil, fmt.Errorf("--top must be between 1 and %d", len(commonPorts))
	}
	ports := make([]int, count)
	for i := range ports {
		ports[i] = commonPorts[i].port
	}
	sort.Ints(ports)
	return ports, nil
}

// identify names the service on a port, trusting an SSH banner over the port number.
func identify(port int, banner, tlsVersion string) string {
	if strings.HasPrefix(banner, "SSH-") {
		return "ssh"
	}
	if name, ok := serviceNames[port]; ok {
		return name
	}
	if strings.HasPrefix(banner, "HTTP/") {
		if tlsVersion != "" {
			return "https"
		}
		return "http"
	}
	return "unknown"
}
