import argparse, http.client, ipaddress, json, secrets, socket, ssl
from urllib.parse import urlsplit

def public_https(url):
    u=urlsplit(url)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.port not in (None,443) or u.path not in ('','/') or u.query or u.fragment:
        raise ValueError('Use a bare HTTPS origin on port 443')
    addresses=socket.getaddrinfo(u.hostname,443,type=socket.SOCK_STREAM)
    ips={a[4][0] for a in addresses}
    if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips):
        raise ValueError('Only public IP addresses allowed for remote audit')
    return u.hostname, sorted(ips)[0]

class PinnedConnection(http.client.HTTPSConnection):
    def __init__(self, host, ip):
        super().__init__(host,443,timeout=5,context=ssl.create_default_context());self.ip=ip
    def connect(self):
        sock=socket.create_connection((self.ip,443),timeout=5)
        self.sock=self._context.wrap_socket(sock,server_hostname=self.host)

def request(host,ip,path,method='GET'):
    conn=PinnedConnection(host,ip)
    try:
        conn.request(method,path,headers={'User-Agent':'Sentinel-Owner-Audit/1.0','Accept-Encoding':'identity'})
        res=conn.getresponse()
        return res.status,dict((k.lower(),v) for k,v in res.getheaders()),res.read(4096)
    finally:conn.close()

def assessment(headers):
    return {k:headers.get(k,'missing') for k in ['strict-transport-security','content-security-policy','x-content-type-options','referrer-policy','x-frame-options','permissions-policy']}

def audit(url,token):
    if len(token)!=48 or any(c not in '0123456789abcdef' for c in token): raise ValueError('Invalid challenge token')
    host,ip=public_https(url)
    status,_,body=request(host,ip,'/.well-known/sentinel-audit.txt')
    if status!=200 or not secrets.compare_digest(body.strip(),token.encode()): raise ValueError('Ownership challenge failed: audit stopped')
    status,headers,_=request(host,ip,'/','HEAD')
    return {'origin':url,'status':status,'headers':assessment(headers),'scope':'two requests; no redirects or exploitation'}

def lab():
    # In-memory mock controls; never sends attack traffic to a server.
    import sqlite3
    db=sqlite3.connect(':memory:');db.execute('CREATE TABLE users(name TEXT)');db.execute('INSERT INTO users VALUES (?)',('demo',))
    literal="demo' OR '1'='1"
    return {'parameterized_query_rejects_injection':not db.execute('SELECT name FROM users WHERE name=?',(literal,)).fetchall(),
            'mock_clickjacking_policy': 'frame-ancestors' in "default-src 'self'; frame-ancestors 'none'",
            'mock_rate_limit':sum(1 for n in range(8) if n<5)==5}
if __name__=='__main__':
    p=argparse.ArgumentParser();s=p.add_subparsers(dest='mode',required=True);s.add_parser('challenge');s.add_parser('lab');a=s.add_parser('audit');a.add_argument('origin');a.add_argument('token');args=p.parse_args()
    if args.mode=='challenge':print(secrets.token_hex(24))
    elif args.mode=='lab':print(json.dumps(lab(),indent=2))
    else:print(json.dumps(audit(args.origin,args.token),indent=2))
