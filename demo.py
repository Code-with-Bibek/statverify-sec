# StatVerify local demo: in-scope success + out-of-scope redirect blocked
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from statverify.core.transport import Transport, ScopePolicy, ScopeError

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path=='/ok':
            b=b'hello local lab'; self.send_response(200); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
        elif self.path=='/escape':
            self.send_response(302); self.send_header('Location','http://example.com/'); self.send_header('Content-Length','0'); self.end_headers()
        else:
            self.send_response(404); self.send_header('Content-Length','0'); self.end_headers()
    def log_message(self,*a): pass

s=HTTPServer(('127.0.0.1',0),H); port=s.server_address[1]
threading.Thread(target=s.serve_forever,daemon=True).start()
t=Transport(ScopePolicy.local_lab(port))
r=t.request('GET',f'http://127.0.0.1:{port}/ok')
print('IN-SCOPE:',r.status,r.body)
try:
    t.request('GET',f'http://127.0.0.1:{port}/escape')
    print('OUT-OF-SCOPE: NOT BLOCKED - FAIL')
except ScopeError as e:
    print('OUT-OF-SCOPE REDIRECT BLOCKED:',e)
s.shutdown()
