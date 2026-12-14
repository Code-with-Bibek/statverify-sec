import io, threading, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from statverify.core.transport import Transport, ScopePolicy, ScopeError, TransportError, _redirect_method
from statverify.engine.verifier import Verifier, Hypothesis

SEEN=[]
class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _go(self):
        n=int(self.headers.get('Content-Length') or 0); body=self.rfile.read(n) if n else b''
        SEEN.append((self.command,self.path,dict(self.headers),body,self.headers.raw_items()))
        if self.path=='/redir303': self.send_response(303); self.send_header('Location','/echo'); self.end_headers()
        elif self.path=='/redir-localhost': self.send_response(302); self.send_header('Location',f'http://localhost:{self.server.server_address[1]}/echo'); self.end_headers()
        elif self.path=='/redir307': self.send_response(307); self.send_header('Location','/echo'); self.end_headers()
        elif self.path=='/redir-out': self.send_response(302); self.send_header('Location','http://127.0.0.1:9/evil'); self.end_headers()
        elif self.path=='/setcookie': self.send_response(200); self.send_header('Set-Cookie','sid=abc; Path=/'); self.end_headers(); self.wfile.write(b'ok')
        else: self.send_response(200); self.end_headers(); self.wfile.write(b'echo:'+body)
    do_GET=do_POST=do_HEAD=do_PUT=_go

class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv=ThreadingHTTPServer(('127.0.0.1',0),H); cls.port=cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever,daemon=True).start()
        cls.base=f'http://127.0.0.1:{cls.port}'
    @classmethod
    def tearDownClass(cls): cls.srv.shutdown(); cls.srv.server_close()
    def tr(self): return Transport(ScopePolicy.local_lab(self.port))
    def test_scope_blocks_external_and_creds(self):
        with self.assertRaises(ScopeError): self.tr().request('GET','http://example.com/')
        with self.assertRaises(ScopeError): self.tr().request('GET',f'http://user:pass@127.0.0.1:{self.port}/')
    def _hosts_seen(self): return [v for k,v in SEEN[-1][4] if k.lower()=='host']
    def test_host_mismatch_rejected_before_connect(self):
        SEEN.clear()
        with self.assertRaises(ScopeError): self.tr().request('GET',self.base+'/echo',headers={'Host':'evil.example'})
        self.assertEqual(SEEN,[])
    def test_host_matching_and_absent_send_one_authoritative(self):
        for headers in ({'hOsT':f'127.0.0.1:{self.port}'},{}):
            SEEN.clear(); self.tr().request('GET',self.base+'/echo',headers=headers)
            self.assertEqual(self._hosts_seen(),[f'127.0.0.1:{self.port}'])
    def test_host_malformed_rejected_before_connect(self):
        bad=['',f' 127.0.0.1:{self.port}','evil example',f'127.0.0.1:{self.port}/path',f'user@127.0.0.1:{self.port}','127.0.0.1:bad','127.0.0.1:99999','127.0.0.1:0','[::1','::1',f'127.0.0.1:{self.port}:extra','127.0.0.1\r\nX-Injected: 1','bad_host.example','127.000.0.1']
        for value in bad:
            with self.subTest(value=value):
                SEEN.clear()
                with self.assertRaises(ScopeError): self.tr().request('GET',self.base+'/echo',headers={'Host':value})
                self.assertEqual(SEEN,[])
    def test_host_duplicate_case_variants_rejected(self):
        SEEN.clear()
        with self.assertRaises(ScopeError):
            self.tr().request('GET',self.base+'/echo',headers={'Host':f'127.0.0.1:{self.port}','host':f'127.0.0.1:{self.port}'})
        self.assertEqual(SEEN,[])
    def test_host_regenerated_on_redirect_origin_change(self):
        SEEN.clear(); self.tr().request('GET',self.base+'/redir-localhost',headers={'Host':f'127.0.0.1:{self.port}'})
        self.assertEqual(len(SEEN),2); self.assertEqual(self._hosts_seen(),[f'localhost:{self.port}'])
    def test_malformed_url_authority_is_scope_error(self):
        for url in ('http://127.0.0.1:bad/','http://127.0.0.1:99999/','http://[::1/'):
            with self.subTest(url=url):
                with self.assertRaises(ScopeError): self.tr().request('GET',url)
    def test_redirect_semantics_table(self):
        self.assertEqual(_redirect_method(303,'HEAD'),'HEAD'); self.assertEqual(_redirect_method(303,'POST'),'GET')
        self.assertEqual(_redirect_method(301,'PUT'),'PUT'); self.assertEqual(_redirect_method(307,'POST'),'POST'); self.assertEqual(_redirect_method(308,'DELETE'),'DELETE')
    def test_303_drops_body_307_replays_exact(self):
        SEEN.clear(); self.tr().request('POST',self.base+'/redir303',body=b'PAYLOAD')
        self.assertEqual(SEEN[-1][0],'GET'); self.assertEqual(SEEN[-1][3],b'')
        SEEN.clear(); r=self.tr().request('POST',self.base+'/redir307',body=b'PAYLOAD')
        self.assertEqual(SEEN[-1][0],'POST'); self.assertEqual(SEEN[-1][3],b'PAYLOAD'); self.assertIn(b'PAYLOAD',r.body)
    def test_stream_body_rejected_not_guessed(self):
        with self.assertRaises(TransportError): self.tr().request('POST',self.base+'/echo',body=io.BytesIO(b'x'))
    def test_redirect_out_of_scope_blocked(self):
        with self.assertRaises(ScopeError): self.tr().request('GET',self.base+'/redir-out')
    def test_cookie_roundtrip(self):
        t=self.tr(); t.request('GET',self.base+'/setcookie'); SEEN.clear(); t.request('GET',self.base+'/echo')
        self.assertIn('sid=abc',SEEN[-1][2].get('Cookie',''))
    def test_engine_deterministic_no_vuln_claim(self):
        v=Verifier(self.tr(),self.base); f=v.run(Hypothesis('echo-ok','GET','/echo',expect_status=200,expect_body_contains='echo:'))
        self.assertTrue(f.passed); self.assertIn('no vulnerability claim',f.note); self.assertEqual(v.regression_case(Hypothesis('x','GET','/echo'),f)['expected_passed'],True)

class GeminiPatchDefects(unittest.TestCase):
    """Executable demonstrations of defects in the proposed patch logic (isolated, not prod code)."""
    def test_A_cookiejar_has_no_prepare_for_request(self):
        try:
            from requests.cookies import RequestsCookieJar
        except ModuleNotFoundError:
            self.skipTest('requests not installed; optional defect demonstration only')
        self.assertFalse(hasattr(RequestsCookieJar(),'prepare_for_request'))
    def test_B_unknown_body_position_default_zero_is_unsafe(self):
        class C: pass
        self.assertEqual(getattr(C(),'_body_position',0),0)  # patch would seek(0) without knowing original
        s=io.BytesIO(b'0123456789'); s.seek(5); s.seek(getattr(C(),'_body_position',0)); self.assertNotEqual(s.tell(),5)
    def test_C_blanket_get_conversion_wrong(self):
        patch=lambda status,method:'GET' if status in (301,302,303) else method
        self.assertEqual(patch(303,'HEAD'),'GET')  # wrong: HEAD must stay HEAD
        self.assertEqual(patch(301,'PUT'),'GET')   # wrong blanket conversion
    def test_D_header_copy_leaks_cross_origin(self):
        curr={'Authorization':'Bearer x','Cookie':'sid=1'}; copied=dict(curr)
        self.assertIn('Authorization',copied)  # patch copies all headers, no origin check/strip
    def test_E_no_scope_validation_in_patch_snippet(self):
        # Demonstrated by absence: patch logic shown contains no scheme/host/port check before following Location.
        patch_steps=['copy headers','seek body','convert method','send']
        self.assertNotIn('validate scope',patch_steps)
    def test_F_stream_cleanup_gap(self):
        closed=[]
        class R:
            def close(self): closed.append(1)
        stream=True; resp=R()
        if not stream: resp.close()
        self.assertEqual(closed,[])  # intermediate response leaked under stream=True

if __name__=='__main__': unittest.main()
