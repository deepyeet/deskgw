"""Fake Lightroom plugin (U6): NDJSON request + response sockets.
Bad token silently dropped. Faults: drop_first_response, delay_s, rotate_token.
"""
import json, socket, threading, time
class FakeLightroomPlugin:
    def __init__(self,token="test-token",catalog_path="/test/catalog.lrcat",drop_first_response=False,delay_s=0.0):
        self.token=token; self.catalog_path=catalog_path
        self.drop_first_response=drop_first_response; self.delay_s=delay_s
        self.requests=[]; self._dropped=False; self._stop=threading.Event()
        self._req_srv=self._listen(); self._resp_srv=self._listen()
        self.request_port=self._req_srv.getsockname()[1]
        self.response_port=self._resp_srv.getsockname()[1]
        self._resp_conn=None; self._lock=threading.Lock()
        for t in (self._accept_resp,self._accept_req):
            threading.Thread(target=t,daemon=True).start()
    @staticmethod
    def _listen():
        s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.bind(("127.0.0.1",0)); s.listen(5); s.settimeout(0.2); return s
    def rotate_token(self,new_token): self.token=new_token
    def close(self):
        self._stop.set()
        for s in (self._req_srv,self._resp_srv):
            try: s.close()
            except OSError: pass
    def _accept_resp(self):
        while not self._stop.is_set():
            try: conn,_=self._resp_srv.accept()
            except (socket.timeout,OSError): continue
            with self._lock:
                if self._resp_conn:
                    try: self._resp_conn.close()
                    except OSError: pass
                self._resp_conn=conn
    def _accept_req(self):
        while not self._stop.is_set():
            try: conn,_=self._req_srv.accept()
            except (socket.timeout,OSError): continue
            threading.Thread(target=self._serve_req,args=(conn,),daemon=True).start()
    def _serve_req(self,conn):
        buf=b""
        while not self._stop.is_set():
            try: chunk=conn.recv(65536)
            except OSError: return
            if not chunk: return
            buf+=chunk
            while b"\n" in buf:
                line,buf=buf.split(b"\n",1)
                if line.strip(): self._handle(line)
    def _send(self,obj):
        with self._lock:
            conn=self._resp_conn
            if self.drop_first_response and not self._dropped:
                self._dropped=True
                if conn:
                    try: conn.close()
                    except OSError: pass
                    self._resp_conn=None
                return
            if conn:
                try: conn.sendall((json.dumps(obj)+"\n").encode())
                except OSError: pass
    def _handle(self,line):
        try: req=json.loads(line)
        except ValueError: return
        if req.get("hello")!=self.token: return
        action=req.get("action"); params=req.get("params") or {}; rid=req.get("id")
        if self.delay_s: time.sleep(self.delay_s)
        self.requests.append(req)
        if action=="ping": result={"pong":True}
        elif action=="get_catalog_info": result={"catalog_path":self.catalog_path,"version":"16.0.1"}
        elif action=="search_photos": result={"photos":[1,2]}
        elif action=="set_develop_settings":
            self._send({"progressFor":rid,"progress":0.5})
            result={"revision":params.get("expected_revision",0)+1,"dry_run":bool(params.get("dry_run"))}
        elif action=="cancel": result={"cancelled":params.get("request_id")}
        else:
            self._send({"id":rid,"error":f"unknown action {action}"}); return
        self._send({"id":rid,"result":result})
