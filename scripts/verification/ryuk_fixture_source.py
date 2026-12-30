"""Serve only an authenticated synthetic fixture manifest and its blobs to this runner's local daemon."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import re
from threading import Thread

from ryuk_fixture_oci import check

NAME="campuseats/ryuk-fixture"


def response(paths,verb,path,subset=None):
    if verb not in ("GET","HEAD"):
        return 405,None,None,b""
    if path=="/v2/":
        return (200,"application/json",None,b"{}") if subset is None else (416,None,None,b"")
    if path not in paths:
        return 404,None,None,b""
    ct,dg,data=paths[path]
    if subset is None:
        return 200,ct,dg,data
    m=re.fullmatch(r"bytes=(0|[1-9][0-9]{0,8})-(0|[1-9][0-9]{0,8})?",subset)
    if not m:
        return 416,None,None,b""
    start=int(m[1]);end=len(data)-1 if m[2] is None else int(m[2])
    if not 0<=start<=end<len(data):
        return 416,None,None,b""
    return 206,ct,dg,data[start:end+1]


class LoopbackFixture:
    """No listing, writes, directory access, auth collection, redirects, daemon changes or outside listener."""

    def __init__(self, image):
        self.image=image;self.server=None;self.thread=None;self.events=[];self.overflow=False
        self.paths=image.published_routes()

    def __enter__(self):
        owner=self
        class Handler(BaseHTTPRequestHandler):
            timeout=5
            def log_message(self,*_args):
                pass
            def send_error(self,code,*_args,**_kwargs):
                self.send_response_only(code);self.send_header("Content-Length","0")
                self.send_header("Connection","close");self.end_headers();self.close_connection=True
            def serve(self):
                if (self.client_address[0]!="127.0.0.1" or self.headers.get_all("Host")!=[owner.address] or
                        self.headers.get_all("Authorization") or self.headers.get_all("Proxy-Authorization") or
                        self.headers.get_all("Cookie") or self.headers.get_all("Transfer-Encoding") or
                        any(v!="0" for v in self.headers.get_all("Content-Length",[]))):
                    self.send_error(403);return
                ranges=self.headers.get_all("Range",[])
                if len(ranges)>1:
                    self.send_error(416);return
                code,ct,dg,payload=response(owner.paths,self.command,self.path,ranges[0] if ranges else None)
                if code not in (200,206):
                    self.send_error(code);return
                self.send_response_only(code)
                self.send_header("Docker-Distribution-Api-Version","registry/2.0")
                if dg:
                    self.send_header("Docker-Content-Digest",dg)
                    self.send_header("Accept-Ranges","bytes")
                if code==206:
                    start=int(ranges[0][6:].split("-",1)[0]); total=len(owner.paths[self.path][2])
                    self.send_header("Content-Range",f"bytes {start}-{start+len(payload)-1}/{total}")
                self.send_header("Content-Type",ct);self.send_header("Content-Length",str(len(payload)))
                self.send_header("Connection","close");self.end_headers()
                if self.command=="GET":
                    self.wfile.write(payload);self.wfile.flush()
                if dg:
                    if len(owner.events)<512:owner.events.append((self.command,dg,code,len(payload)))
                    else:owner.overflow=True
                self.close_connection=True
            do_GET=serve
            do_HEAD=serve
        self.server=HTTPServer(("127.0.0.1",0),Handler)
        self.server.handle_error=lambda *_: None  # Don't echo raw requests/errors.
        self.address="127.0.0.1:"+str(self.server.server_address[1])
        self.ref=self.address+"/"+NAME+"@"+self.image.manifest
        self.thread=Thread(target=self.server.serve_forever,kwargs={"poll_interval":0.1},daemon=True)
        self.thread.start()
        return self

    def report(self):
        check(not self.overflow and len(self.events)<=512 and any(v[0]=="GET" and v[1]==self.image.manifest and v[2]==200 and
              v[3]==len(self.image.manifest_bytes) for v in self.events),"real daemon manifest GET")
        # Layer caches may be shared by the daemon; state precisely which payloads traversed this source.
        return {"manifest":self.image.manifest,"config":self.image.config_id,"layers":self.image.layer_ids,
                "getBytes":{k:sum(sz for v,d,_,sz in self.events if v=="GET" and k==d)
                            for k in (self.image.manifest,self.image.config_id,*self.image.layer_ids)},
                "publishedOutsideRunner":False}

    def __exit__(self,*_exc):
        if self.server:
            self.server.shutdown();self.server.server_close()
        if self.thread:
            self.thread.join(timeout=5);check(not self.thread.is_alive(),"fixture server retirement")
